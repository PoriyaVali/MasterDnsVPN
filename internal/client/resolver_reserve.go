package client

import "time"

// Keep every verified candidate, but rank only a small routing set during an
// outage. The usual active path does not consult or maintain this selection.
const maxReservePaths = 3

type reserveSelection struct {
	ids       [maxReservePaths]int
	count     int
	refreshAt time.Time
	lastUse   time.Time
}

func (p *ResolverPool) keepReserveLocked(cand *poolCandidate, burst *BurstProbeResult) bool {
	if burst == nil || !burst.qualityLimited || burst.Qualified || burst.Incomplete ||
		burst.SentCount < 2 || burst.ReceivedCount < 1 || burst.ReceivedCount > burst.SentCount ||
		burst.AverageRTT <= 0 || cand.conn.UploadMTUBytes <= 0 || cand.conn.DownloadMTUBytes <= 0 ||
		!p.supportsSessionMTULocked(cand.conn) {
		return false
	}
	cand.state = StateReserve
	cand.stats.seedBurst(burst.SentCount, burst.ReceivedCount, burst.AverageRTT)
	cand.stats.silence.noteAnswer()
	cand.burstObservedAt = time.Now()
	cand.burstThroughputKBps = burst.BurstThroughputKBps
	p.reserves.refreshAt = time.Time{}
	return true
}

// Avoid taking the last route out of service for a scheduled recheck. Once
// traffic moves back to the primary, or this route falls silent, rechecks resume.
func (p *ResolverPool) usingReserveLocked(cand *poolCandidate, now time.Time) bool {
	r := &p.reserves
	if now.Sub(r.lastUse) > 10*time.Second {
		return false
	}
	for _, idx := range r.ids[:r.count] {
		// Protect one working route. The others can still recover to active.
		path := &p.candidates[idx]
		if p.canRouteReserveLocked(path) && !path.stats.silentAt(now, path.conn.MTUResolveTime) {
			return cand == path
		}
	}
	return false
}

func (p *ResolverPool) canRouteReserveLocked(cand *poolCandidate) bool {
	return (cand.state == StateReserve || cand.state == StateStandby) &&
		cand.conn.UploadMTUBytes > 0 && cand.conn.DownloadMTUBytes > 0 &&
		p.supportsSessionMTULocked(cand.conn)
}

// reservePaths returns routing copies only. Never count them towards normal
// qualification, or change the negotiated MTU of a running session.
func (p *ResolverPool) reservePaths(now time.Time) []Connection {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	r := &p.reserves
	if !now.Before(r.refreshAt) {
		p.rankReservesLocked(now)
	}
	var paths []Connection
	for _, idx := range r.ids[:r.count] {
		cand := &p.candidates[idx]
		if !p.canRouteReserveLocked(cand) || cand.stats.silentAt(now, cand.conn.MTUResolveTime) {
			continue
		}
		if paths == nil {
			paths = make([]Connection, 0, r.count)
		}
		conn := cand.conn
		conn.IsValid = true
		paths = append(paths, conn)
	}
	if len(paths) > 0 {
		r.lastUse = now
	} else if len(p.activeIDs) == 0 {
		// During a total outage still send on verified paths so an answer
		// can restore service, just as we do for all-silent active paths.
		for _, idx := range r.ids[:r.count] {
			cand := &p.candidates[idx]
			if p.canRouteReserveLocked(cand) {
				conn := cand.conn
				conn.IsValid = true
				paths = append(paths, conn)
				break
			}
		}
	}
	return paths
}

// Rank distinct endpoints at most once per second while membership is stable.
// Prefer a responding, fully qualified standby over any degraded reserve.
func (p *ResolverPool) rankReservesLocked(now time.Time) {
	r := &p.reserves
	*r = reserveSelection{refreshAt: now.Add(time.Second)}
	limit := maxReservePaths
	if p.maxActive > 0 {
		limit = min(limit, p.maxActive)
	}
	var endpoints [maxReservePaths]EndpointKey
	var scores [maxReservePaths]float64
	var bestTier int
	for _, idx := range p.inactiveIDs {
		cand := &p.candidates[idx]
		if !p.canRouteReserveLocked(cand) {
			continue
		}
		tier := 1
		if !cand.stats.silentAt(now, cand.conn.MTUResolveTime) {
			tier = 2
			if cand.state == StateStandby {
				tier = 3
			}
		}
		if tier < bestTier {
			continue
		}
		if tier > bestTier {
			r.count = 0
			bestTier = tier
		}
		ep := p.endpointKey(cand.conn)
		score := p.calculateConnectionScoreLocked(idx)
		// Update the same endpoint, fill a vacancy, or beat the weakest.
		slot := r.count
		for i, existing := range endpoints[:r.count] {
			if existing == ep {
				slot = i
				break
			}
		}
		if slot == limit {
			slot = 0
			for i := 1; i < limit; i++ {
				if scores[i] < scores[slot] {
					slot = i
				}
			}
		}
		if slot == r.count {
			r.count++
		} else if score <= scores[slot] {
			continue
		}
		endpoints[slot], scores[slot], r.ids[slot] = ep, score, idx
	}
}
