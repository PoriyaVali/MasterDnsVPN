package client

import (
	"sync/atomic"
	"time"
)

// A resolver that stops answering mid-session (blocked, rate-limited to
// nothing, gone) is detected by unanswered sends, not by the loss ratio: that
// ratio counts a timeout only for tracked samples, and in the failover
// challenge (server/challenge_test.go: three of four resolvers go silent) it
// still read 3-10% for resolvers that had answered none of their last
// hundreds of queries. Strategy 3 then ranked them beside the live one, two of
// every three duplicated copies went to them, and four parallel downloads got
// 30-60 KiB/s where one resolver alone carries 120-130. The pool's auto-disable
// cannot help there: it never takes the active set below four.
const (
	// silentMinSends unanswered sends in a row, over the applicable
	// wait floor (or silentRTTFactor of the resolver's average round
	// trip, if longer), make a resolver silent. Twelve in a row happen by
	// chance at 36% loss (20% each way) once in 200000; eight did once in
	// a heavyloss challenge run, while sparse keepalives were the only
	// traffic. The resolvers that went silent in failover had 18-46
	// unanswered when the 2 s passed.
	silentMinSends  = 12
	silentMinWait   = 2 * time.Second
	silentRTTFactor = 4

	// Under sustained load two seconds can waste hundreds of copies.
	// Require a longer unanswered streak and a known RTT before using
	// the shorter floor. Slow paths still get at least four round trips.
	silentBulkSends = 32
	silentBulkWait  = 600 * time.Millisecond
	// silentProbeEvery is how often a silent resolver still gets one copy,
	// so an answer brings it back.
	silentProbeEvery = time.Second
)

type resolverSilence struct {
	unanswered      atomic.Uint32
	unansweredSince atomic.Int64 // UnixNano of the first unanswered send
	lastProbe       atomic.Int64 // UnixNano
	reported        atomic.Bool  // the silence was logged
}

func (s *resolverSilence) noteSend(at time.Time) {
	if s.unanswered.Add(1) == 1 {
		s.unansweredSince.Store(at.UnixNano())
	}
}

// noteAnswer reports whether the resolver had been reported silent.
func (s *resolverSilence) noteAnswer() bool {
	s.unanswered.Store(0)
	return s.reported.Load() && s.reported.Swap(false)
}

// silentAt reports whether the resolver is silent at now. mtuRTT, the round
// trip its MTU test measured, stands in for its average round trip until
// live answers give one: on a throttled path (1.7 s) a resolver was silent
// at startup otherwise.
func (stats *connectionStats) silentAt(now time.Time, mtuRTT time.Duration) bool {
	if stats == nil {
		return false
	}
	unanswered := stats.silence.unanswered.Load()
	if unanswered < silentMinSends {
		return false
	}
	rtt := mtuRTT
	if count := stats.rttCount.Load(); count > 0 {
		if avg := time.Duration(stats.rttMicrosSum.Load()/count) * time.Microsecond; avg > rtt {
			rtt = avg
		}
	}
	wait := silentMinWait
	if unanswered >= silentBulkSends && rtt > 0 {
		wait = silentBulkWait
	}
	if rtt*silentRTTFactor > wait {
		wait = rtt * silentRTTFactor
	}
	since := stats.silence.unansweredSince.Load()
	return since != 0 && now.Sub(time.Unix(0, since)) >= wait
}

// takeProbe reports whether a silent resolver is due its probe copy.
func (stats *connectionStats) takeProbe(now time.Time) bool {
	return takeProbeSlot(&stats.silence.lastProbe, now)
}

func takeProbeSlot(at *atomic.Int64, now time.Time) bool {
	last := at.Load()
	if last != 0 && now.Sub(time.Unix(0, last)) < silentProbeEvery {
		return false
	}
	return at.CompareAndSwap(last, now.UnixNano())
}

// Read-only selections must not consume the next probe without sending it.
func (b *Balancer) availableResolvers() []Connection {
	paths, _ := b.routingResolvers(b.ActiveConnections(), time.Now(), false)
	return paths
}

// answeringResolvers is active without its silent resolvers, and the silent
// ones that are due a probe copy. Only a complete outage unlocks reserve paths.
func (b *Balancer) answeringResolvers(active []Connection, now time.Time) (answering []Connection, probes []Connection) {
	return b.routingResolvers(active, now, true)
}

func (b *Balancer) routingResolvers(active []Connection, now time.Time, probe bool) (answering []Connection, probes []Connection) {
	var scratch [16]bool
	silent := scratch[:0]
	silentCount := 0
	for _, conn := range active {
		isSilent := b.statsForKey(conn.Key).silentAt(now, conn.MTUResolveTime)
		silent = append(silent, isSilent)
		if isSilent {
			silentCount++
		}
	}
	if silentCount == len(active) {
		answering = b.pool.reservePaths(now)
		if len(answering) == 0 {
			return active, nil
		}
		// Avoid a burst to every failed primary. Rotate a single recovery
		// copy per second while traffic is using the reserves.
		if probe && len(active) > 0 && takeProbeSlot(&b.reserveProbeAt, now) {
			idx := (b.reserveProbeRR.Add(1) - 1) % uint64(len(active))
			if stats := b.statsForKey(active[idx].Key); stats != nil && stats.takeProbe(now) {
				probes = append(probes, active[idx])
			}
		}
		return answering, probes
	}
	if silentCount == 0 {
		return active, nil
	}
	answering = make([]Connection, 0, len(active)-silentCount)
	for i, conn := range active {
		if !silent[i] {
			answering = append(answering, conn)
			continue
		}
		if !probe {
			continue
		}
		stats := b.statsForKey(conn.Key)
		if stats.silence.reported.CompareAndSwap(false, true) && b.log != nil {
			b.log.Warnf("<yellow>Resolver stopped answering: <cyan>%s</cyan> (%d queries unanswered); probing it once a second</yellow>",
				conn.ResolverLabel, stats.silence.unanswered.Load())
		}
		if stats.takeProbe(now) {
			probes = append(probes, conn)
		}
	}
	return answering, probes
}

func (b *Balancer) routingEntries(entries []activeResolverEntry, now time.Time, probe bool) (answering []activeResolverEntry, probes []Connection) {
	var scratch [16]bool
	silent := scratch[:0]
	if len(entries) > len(scratch) {
		silent = make([]bool, 0, len(entries))
	}
	silentCount := 0
	for i := range entries {
		isSilent := entries[i].stats.silentAt(now, entries[i].conn.MTUResolveTime)
		silent = append(silent, isSilent)
		if isSilent {
			silentCount++
		}
	}
	if silentCount == len(entries) {
		reserveConns := b.pool.reservePaths(now)
		if len(reserveConns) == 0 {
			return entries, nil
		}
		if probe && len(entries) > 0 && takeProbeSlot(&b.reserveProbeAt, now) {
			idx := (b.reserveProbeRR.Add(1) - 1) % uint64(len(entries))
			if stats := entries[idx].stats; stats != nil && stats.takeProbe(now) {
				probes = append(probes, entries[idx].conn)
			}
		}
		resEntries := make([]activeResolverEntry, len(reserveConns))
		for i, conn := range reserveConns {
			entry := b.pool.entryForKey(conn.Key)
			entry.conn = conn
			entry.addrPort = connectionAddrPort(conn)
			resEntries[i] = entry
		}
		return resEntries, probes
	}
	if silentCount == 0 {
		return entries, nil
	}
	answering = make([]activeResolverEntry, 0, len(entries)-silentCount)
	for i := range entries {
		if !silent[i] {
			answering = append(answering, entries[i])
			continue
		}
		if !probe {
			continue
		}
		stats := entries[i].stats
		if stats.silence.reported.CompareAndSwap(false, true) && b.log != nil {
			b.log.Warnf("<yellow>Resolver stopped answering: <cyan>%s</cyan> (%d queries unanswered); probing it once a second</yellow>",
				entries[i].conn.ResolverLabel, stats.silence.unanswered.Load())
		}
		if stats.takeProbe(now) {
			probes = append(probes, entries[i].conn)
		}
	}
	return answering, probes
}
