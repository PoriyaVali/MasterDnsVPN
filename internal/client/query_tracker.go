package client

import (
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	queryTrackerMinExpiry     = 300 * time.Millisecond
	queryTrackerInitialExpiry = 3 * time.Second
	queryTrackerMaxExpiry     = 30 * time.Second
	queryTrackerSweepGap      = 50 * time.Millisecond
	queryTrackerMaxEntries    = 4096
)

type queryKey struct {
	id        uint16
	resolver  netip.AddrPort
	localAddr string
}

type queryEntry struct {
	sentAt    int64 // UnixNano
	expiresAt int64
	copies    int
	ambiguous bool
	longPoll  bool
}

type queryTiming struct {
	srtt   time.Duration
	rttvar time.Duration
}

func (p *queryTiming) observe(rtt time.Duration) {
	if rtt > queryTrackerMaxExpiry {
		rtt = queryTrackerMaxExpiry
	}
	if p.srtt == 0 {
		p.srtt, p.rttvar = rtt, rtt/2
		return
	}
	delta := p.srtt - rtt
	if delta < 0 {
		delta = -delta
	}
	p.rttvar += (delta - p.rttvar) / 4
	p.srtt += (rtt - p.srtt) / 8
}

func (p queryTiming) expiry() time.Duration {
	if p.srtt == 0 {
		return queryTrackerInitialExpiry
	}
	expiry := p.srtt + 4*p.rttvar
	if expiry < queryTrackerMinExpiry {
		expiry = queryTrackerMinExpiry
	}
	if expiry > queryTrackerMaxExpiry {
		expiry = queryTrackerMaxExpiry
	}
	return expiry
}

func normalizeAddrPort(ap netip.AddrPort) netip.AddrPort {
	if !ap.IsValid() {
		return netip.AddrPort{}
	}
	// ParseIP and UDP reads can represent the same IPv4 address differently.
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

func queryResolverEndpoint(addr *net.UDPAddr) netip.AddrPort {
	if addr == nil {
		return netip.AddrPort{}
	}
	return normalizeAddrPort(addr.AddrPort())
}

const (
	queryTrackerLossBucketDuration = time.Second
	queryTrackerCleanObserveMin    = queryTrackerMinExpiry + 100*time.Millisecond // 400ms: span >= 1 expiry window
	queryTrackerCleanQuietAfterExp = 5 * time.Second
	queryTrackerCleanMinSamples    = 100

	resolverCWNDInitMilli     = 48_000 // 48 pkts/resolver
	resolverCWNDMinMilli      = 16_000 // 16 pkts/resolver
	resolverCWNDMaxMilli      = 128_000 // 128 pkts/resolver
	resolverMinRTTWindow      = 30 * time.Second
	resolverVegasMinThreshold = 100 * time.Millisecond
)

type pathCongestionState struct {
	inFlight   atomic.Int32
	cwndMilli  atomic.Int64
	srttMicros atomic.Uint64
	congested  atomic.Bool

	// Protected by queryTracker.mu.
	minRTTMicros      uint64
	minRTTResetAt     int64
	lastDecreaseAt    int64
	lossWindowStartAt int64
	lossWindowCount   int
}

func newPathCongestionState() *pathCongestionState {
	ps := &pathCongestionState{}
	ps.cwndMilli.Store(resolverCWNDInitMilli)
	return ps
}

func (p *pathCongestionState) cwndPkts() int {
	if p == nil {
		return resolverCWNDInitMilli / 1000
	}
	pkts := int(p.cwndMilli.Load() / 1000)
	if pkts < resolverCWNDMinMilli/1000 {
		return resolverCWNDMinMilli / 1000
	}
	if pkts > resolverCWNDMaxMilli/1000 {
		return resolverCWNDMaxMilli / 1000
	}
	return pkts
}

func (p *pathCongestionState) onAckLocked(rtt time.Duration, nowNano int64) {
	if p == nil || rtt <= 0 {
		return
	}
	if rtt > queryTrackerMaxExpiry {
		rtt = queryTrackerMaxExpiry
	}
	rttUs := uint64(rtt / time.Microsecond)
	if rttUs == 0 {
		rttUs = 1
	}

	srttUs := p.srttMicros.Load()
	if srttUs == 0 {
		srttUs = rttUs
	} else if rttUs >= srttUs {
		srttUs += (rttUs - srttUs) / 8
	} else {
		srttUs -= (srttUs - rttUs) / 8
	}
	p.srttMicros.Store(srttUs)

	if p.minRTTMicros == 0 || (p.minRTTResetAt != 0 && nowNano-p.minRTTResetAt >= int64(resolverMinRTTWindow)) {
		p.minRTTMicros = srttUs
		p.minRTTResetAt = nowNano
	} else if rttUs < p.minRTTMicros {
		p.minRTTMicros = rttUs
		p.minRTTResetAt = nowNano
	} else if p.minRTTResetAt == 0 {
		p.minRTTResetAt = nowNano
	}

	minThreshUs := uint64(resolverVegasMinThreshold / time.Microsecond)
	if p.minRTTMicros > minThreshUs {
		minThreshUs = p.minRTTMicros
	}
	isCongested := p.minRTTMicros >= 10_000 && srttUs > p.minRTTMicros+minThreshUs
	p.congested.Store(isCongested)

	if isCongested {
		cooldown := int64(srttUs) * 1000
		if floor := int64(150 * time.Millisecond); cooldown < floor {
			cooldown = floor
		}
		if p.lastDecreaseAt == 0 || nowNano-p.lastDecreaseAt >= cooldown {
			p.lastDecreaseAt = nowNano
			cwnd := p.cwndMilli.Load() * 7 / 8
			if cwnd < resolverCWNDMinMilli {
				cwnd = resolverCWNDMinMilli
			}
			p.cwndMilli.Store(cwnd)
		}
		return
	}

	cwnd := p.cwndMilli.Load()
	cwndPkts := int(cwnd / 1000)
	if cwndPkts < 1 {
		cwndPkts = 1
	}
	inc := int64(2000 / cwndPkts)
	if inc < 100 {
		inc = 100
	} else if inc > 500 {
		inc = 500
	}
	next := cwnd + inc
	if next > resolverCWNDMaxMilli {
		next = resolverCWNDMaxMilli
	}
	p.cwndMilli.Store(next)
}

func (p *pathCongestionState) noteSweepLossLocked(expiredCount int, nowNano int64) {
	if p == nil || expiredCount <= 0 {
		return
	}
	window := int64(p.srttMicros.Load()) * 1000
	if floor := int64(250 * time.Millisecond); window < floor {
		window = floor
	}
	if p.lossWindowStartAt == 0 || nowNano-p.lossWindowStartAt >= window {
		p.lossWindowStartAt = nowNano
		p.lossWindowCount = 0
	}
	p.lossWindowCount += expiredCount

	cwnd := p.cwndMilli.Load()
	if p.lossWindowCount < 2 && cwnd <= resolverCWNDInitMilli {
		return
	}
	if p.lastDecreaseAt != 0 && nowNano-p.lastDecreaseAt < window {
		return
	}
	p.lastDecreaseAt = nowNano
	next := cwnd * 7 / 8
	if next < resolverCWNDMinMilli {
		next = resolverCWNDMinMilli
	}
	p.cwndMilli.Store(next)
}

func (p *pathCongestionState) decInFlightLocked(delta int32) {
	if p == nil || delta <= 0 {
		return
	}
	next := p.inFlight.Load() - delta
	if next < 0 {
		next = 0
	}
	p.inFlight.Store(next)
}

// queryTracker bounds the download polls in flight. Responses are matched to
// their resolver and local socket as well as their DNS ID: duplicated replies
// on one path must not consume another path's outstanding queries.
type queryTracker struct {
	mu               sync.Mutex
	pending          map[queryKey]queryEntry
	paths            map[netip.AddrPort]queryTiming
	pathStates       map[netip.AddrPort]*pathCongestionState
	pathSnap         atomic.Pointer[map[netip.AddrPort]*pathCongestionState]
	outstanding       int
	outstandingAtomic atomic.Int32
	nextSweep        int64
	lossBucketStart  int64 // UnixNano of current 1s bucket
	curAnswered      uint64
	curExpired       uint64
	prevAnswered     uint64
	prevExpired      uint64
	firstSampleAtNs  atomic.Int64  // UnixNano of first answered/expired sample
	lastExpiredAtNs  atomic.Int64  // UnixNano of most recent expiry
	recentLossPacked atomic.Uint64 // high 32: samples (clamped to MaxUint32), low 32: loss in bps (0..10000)
}

func newQueryTracker() *queryTracker {
	return &queryTracker{
		pending:    make(map[queryKey]queryEntry, 64),
		paths:      make(map[netip.AddrPort]queryTiming),
		pathStates: make(map[netip.AddrPort]*pathCongestionState),
	}
}

func (q *queryTracker) ensurePathStateLocked(resolver netip.AddrPort) *pathCongestionState {
	if ps, ok := q.pathStates[resolver]; ok {
		return ps
	}
	if len(q.pathStates) >= queryTrackerMaxEntries {
		return nil
	}
	ps := newPathCongestionState()
	q.pathStates[resolver] = ps
	snap := make(map[netip.AddrPort]*pathCongestionState, len(q.pathStates))
	for k, v := range q.pathStates {
		snap[k] = v
	}
	q.pathSnap.Store(&snap)
	return ps
}

func (q *queryTracker) lookupPathState(resolver netip.AddrPort) *pathCongestionState {
	if q == nil || !resolver.IsValid() {
		return nil
	}
	snap := q.pathSnap.Load()
	if snap == nil {
		return nil
	}
	return (*snap)[resolver]
}

func (q *queryTracker) rotateLossBucketLocked(nowNano int64) {
	if nowNano <= 0 {
		return
	}
	if q.lossBucketStart == 0 {
		q.lossBucketStart = nowNano
		return
	}
	elapsed := nowNano - q.lossBucketStart
	if elapsed < int64(queryTrackerLossBucketDuration) {
		return
	}
	if elapsed >= 2*int64(queryTrackerLossBucketDuration) {
		q.prevAnswered = 0
		q.prevExpired = 0
	} else {
		q.prevAnswered = q.curAnswered
		q.prevExpired = q.curExpired
	}
	q.curAnswered = 0
	q.curExpired = 0
	q.lossBucketStart = nowNano
}

func (q *queryTracker) updateRecentLossLocked(nowNano int64) {
	q.rotateLossBucketLocked(nowNano)
	total := q.prevAnswered + q.curAnswered + q.prevExpired + q.curExpired
	if total == 0 {
		q.recentLossPacked.Store(0)
		return
	}
	expired := q.prevExpired + q.curExpired
	lossBps := (expired * 10000) / total
	if lossBps > 10000 {
		lossBps = 10000
	}
	samples := total
	if samples > 0xffffffff {
		samples = 0xffffffff
	}
	q.recentLossPacked.Store((samples << 32) | lossBps)
}

func (q *queryTracker) recentLossRatio() (float64, uint64) {
	if q == nil {
		return 0, 0
	}
	packed := q.recentLossPacked.Load()
	samples := packed >> 32
	if samples == 0 {
		return 0, 0
	}
	lossBps := packed & 0xffffffff
	return float64(lossBps) / 10000.0, samples
}

func (q *queryTracker) isCleanLink(nowNano int64) bool {
	if q == nil {
		return false
	}
	first := q.firstSampleAtNs.Load()
	if first == 0 || nowNano-first < int64(queryTrackerCleanObserveMin) {
		return false
	}
	lastExp := q.lastExpiredAtNs.Load()
	if lastExp != 0 && nowNano-lastExp < int64(queryTrackerCleanQuietAfterExp) {
		return false
	}
	loss, samples := q.recentLossRatio()
	return samples >= queryTrackerCleanMinSamples && loss < 0.002
}

func (q *queryTracker) sent(packet []byte, resolver *net.UDPAddr, localAddr string, now time.Time) {
	if resolver == nil {
		return
	}
	q.sentAddrPort(packet, queryResolverEndpoint(resolver), localAddr, now)
}

func (q *queryTracker) sentAddrPort(packet []byte, resolver netip.AddrPort, localAddr string, now time.Time) {
	q.sentAddrPortWithOptions(packet, resolver, localAddr, now, false)
}

func (q *queryTracker) sentAddrPortWithOptions(packet []byte, resolver netip.AddrPort, localAddr string, now time.Time, longPoll bool) {
	if q == nil || len(packet) < 2 || !resolver.IsValid() {
		return
	}
	key := queryKey{binary.BigEndian.Uint16(packet[:2]), normalizeAddrPort(resolver), localAddr}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.outstanding >= queryTrackerMaxEntries {
		// Throttle full-table scans too: an outage must not make each new
		// packet scan thousands of entries. This only limits accounting,
		// never the ARQ sends needed to recover the connection.
		q.sweepLocked(now.UnixNano())
		if q.outstanding >= queryTrackerMaxEntries {
			return
		}
	}
	e, exists := q.pending[key]
	if exists {
		e.copies++
		// Repeated IDs on the same path have ambiguous RTTs. Preserve the
		// first expiry so repeated sends cannot pin an entry indefinitely.
		e.ambiguous = true
		e.longPoll = e.longPoll || longPoll
	} else {
		expiry := q.paths[key.resolver].expiry()
		if longPoll {
			expiry += 500 * time.Millisecond
		}
		e = queryEntry{
			sentAt:    now.UnixNano(),
			expiresAt: now.Add(expiry).UnixNano(),
			copies:    1,
			longPoll:  longPoll,
		}
	}
	q.pending[key] = e
	q.outstanding++
	q.outstandingAtomic.Store(int32(q.outstanding))
	if ps := q.ensurePathStateLocked(key.resolver); ps != nil {
		ps.inFlight.Add(1)
	}
}

func (q *queryTracker) answered(packet []byte, resolver *net.UDPAddr, localAddr string, now time.Time) {
	if resolver == nil {
		return
	}
	q.answeredAddrPort(packet, queryResolverEndpoint(resolver), localAddr, now)
}

func (q *queryTracker) answeredAddrPort(packet []byte, resolver netip.AddrPort, localAddr string, now time.Time) {
	if q == nil || len(packet) < 2 || !resolver.IsValid() {
		return
	}
	key := queryKey{binary.BigEndian.Uint16(packet[:2]), normalizeAddrPort(resolver), localAddr}
	nowNano := now.UnixNano()
	q.mu.Lock()
	defer q.mu.Unlock()
	e, ok := q.pending[key]
	if !ok {
		return
	}
	ps := q.pathStates[key.resolver]
	if ps != nil {
		ps.decInFlightLocked(1)
	}
	if rtt := time.Duration(nowNano - e.sentAt); rtt > 0 && !e.ambiguous && !e.longPoll {
		path, known := q.paths[key.resolver]
		if known || len(q.paths) < queryTrackerMaxEntries {
			path.observe(rtt)
			q.paths[key.resolver] = path
		}
		if ps != nil {
			ps.onAckLocked(rtt, nowNano)
		}
	}
	e.copies--
	q.outstanding--
	q.outstandingAtomic.Store(int32(q.outstanding))
	if e.copies <= 0 {
		delete(q.pending, key)
	} else {
		q.pending[key] = e
	}
	if q.firstSampleAtNs.Load() == 0 {
		q.firstSampleAtNs.Store(nowNano)
	}
	q.rotateLossBucketLocked(nowNano)
	q.curAnswered++
	q.sweepLocked(nowNano)
	q.updateRecentLossLocked(nowNano)
}

func (q *queryTracker) inFlightFast() int {
	if q == nil {
		return 0
	}
	n := int(q.outstandingAtomic.Load())
	if n < 0 {
		return 0
	}
	return n
}

func (q *queryTracker) inFlight(now time.Time) int {
	if q == nil {
		return 0
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	q.sweepLocked(now.UnixNano())
	return q.outstanding
}

func (q *queryTracker) sweepLocked(nowNano int64) {
	if nowNano < q.nextSweep {
		return
	}
	q.nextSweep = nowNano + int64(queryTrackerSweepGap)
	var expired uint64
	for key, e := range q.pending {
		if e.expiresAt < nowNano {
			q.outstanding -= e.copies
			if e.copies > 0 {
				expired += uint64(e.copies)
				if ps := q.pathStates[key.resolver]; ps != nil {
					ps.decInFlightLocked(int32(e.copies))
					ps.noteSweepLossLocked(e.copies, nowNano)
				}
			}
			delete(q.pending, key)
		}
	}
	if expired > 0 {
		q.outstandingAtomic.Store(int32(q.outstanding))
		if q.firstSampleAtNs.Load() == 0 {
			q.firstSampleAtNs.Store(nowNano)
		}
		q.rotateLossBucketLocked(nowNano)
		q.curExpired += expired
		q.lastExpiredAtNs.Store(nowNano)
		q.updateRecentLossLocked(nowNano)
	}
}

func (q *queryTracker) reset() {
	if q == nil {
		return
	}
	q.mu.Lock()
	clear(q.pending)
	clear(q.paths)
	clear(q.pathStates)
	q.pathSnap.Store(nil)
	q.outstanding = 0
	q.outstandingAtomic.Store(0)
	q.nextSweep = 0
	q.lossBucketStart = 0
	q.curAnswered = 0
	q.curExpired = 0
	q.prevAnswered = 0
	q.prevExpired = 0
	q.firstSampleAtNs.Store(0)
	q.lastExpiredAtNs.Store(0)
	q.recentLossPacked.Store(0)
	q.mu.Unlock()
}
