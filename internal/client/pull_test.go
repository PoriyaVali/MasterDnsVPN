package client

import (
	"encoding/binary"
	"net"
	"testing"
	"time"

	"masterdnsvpn-go/internal/arq"
	"masterdnsvpn-go/internal/config"
	Enums "masterdnsvpn-go/internal/enums"
	"masterdnsvpn-go/internal/mlq"
	VpnProto "masterdnsvpn-go/internal/vpnproto"
)

func dnsID(id uint16) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint16(b, id)
	return b
}

func TestQueryTrackerCountsAnswersAndCopies(t *testing.T) {
	q := newQueryTracker()
	now := time.Unix(1_700_000_000, 0)
	q.sent(dnsID(1), trackerResolver, "socket-a", now)
	q.sent(dnsID(1), trackerResolver, "socket-b", now) // the same query on a second socket
	q.sent(dnsID(2), trackerResolver, "socket-a", now)
	if n := q.inFlight(now); n != 3 {
		t.Fatalf("in flight = %d, want 3", n)
	}
	q.answered(dnsID(1), trackerResolver, "socket-a", now.Add(100*time.Millisecond))
	if n := q.inFlight(now.Add(100 * time.Millisecond)); n != 2 {
		t.Fatalf("in flight after one answer = %d, want 2", n)
	}
	q.answered(dnsID(99), trackerResolver, "socket-a", now) // not ours
	if n := q.inFlight(now.Add(100 * time.Millisecond)); n != 2 {
		t.Fatalf("an unknown answer changed the count to %d", n)
	}
	if q.paths[queryResolverEndpoint(trackerResolver)].srtt != 100*time.Millisecond {
		t.Fatalf("srtt = %v", q.paths[queryResolverEndpoint(trackerResolver)].srtt)
	}
}

func TestQueryTrackerForgetsLostQueries(t *testing.T) {
	q := newQueryTracker()
	now := time.Unix(1_700_000_000, 0)
	q.sent(dnsID(1), trackerResolver, "socket-a", now)
	q.answered(dnsID(1), trackerResolver, "socket-a", now.Add(100*time.Millisecond)) // srtt 100 ms
	q.sent(dnsID(2), trackerResolver, "socket-a", now)
	q.sent(dnsID(3), trackerResolver, "socket-a", now)
	// A lost query stops counting a few round trips later, so a lossy path
	// does not look permanently full.
	if n := q.inFlight(now.Add(2 * time.Second)); n != 0 {
		t.Fatalf("lost queries still in flight: %d", n)
	}
}

func TestQueryTrackerNilSafe(t *testing.T) {
	var q *queryTracker
	q.sent(dnsID(1), trackerResolver, "socket-a", time.Now())
	q.answered(dnsID(1), trackerResolver, "socket-a", time.Now())
	q.reset()
	if q.inFlight(time.Now()) != 0 {
		t.Fatal("nil tracker counted something")
	}
}

func TestPingIntervalKeepsPollingWhileStreamsAreOpen(t *testing.T) {
	cfg := config.ClientConfig{
		PingAggressiveIntervalSeconds: 0.1,
		PingLazyIntervalSeconds:       0.75,
		PingCooldownIntervalSeconds:   2,
		PingColdIntervalSeconds:       15,
		PingWarmThresholdSeconds:      8,
		PingCoolThresholdSeconds:      20,
		PingColdThresholdSeconds:      30,
		PingStreamIdleIntervalSeconds: 3,
		PingStreamIdleWindowSeconds:   120,
	}
	c := buildTestClientWithResolvers(cfg, "a")
	p := c.pingManager
	now := time.Unix(1_700_000_000, 0).UnixNano()
	idleFor := func(d time.Duration) {
		p.lastNonPingSentAt.Store(now - int64(d))
		p.lastNonPongReceivedAt.Store(now - int64(d))
	}

	idleFor(time.Minute)
	if got := p.nextInterval(now); got != 15*time.Second {
		t.Fatalf("idle with no streams: %v, want the cold 15s", got)
	}

	addStreams(c, 1)
	if got := p.nextInterval(now); got != 3*time.Second {
		t.Fatalf("idle with an open connection: %v, want 3s", got)
	}

	idleFor(5 * time.Minute)
	if got := p.nextInterval(now); got != 15*time.Second {
		t.Fatalf("past the window: %v, want the cold 15s", got)
	}

	idleFor(time.Second)
	if got := p.nextInterval(now); got != 100*time.Millisecond {
		t.Fatalf("active: %v, want the aggressive 100ms", got)
	}
}

func TestNotePulledDataSlowStart(t *testing.T) {
	cfg := config.ClientConfig{
		PullPipelineDepth: 8,
	}
	c := buildTestClientWithResolvers(cfg, "a")
	c.sessionReady = true
	c.queries = newQueryTracker()
	c.plannerQueue = make(chan plannerTask, 16)
	now := time.Unix(1_700_000_000, 0)

	// Non-data packets must not emit pulls.
	c.notePulledData(Enums.PACKET_PONG, now)
	if got := len(c.plannerQueue); got != 0 {
		t.Fatalf("non-data packet emitted %d pulls, want 0", got)
	}

	// Empty pipe grows by 2 pulls per received data packet.
	c.notePulledData(Enums.PACKET_STREAM_DATA, now)
	if got := len(c.plannerQueue); got != 2 {
		t.Fatalf("queued pulls = %d, want 2", got)
	}
	if got := c.pullsQueued.Load(); got != 2 {
		t.Fatalf("pullsQueued = %d, want 2", got)
	}

	// With depth-1 already in flight, only 1 pull is emitted (no overshoot).
	for i := 0; i < 5; i++ {
		c.queries.sent(dnsID(uint16(i)), trackerResolver, "socket-a", now)
	}
	c.notePulledData(Enums.PACKET_STREAM_RESEND, now)
	if got := len(c.plannerQueue); got != 3 {
		t.Fatalf("queued pulls near depth = %d, want 3", got)
	}
	if got := c.pullsQueued.Load(); got != 3 {
		t.Fatalf("pullsQueued near depth = %d, want 3", got)
	}

	// At depth, no more pulls are emitted.
	c.notePulledData(Enums.PACKET_STREAM_DATA, now)
	if got := len(c.plannerQueue); got != 3 {
		t.Fatalf("queued pulls at depth = %d, want 3", got)
	}
}

func TestMaybeSendSpeculativePull(t *testing.T) {
	cfg := config.ClientConfig{
		PullPipelineDepth:             8,
		PingAggressiveIntervalSeconds: 0.1,
		PingLazyIntervalSeconds:       0.75,
		PingCooldownIntervalSeconds:   2,
		PingColdIntervalSeconds:       15,
		PingWarmThresholdSeconds:      8,
		PingCoolThresholdSeconds:      20,
		PingColdThresholdSeconds:      30,
		PingStreamIdleIntervalSeconds: 3,
		PingStreamIdleWindowSeconds:   120,
	}
	c := buildTestClientWithResolvers(cfg, "a")
	c.sessionReady = true
	c.queries = newQueryTracker()
	c.plannerQueue = make(chan plannerTask, 8)

	idle := time.Now().Add(-time.Minute).UnixNano()
	c.pingManager.lastNonPingSentAt.Store(idle)
	c.pingManager.lastNonPongReceivedAt.Store(idle)

	appConn, peerConn := net.Pipe()
	defer appConn.Close()
	defer peerConn.Close()

	s := &Stream_client{
		client:   c,
		StreamID: 7,
		txQueue:  mlq.New[*clientStreamTXPacket](8),
	}
	a := arq.NewARQ(7, 1, s, peerConn, 512, nil, arq.Config{IsClient: true})
	s.Stream = a
	a.Start()
	defer a.Close("test done", arq.CloseOptions{Force: true})

	// Queue one outbound data packet so sn=0 is tracked in sndBuf.
	if _, err := appConn.Write([]byte("ping")); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	deadline := time.Now().Add(time.Second)
	for !a.HasPendingSequence(0) && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if !a.HasPendingSequence(0) {
		t.Fatal("ARQ did not track sequence 0")
	}
	// Drain the queued DATA packet so txQueue is empty when the ACK arrives.
	for {
		item, _, ok := s.PopNextTXPacket()
		if !ok {
			break
		}
		s.ReleaseTXPacket(item)
	}

	ackPkt := VpnProto.Packet{
		PacketType:  Enums.PACKET_STREAM_DATA_ACK,
		StreamID:    7,
		SequenceNum: 0,
	}

	// Fresh ACK on empty pipe emits exactly 1 single-copy speculative pull.
	if !c.consumeInboundStreamAck(Enums.PACKET_STREAM_DATA_ACK, ackPkt, s) {
		t.Fatal("expected fresh DATA_ACK to be handled")
	}
	if got := len(c.plannerQueue); got != 1 {
		t.Fatalf("queued speculative pulls = %d, want 1", got)
	}
	task := <-c.plannerQueue
	c.notePullSent()
	if task.opts.PacketType != Enums.PACKET_PING || task.dupCount != 1 || !task.pull {
		t.Fatalf("unexpected speculative pull task: %+v", task)
	}

	// Verify idle tunnel ping interval was not shortened by sendPull.
	if got := c.pingManager.nextInterval(time.Now().UnixNano()); got != 15*time.Second {
		t.Fatalf("idle interval after speculative pull = %v, want 15s", got)
	}

	// Duplicate ACK must not trigger a speculative pull.
	if c.consumeInboundStreamAck(Enums.PACKET_STREAM_DATA_ACK, ackPkt, s) {
		t.Fatal("duplicate DATA_ACK should return false")
	}
	if got := len(c.plannerQueue); got != 0 {
		t.Fatalf("duplicate ACK emitted %d pulls, want 0", got)
	}

	// Guard checks on maybeSendSpeculativePull directly.
	now := time.Now()
	c.queries.sent(dnsID(1), trackerResolver, "socket-a", now)
	c.maybeSendSpeculativePull(now, s)
	if got := len(c.plannerQueue); got != 0 {
		t.Fatalf("pull emitted with query in flight: %d", got)
	}
	c.queries.reset()

	c.pullsQueued.Store(1)
	c.maybeSendSpeculativePull(now, s)
	if got := len(c.plannerQueue); got != 0 {
		t.Fatalf("pull emitted with pullsQueued > 0: %d", got)
	}
	c.pullsQueued.Store(0)

	s.PushTXPacket(0, Enums.PACKET_STREAM_DATA, 1, 0, 0, 0, 0, []byte("x"))
	c.maybeSendSpeculativePull(now, s)
	if got := len(c.plannerQueue); got != 0 {
		t.Fatalf("pull emitted with queued TX work: %d", got)
	}
	for {
		item, _, ok := s.PopNextTXPacket()
		if !ok {
			break
		}
		s.ReleaseTXPacket(item)
	}

	s.MarkTerminal(now)
	c.maybeSendSpeculativePull(now, s)
	if got := len(c.plannerQueue); got != 0 {
		t.Fatalf("pull emitted on terminal stream: %d", got)
	}
}

func TestQueryTrackerRecentLossRatio(t *testing.T) {
	q := newQueryTracker()
	now := time.Unix(1_700_000_000, 0)

	if loss, samples := q.recentLossRatio(); loss != 0 || samples != 0 {
		t.Fatalf("initial loss = (%v, %d), want (0, 0)", loss, samples)
	}
	if q.isCleanLink(now.UnixNano()) {
		t.Fatal("fresh tracker must not report clean link")
	}

	// Prime srtt so expiry is 300ms.
	q.sent(dnsID(1), trackerResolver, "socket-a", now)
	q.answered(dnsID(1), trackerResolver, "socket-a", now.Add(50*time.Millisecond))

	// Send 10 queries: answer 8, let 2 expire.
	t0 := now.Add(100 * time.Millisecond)
	for i := uint16(10); i < 20; i++ {
		q.sent(dnsID(i), trackerResolver, "socket-a", t0)
	}
	for i := uint16(10); i < 18; i++ {
		q.answered(dnsID(i), trackerResolver, "socket-a", t0.Add(50*time.Millisecond))
	}
	// Advance past expiry (300ms) and trigger sweep via next answer.
	expAt := t0.Add(550 * time.Millisecond)
	q.sent(dnsID(30), trackerResolver, "socket-a", t0.Add(500*time.Millisecond))
	q.answered(dnsID(30), trackerResolver, "socket-a", expAt)

	loss, samples := q.recentLossRatio()
	if samples != 12 {
		t.Fatalf("samples = %d, want 12 (10 answered + 2 expired)", samples)
	}
	if loss < 0.16 || loss > 0.17 {
		t.Fatalf("loss = %.4f, want ~0.1666", loss)
	}
	if q.isCleanLink(expAt.UnixNano()) {
		t.Fatal("tracker with expired queries must not report clean link")
	}

	// At t0+2.6s (> 2s bucket rotation) after 100 clean answers: loss is 0,
	// samples == 100, but still within the 5s quiet window after expiry.
	tRot := t0.Add(2600 * time.Millisecond)
	for i := uint16(0); i < 100; i++ {
		q.sent(dnsID(1000+i), trackerResolver, "socket-a", tRot)
		q.answered(dnsID(1000+i), trackerResolver, "socket-a", tRot.Add(10*time.Millisecond))
	}
	loss, samples = q.recentLossRatio()
	if samples != 100 || loss != 0 {
		t.Fatalf("after 2s rotation got (loss=%.4f, samples=%d), want (0, 100)", loss, samples)
	}
	if q.isCleanLink(tRot.Add(10 * time.Millisecond).UnixNano()) {
		t.Fatal("must not report clean link within 5s quiet window after expiry")
	}

	// After 5s quiet window (t0+6.0s), link reports clean.
	tClean := t0.Add(6 * time.Second)
	if !q.isCleanLink(tClean.UnixNano()) {
		t.Fatal("expected clean link after 5s quiet window with 100 zero-loss samples")
	}

	// Verify reset clears loss telemetry and clean status.
	q.reset()
	if loss, samples := q.recentLossRatio(); loss != 0 || samples != 0 {
		t.Fatalf("loss after reset = (%v, %d), want (0, 0)", loss, samples)
	}
	if q.isCleanLink(tClean.UnixNano()) {
		t.Fatal("reset tracker must not report clean link")
	}
}
