package client

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	baseCodec "masterdnsvpn-go/internal/basecodec"
	"masterdnsvpn-go/internal/client/handlers"
	"masterdnsvpn-go/internal/compression"
	DnsParser "masterdnsvpn-go/internal/dnsparser"
	Enums "masterdnsvpn-go/internal/enums"
	"masterdnsvpn-go/internal/sessioncrypto"
	VpnProto "masterdnsvpn-go/internal/vpnproto"
)

func TestWave5SACKCoalescingAndInboundAck(t *testing.T) {
	c := v2Client(t, "auto")
	c.sessionID = 7
	c.sessionCookie = 11
	c.serverCaps.Store(uint32(VpnProto.SessionCapSACK))

	c1, c2 := net.Pipe()
	defer c2.Close()
	s := c.new_stream(1, c1, nil)
	defer s.Close()

	// PushOrReplaceSACK replaces any previously queued SACK for the same stream.
	if !s.PushOrReplaceSACK(Enums.PacketPriorityCritical, 10, []byte{0x01}) {
		t.Fatal("first PushOrReplaceSACK failed")
	}
	if !s.PushOrReplaceSACK(Enums.PacketPriorityCritical, 12, []byte{0x05}) {
		t.Fatal("second PushOrReplaceSACK failed")
	}
	if got := s.txQueue.FastSize(); got != 1 {
		t.Fatalf("expected 1 coalesced SACK in queue, got %d", got)
	}
	pkt, prio, ok := s.PopNextTXPacket()
	if !ok || pkt == nil {
		t.Fatal("expected SACK packet")
	}
	defer s.ReleaseTXPacket(pkt)
	if pkt.PacketType != Enums.PACKET_STREAM_SACK || pkt.SequenceNum != 12 || !bytes.Equal(pkt.Payload, []byte{0x05}) {
		t.Fatalf("unexpected coalesced SACK: type=%d seq=%d payload=%x", pkt.PacketType, pkt.SequenceNum, pkt.Payload)
	}
	if prio != Enums.NormalizePacketPriority(Enums.PACKET_STREAM_SACK, Enums.PacketPriorityCritical) {
		t.Fatalf("unexpected SACK priority %d", prio)
	}

	// consumeInboundStreamAck handles PACKET_STREAM_SACK and returns true even for duplicates.
	sackPkt := VpnProto.Packet{
		SessionID:      c.sessionID,
		SessionCookie:  c.sessionCookie,
		PacketType:     Enums.PACKET_STREAM_SACK,
		StreamID:       s.StreamID,
		HasStreamID:    true,
		SequenceNum:    0,
		HasSequenceNum: true,
		Payload:        VpnProto.EncodeSACKBitmap(0x03),
	}
	if !c.consumeInboundStreamAck(Enums.PACKET_STREAM_SACK, sackPkt, s) {
		t.Fatal("consumeInboundStreamAck returned false for first SACK")
	}
	if !c.consumeInboundStreamAck(Enums.PACKET_STREAM_SACK, sackPkt, s) {
		t.Fatal("consumeInboundStreamAck returned false for duplicate SACK")
	}
}

func TestWave5BundledFramesInboundDispatch(t *testing.T) {
	c := v2Client(t, "auto")
	c.sessionID = 3
	c.sessionCookie = 9
	c.sessionReady = true
	c.cfg.PullPipelineDepth = 16
	c.plannerQueue = make(chan plannerTask, 8)
	c.queries = newQueryTracker()
	c.serverCaps.Store(uint32(VpnProto.SessionCapSACK | VpnProto.SessionCapBundling))

	c1, c2 := net.Pipe()
	defer c2.Close()
	s := c.new_stream(5, c1, nil)
	defer s.Close()

	var bundle []byte
	var err error
	bundle, err = VpnProto.AppendBundledSubFrame(bundle, VpnProto.BuildOptions{
		PacketType:      Enums.PACKET_STREAM_DATA,
		StreamID:        s.StreamID,
		SequenceNum:     0,
		CompressionType: compression.TypeOff,
		Payload:         []byte("alpha"),
	})
	if err != nil {
		t.Fatal(err)
	}
	bundle, err = VpnProto.AppendBundledSubFrame(bundle, VpnProto.BuildOptions{
		PacketType:      Enums.PACKET_STREAM_DATA,
		StreamID:        s.StreamID,
		SequenceNum:     1,
		CompressionType: compression.TypeOff,
		Payload:         []byte("beta"),
	})
	if err != nil {
		t.Fatal(err)
	}
	bundle, err = VpnProto.AppendBundledSubFrame(bundle, VpnProto.BuildOptions{
		PacketType:      Enums.PACKET_STREAM_SACK,
		StreamID:        s.StreamID,
		SequenceNum:     0,
		CompressionType: compression.TypeOff,
		Payload:         []byte{0x01},
	})
	if err != nil {
		t.Fatal(err)
	}

	outer := VpnProto.Packet{
		SessionID:     c.sessionID,
		SessionCookie: c.sessionCookie,
		PacketType:    Enums.PACKET_BUNDLED_FRAMES,
		Payload:       bundle,
	}
	if err := handlers.Dispatch(c, outer, nil); err != nil {
		t.Fatalf("handlers.Dispatch bundled failed: %v", err)
	}
	// NotePulledData should have fired once for the bundle (burst of 2 pulls queued).
	if got := len(c.plannerQueue); got != 2 {
		t.Fatalf("expected 2 pulls from single NotePulledData call on bundle, got %d", got)
	}
	// Both data frames should be delivered in order to the stream peer.
	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	var got bytes.Buffer
	buf := make([]byte, 32)
	for got.Len() < len("alphabeta") {
		n, err := c2.Read(buf)
		if n > 0 {
			got.Write(buf[:n])
		}
		if err != nil {
			t.Fatalf("reading bundled stream data failed after %q: %v", got.String(), err)
		}
	}
	if got.String() != "alphabeta" {
		t.Fatalf("unexpected bundled payload %q, want %q", got.String(), "alphabeta")
	}
	// Wait briefly for the async rxLoop to push the coalesced SACK.
	deadline := time.Now().Add(time.Second)
	for s.txQueue.FastSize() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if s.txQueue.FastSize() == 0 {
		t.Fatal("expected bundled data frames to enqueue ACK/SACK on stream")
	}
}

func TestWave5CompactV2RoundTripAndLegacyFallback(t *testing.T) {
	c := v2Client(t, "auto")
	c.sessionID = 5
	c.sessionCookie = 42
	c.responseMode = mtuProbeBase64Reply
	initPayload, _, _, keys, err := c.buildSessionInitPayload()
	if err != nil {
		t.Fatal(err)
	}
	c.sessionKeys.Store(keys)
	serverKeys, err := sessioncrypto.DeriveKeys(
		sessioncrypto.DeriveUserKey([]byte(testSecret), testUUID),
		initPayload[:sessionInitPayloadSize],
		sessioncrypto.DeviceHash("phone-1"),
	)
	if err != nil {
		t.Fatal(err)
	}
	mask := sessioncrypto.DeriveMaskKey([]byte(testSecret))

	// Compact V2 active.
	c.serverCaps.Store(uint32(VpnProto.SessionCapCompactV2 | VpnProto.SessionCapSACK | VpnProto.SessionCapBundling | VpnProto.SessionCapLongPoll))
	if !c.usingCompactV2() {
		t.Fatal("expected usingCompactV2() == true")
	}
	if got := c.negotiatedWave5Caps(); got != (VpnProto.SessionCapCompactV2 | VpnProto.SessionCapSACK | VpnProto.SessionCapBundling | VpnProto.SessionCapLongPoll) {
		t.Fatalf("unexpected negotiatedWave5Caps: %#x", got)
	}

	opts := VpnProto.BuildOptions{
		SessionID:       c.sessionID,
		SessionCookie:   c.sessionCookie,
		PacketType:      Enums.PACKET_STREAM_DATA,
		StreamID:        2,
		SequenceNum:     7,
		CompressionType: compression.TypeOff,
		Payload:         []byte("compact-upload-payload"),
	}
	var scratch txEncodeScratch
	enc, err := c.buildEncodedAutoInto(&scratch, opts)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := baseCodec.Decode(enc)
	if err != nil {
		t.Fatal(err)
	}
	sid, compact, ok := sessioncrypto.PeekRouteMode(&mask, wire)
	if !ok || !compact || sid != c.sessionID {
		t.Fatalf("PeekRouteMode got sid=%d compact=%v ok=%v; want sid=%d compact=true ok=true", sid, compact, ok, c.sessionID)
	}
	pt, ok := serverKeys.OpenUp(wire)
	if !ok {
		t.Fatal("server failed to OpenUp compact frame")
	}
	parsed, err := VpnProto.ParseCompactInflated(sid, c.sessionCookie, pt)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.PacketType != opts.PacketType || parsed.StreamID != opts.StreamID || parsed.SequenceNum != opts.SequenceNum || !bytes.Equal(parsed.Payload, opts.Payload) {
		t.Fatalf("compact upstream mismatch: %+v", parsed)
	}

	// Downstream compact V2 decode via decodeInboundWithScratch.
	downRaw, err := VpnProto.BuildCompactAutoInto(nil, VpnProto.BuildOptions{
		PacketType:      Enums.PACKET_STREAM_DATA,
		StreamID:        2,
		SequenceNum:     9,
		CompressionType: compression.TypeOff,
		Payload:         []byte("compact-download-payload"),
	}, 1024, true)
	if err != nil {
		t.Fatal(err)
	}
	sealedDown, err := serverKeys.SealDown(downRaw)
	if err != nil {
		t.Fatal(err)
	}
	qPacket, err := c.buildTunnelTXTQueryRaw("a.example", opts)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := DnsParser.BuildSealedVPNResponsePacket(qPacket, "a.example", sealedDown, true)
	if err != nil {
		t.Fatal(err)
	}
	var exScratch DnsParser.ExtractScratch
	gotDown, trusted, err := c.decodeInboundWithScratch(resp, &exScratch)
	if err != nil || !trusted {
		t.Fatalf("decodeInboundWithScratch failed: trusted=%v err=%v", trusted, err)
	}
	if gotDown.StreamID != 2 || gotDown.SequenceNum != 9 || string(gotDown.Payload) != "compact-download-payload" {
		t.Fatalf("unexpected downstream compact packet: %+v", gotDown)
	}

	// Legacy fallback when serverCaps == 0.
	c.serverCaps.Store(0)
	if c.usingCompactV2() {
		t.Fatal("expected usingCompactV2() == false when serverCaps == 0")
	}
	if c.negotiatedWave5Caps() != 0 {
		t.Fatalf("expected negotiatedWave5Caps() == 0, got %#x", c.negotiatedWave5Caps())
	}
	lp, err := c.longPollPingPayload(15)
	if err != nil {
		t.Fatal(err)
	}
	if len(lp) != 0 {
		t.Fatalf("expected empty V2 standard ping payload when SessionCapLongPoll absent, got %x", lp)
	}
	encLegacy, err := c.buildEncodedAutoInto(&scratch, opts)
	if err != nil {
		t.Fatal(err)
	}
	wireLegacy, err := baseCodec.Decode(encLegacy)
	if err != nil {
		t.Fatal(err)
	}
	sidLegacy, compactLegacy, ok := sessioncrypto.PeekRouteMode(&mask, wireLegacy)
	if !ok || compactLegacy || sidLegacy != c.sessionID {
		t.Fatalf("expected legacy non-compact route marker, got sid=%d compact=%v ok=%v", sidLegacy, compactLegacy, ok)
	}
}

func TestWave5LongPollExcludesRTTFromQueryTrackerAndBalancer(t *testing.T) {
	resolver := netip.MustParseAddrPort("127.0.0.1:5353")
	t0 := time.Now()

	// queryTracker RTT exclusion + expiry extension.
	q := newQueryTracker()
	pkt1 := make([]byte, 12)
	binary.BigEndian.PutUint16(pkt1[:2], 101)
	q.sentAddrPortWithOptions(pkt1, resolver, "127.0.0.1:40000", t0, false)
	q.answeredAddrPort(pkt1, resolver, "127.0.0.1:40000", t0.Add(20*time.Millisecond))

	pkt2 := make([]byte, 12)
	binary.BigEndian.PutUint16(pkt2[:2], 102)
	q.sentAddrPortWithOptions(pkt2, resolver, "127.0.0.1:40000", t0.Add(30*time.Millisecond), true)
	q.mu.Lock()
	lpKey := queryKey{id: 102, resolver: resolver, localAddr: "127.0.0.1:40000"}
	lpEntry := q.pending[lpKey]
	stdExpiry := q.paths[resolver].expiry()
	q.mu.Unlock()
	if gotExpiry := time.Unix(0, lpEntry.expiresAt).Sub(t0.Add(30 * time.Millisecond)); gotExpiry != stdExpiry+500*time.Millisecond {
		t.Fatalf("expected long-poll expiry %v, got %v", stdExpiry+500*time.Millisecond, gotExpiry)
	}
	q.answeredAddrPort(pkt2, resolver, "127.0.0.1:40000", t0.Add(280*time.Millisecond))

	q.mu.Lock()
	srtt := q.paths[resolver].srtt
	ps := q.pathStates[resolver]
	q.mu.Unlock()
	if srtt != 20*time.Millisecond {
		t.Fatalf("long-poll polluted queryTracker srtt: got %v, want 20ms", srtt)
	}
	if ps.srttMicros.Load() != uint64((20*time.Millisecond)/time.Microsecond) {
		t.Fatalf("long-poll polluted path congestion srttMicros: got %d, want 20000", ps.srttMicros.Load())
	}

	// Balancer RTT exclusion while still crediting success.
	c := v2Client(t, "auto")
	conns := c.balancer.Pool().AllConnections()
	if len(conns) == 0 {
		t.Fatal("expected at least one connection in test balancer")
	}
	key := conns[0].Key
	c.balancer.TrackResolverSendAddrPortWithOptions(pkt1, resolver, "127.0.0.1:40000", key, t0, 2*time.Second, false)
	c.balancer.TrackResolverSuccessAddrPort(pkt1, resolver, "127.0.0.1:40000", t0.Add(20*time.Millisecond), 0)

	c.balancer.TrackResolverSendAddrPortWithOptions(pkt2, resolver, "127.0.0.1:40000", key, t0.Add(30*time.Millisecond), 2*time.Second, true)
	c.balancer.TrackResolverSuccessAddrPort(pkt2, resolver, "127.0.0.1:40000", t0.Add(280*time.Millisecond), 0)

	stats := c.balancer.statsForKey(key)
	if stats == nil {
		t.Fatal("expected balancer stats for key")
	}
	if got := stats.acked.Load(); got != 2 {
		t.Fatalf("expected 2 acked replies (including long-poll), got %d", got)
	}
	if gotCount := stats.rttCount.Load(); gotCount != 1 {
		t.Fatalf("expected only 1 RTT sample (excluding long-poll), got %d", gotCount)
	}
}
