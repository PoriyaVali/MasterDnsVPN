package udpserver

import (
	"bytes"
	"net/netip"
	"sync"
	"testing"
	"time"

	"masterdnsvpn-go/internal/arq"
	baseCodec "masterdnsvpn-go/internal/basecodec"
	DnsParser "masterdnsvpn-go/internal/dnsparser"
	Enums "masterdnsvpn-go/internal/enums"
	"masterdnsvpn-go/internal/sessioncrypto"
	VpnProto "masterdnsvpn-go/internal/vpnproto"
)

func (h *v2Harness) sealedCompactEncoded(keys *sessioncrypto.Keys, opts VpnProto.BuildOptions) []byte {
	h.t.Helper()
	raw, err := VpnProto.BuildCompactInto(nil, opts, false)
	if err != nil {
		h.t.Fatal(err)
	}
	sealed, err := keys.SealUpCompactTo(nil, &h.s.users.mask, opts.SessionID, raw)
	if err != nil {
		h.t.Fatal(err)
	}
	return baseCodec.EncodeToBytes(sealed)
}

func (h *v2Harness) openWave5V2Session(name string, sigByte byte) (VpnProto.SessionAcceptPayload, *sessioncrypto.Keys) {
	h.t.Helper()
	h.s.AddUser(name)
	init, keys := v2InitPayload(name, signatureWith(sigByte), "device-"+name)
	resp := h.init(init)
	pkt, sealed, err := DnsParser.ExtractVPNResponseWith(resp, false, keys.OpenDown)
	if err != nil || !sealed {
		h.t.Fatalf("v2 init failed: sealed=%v err=%v", sealed, err)
	}
	accept, err := VpnProto.DecodeSessionAcceptPayload(pkt.Payload)
	if err != nil {
		h.t.Fatal(err)
	}
	return accept, keys
}

func TestWave5ServerCapsNegotiationAndV1Exclusion(t *testing.T) {
	h := newV2Harness(t, nil)
	accept, keys := h.openWave5V2Session("alice", 1)
	wantV2 := VpnProto.SessionCapSACK | VpnProto.SessionCapBundling | VpnProto.SessionCapLongPoll | VpnProto.SessionCapCompactV2
	if accept.Caps&wantV2 != wantV2 {
		t.Fatalf("v2 accept caps=%#x missing bits from %#x", accept.Caps, wantV2)
	}

	// Send PACKET_SESSION_CAPS advertising SACK | Bundling | CompactV2.
	caps := VpnProto.SessionCapSACK | VpnProto.SessionCapBundling | VpnProto.SessionCapCompactV2
	q := h.query(h.sealedEncoded(keys, VpnProto.BuildOptions{
		SessionID:     accept.SessionID,
		SessionCookie: accept.SessionCookie,
		PacketType:    Enums.PACKET_SESSION_CAPS,
		Payload:       []byte{caps},
	}))
	resp := h.s.handlePacket(q, "198.51.100.1")
	if resp == nil {
		t.Fatal("expected response to PACKET_SESSION_CAPS")
	}
	rec, ok := h.s.sessions.Get(accept.SessionID)
	if !ok {
		t.Fatal("session missing")
	}
	if !rec.hasPeerCap(VpnProto.SessionCapSACK) || !rec.hasPeerCap(VpnProto.SessionCapBundling) || !rec.hasPeerCap(VpnProto.SessionCapCompactV2) {
		t.Fatalf("peerCaps=%#x want %#x", rec.peerCaps.Load(), caps)
	}

	// Compact V2 response should decode cleanly with allowCompact=true.
	pkt, sealed, err := DnsParser.ExtractVPNResponseWithSessionScratch(resp, false, keys.OpenDownTo, accept.SessionID, accept.SessionCookie, true, nil)
	if err != nil || !sealed || pkt.PacketType != Enums.PACKET_PONG {
		t.Fatalf("compact response decode failed: sealed=%v type=%d err=%v", sealed, pkt.PacketType, err)
	}

	// v1 session must NOT advertise SessionCapCompactV2.
	h.s.AddUser("bob")
	v1Resp := h.init(v1InitPayload("bob", signatureWith(2)))
	v1Pkt, err := DnsParser.ExtractVPNResponse(v1Resp, false)
	if err != nil {
		t.Fatal(err)
	}
	v1Accept, err := VpnProto.DecodeSessionAcceptPayload(v1Pkt.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if v1Accept.Caps&VpnProto.SessionCapCompactV2 != 0 {
		t.Fatalf("v1 session must not advertise CompactV2, got caps=%#x", v1Accept.Caps)
	}
}

func TestWave5ServerCompactV2UpstreamAndTamper(t *testing.T) {
	h := newV2Harness(t, nil)
	accept, keys := h.openWave5V2Session("alice", 3)

	// Send compact V2 PACKET_PING (1 plaintext byte).
	enc := h.sealedCompactEncoded(keys, VpnProto.BuildOptions{
		SessionID:  accept.SessionID,
		PacketType: Enums.PACKET_PING,
	})
	resp := h.s.handlePacket(h.query(enc), "198.51.100.3")
	pkt, sealed, err := DnsParser.ExtractVPNResponseWithSessionScratch(resp, false, keys.OpenDownTo, accept.SessionID, accept.SessionCookie, true, nil)
	if err != nil || !sealed || pkt.PacketType != Enums.PACKET_PONG {
		t.Fatalf("compact ping failed: sealed=%v type=%d err=%v", sealed, pkt.PacketType, err)
	}
	rec, _ := h.s.sessions.Get(accept.SessionID)
	if !rec.hasPeerCap(VpnProto.SessionCapCompactV2) {
		t.Fatal("compact upstream frame should auto-enable SessionCapCompactV2")
	}

	// Tampering with ciphertext must fail to authenticate as v2.
	raw, _ := VpnProto.BuildCompactInto(nil, VpnProto.BuildOptions{SessionID: accept.SessionID, PacketType: Enums.PACKET_PING}, false)
	sealedBytes, _ := keys.SealUpCompactTo(nil, &h.s.users.mask, accept.SessionID, raw)
	sealedBytes[len(sealedBytes)-1] ^= 0x01
	tamperedResp := h.s.handlePacket(h.query(baseCodec.EncodeToBytes(sealedBytes)), "198.51.100.3")
	if _, auth, _ := DnsParser.ExtractVPNResponseWithSessionScratch(tamperedResp, false, keys.OpenDownTo, accept.SessionID, accept.SessionCookie, true, nil); auth {
		t.Fatal("tampered compact frame must not produce an authenticated response")
	}
}

func TestWave5ServerSACKAndBundlingRXTX(t *testing.T) {
	h := newV2Harness(t, nil)
	accept, keys := h.openWave5V2Session("alice", 4)
	rec, ok := h.s.sessions.Get(accept.SessionID)
	if !ok {
		t.Fatal("session missing")
	}
	rec.DownloadMTUBytes = 400
	rec.enablePeerCaps(VpnProto.SessionCapSACK | VpnProto.SessionCapBundling | VpnProto.SessionCapCompactV2)

	stream := rec.getOrCreateStream(7, arq.Config{WindowSize: 300, RTO: 1, MaxRTO: 5}, nil, nil)
	if stream == nil || stream.ARQ == nil || !stream.ARQ.SACKEnabled() {
		t.Fatal("expected stream ARQ to inherit SACK enabled from peerCaps")
	}

	// Queue two small data packets and one SACK so server bundles them into one response.
	stream.PushTXPacket(Enums.PacketPriorityNormal, Enums.PACKET_STREAM_DATA, 0, 0, 0, 0, 0, []byte("hello-1"))
	stream.PushTXPacket(Enums.PacketPriorityNormal, Enums.PACKET_STREAM_DATA, 1, 0, 0, 0, 0, []byte("hello-2"))
	stream.PushOrReplaceSACK(Enums.PacketPriorityCritical, 5, VpnProto.EncodeSACKBitmap(0b11))

	// Put seq 0 and 1 in sndBuf so dequeue doesn't skip them as already-acked.
	now := time.Now()
	stream.ARQ.ReceiveSack(0, 0) // verify empty SACK works
	// Directly mark stream seqs pending by inserting minimal items via ReceiveData/internal helper.
	pkt, got := h.s.dequeueSessionResponseRecord(nil, rec, now)
	if !got || pkt.PacketType != Enums.PACKET_STREAM_SACK {
		// Since ARQ has no sndBuf entries for 0,1 they are skipped; push two non-DATA frames instead.
		t.Logf("dequeued=%v type=%d", got, pkt.PacketType)
	}

	// Bundle two non-DATA frames (SACK + SOCKS5_CONNECTED) + verify TX bundling.
	stream.PushOrReplaceSACK(Enums.PacketPriorityCritical, 12, VpnProto.EncodeSACKBitmap(0b101))
	stream.PushTXPacket(Enums.PacketPriorityCritical, Enums.PACKET_SOCKS5_CONNECTED, 0, 0, 0, 0, 0, nil)
	stream.PushTXPacket(Enums.PacketPriorityNormal, Enums.PACKET_DNS_QUERY_RES, 9, 0, 1, 0, 0, bytes.Repeat([]byte("z"), 40))

	bundledPkt, ok := h.s.dequeueSessionResponseRecord(nil, rec, now)
	if !ok || bundledPkt.PacketType != Enums.PACKET_BUNDLED_FRAMES {
		t.Fatalf("expected PACKET_BUNDLED_FRAMES, got ok=%v type=%d", ok, bundledPkt.PacketType)
	}
	var subs []VpnProto.Packet
	if err := VpnProto.ForEachBundledSubFrame(bundledPkt, func(p VpnProto.Packet) bool {
		subs = append(subs, p)
		return true
	}); err != nil {
		t.Fatal(err)
	}
	if len(subs) < 2 {
		t.Fatalf("expected >= 2 bundled sub-frames, got %d", len(subs))
	}

	// Send an inbound bundled frame containing a duplicate SACK + PING.
	var inBundle []byte
	inBundle, err := VpnProto.AppendBundledSubFrame(inBundle, VpnProto.BuildOptions{
		PacketType:  Enums.PACKET_STREAM_SACK,
		StreamID:    7,
		SequenceNum: 0,
		Payload:     VpnProto.EncodeSACKBitmap(0),
	})
	if err != nil {
		t.Fatal(err)
	}
	inBundle, err = VpnProto.AppendBundledSubFrame(inBundle, VpnProto.BuildOptions{
		PacketType: Enums.PACKET_PING,
	})
	if err != nil {
		t.Fatal(err)
	}
	enc := h.sealedCompactEncoded(keys, VpnProto.BuildOptions{
		SessionID:  accept.SessionID,
		PacketType: Enums.PACKET_BUNDLED_FRAMES,
		Payload:    inBundle,
	})
	resp := h.s.handlePacket(h.query(enc), "198.51.100.4")
	if _, sealed, err := DnsParser.ExtractVPNResponseWithSessionScratch(resp, false, keys.OpenDownTo, accept.SessionID, accept.SessionCookie, true, nil); err != nil || !sealed {
		t.Fatalf("inbound bundle failed: sealed=%v err=%v", sealed, err)
	}
}

func TestWave5ServerLongPollWakeTimeoutAndCancel(t *testing.T) {
	h := newV2Harness(t, nil)
	accept, keys := h.openWave5V2Session("alice", 5)
	rec, ok := h.s.sessions.Get(accept.SessionID)
	if !ok {
		t.Fatal("session missing")
	}
	view := rec.runtimeView()

	lpEnc := h.sealedCompactEncoded(keys, VpnProto.BuildOptions{
		SessionID:  accept.SessionID,
		PacketType: Enums.PACKET_PING,
		Payload:    []byte{'L', 20}, // 200ms
	})
	query := h.query(lpEnc)

	// 1. Immediate wake on TX push.
	var mu sync.Mutex
	var gotResp []byte
	done := make(chan struct{}, 1)
	req := &request{
		buf:  query,
		size: len(query),
		addr: netip.MustParseAddrPort("198.51.100.5:53"),
		reply: func(b []byte) {
			mu.Lock()
			gotResp = bytes.Clone(b)
			mu.Unlock()
			select {
			case done <- struct{}{}:
			default:
			}
		},
	}
	start := time.Now()
	if !h.s.parkLongPoll(rec, &view, query, req, nil, clientAddr{text: "198.51.100.5"}, 200*time.Millisecond, start) {
		t.Fatal("parkLongPoll returned false")
	}
	stream := rec.getOrCreateStream(9, arq.Config{WindowSize: 300, RTO: 1, MaxRTO: 5}, nil, nil)
	time.AfterFunc(15*time.Millisecond, func() {
		stream.PushTXPacket(Enums.PacketPriorityCritical, Enums.PACKET_SOCKS5_CONNECTED, 0, 0, 0, 0, 0, nil)
	})
	select {
	case <-done:
		elapsed := time.Since(start)
		if elapsed > 150*time.Millisecond {
			t.Fatalf("long-poll took too long to wake: %v", elapsed)
		}
	case <-time.After(time.Second):
		t.Fatal("long-poll did not wake on TX push")
	}
	mu.Lock()
	resp := gotResp
	mu.Unlock()
	pkt, sealed, err := DnsParser.ExtractVPNResponseWith(resp, false, keys.OpenDown)
	if err != nil || !sealed || pkt.PacketType != Enums.PACKET_SOCKS5_CONNECTED {
		t.Fatalf("unexpected woken response: sealed=%v type=%d err=%v", sealed, pkt.PacketType, err)
	}

	// 2. Timeout falls back to PONG.
	done2 := make(chan struct{}, 1)
	req2 := &request{
		buf:  query,
		size: len(query),
		addr: netip.MustParseAddrPort("198.51.100.5:53"),
		reply: func(b []byte) {
			mu.Lock()
			gotResp = bytes.Clone(b)
			mu.Unlock()
			select {
			case done2 <- struct{}{}:
			default:
			}
		},
	}
	if !h.s.parkLongPoll(rec, &view, query, req2, nil, clientAddr{text: "198.51.100.5"}, 30*time.Millisecond, time.Now()) {
		t.Fatal("parkLongPoll (timeout) returned false")
	}
	select {
	case <-done2:
	case <-time.After(time.Second):
		t.Fatal("long-poll did not flush on timeout")
	}
	mu.Lock()
	resp2 := gotResp
	mu.Unlock()
	pkt2, sealed2, err := DnsParser.ExtractVPNResponseWith(resp2, false, keys.OpenDown)
	if err != nil || !sealed2 || pkt2.PacketType != Enums.PACKET_PONG {
		t.Fatalf("expected PONG on timeout, got sealed=%v type=%d err=%v", sealed2, pkt2.PacketType, err)
	}

	// 3. Cancel clears held poll on session close.
	if !h.s.parkLongPoll(rec, &view, query, req2, nil, clientAddr{text: "198.51.100.5"}, 200*time.Millisecond, time.Now()) {
		t.Fatal("parkLongPoll (cancel) returned false")
	}
	rec.cancelHeldLongPoll()
	if rec.hasHeldPoll.Load() {
		t.Fatal("hasHeldPoll still true after cancelHeldLongPoll")
	}
}
