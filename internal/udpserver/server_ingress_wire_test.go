package udpserver

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	baseCodec "masterdnsvpn-go/internal/basecodec"
	"masterdnsvpn-go/internal/config"
	DnsParser "masterdnsvpn-go/internal/dnsparser"
	Enums "masterdnsvpn-go/internal/enums"
	"masterdnsvpn-go/internal/logger"
	"masterdnsvpn-go/internal/security"
	"masterdnsvpn-go/internal/sessioncrypto"
	VpnProto "masterdnsvpn-go/internal/vpnproto"
)

func TestHandlePacketWithScratchParityAndIsolation(t *testing.T) {
	h := newV2Harness(t, nil)
	h.s.users.add("alice")
	accept, keys := h.openV2Session("alice", 0x42)

	ws := newWorkerScratch()
	respBuf := make([]byte, 0, 1536)
	from := clientAddr{addr: netip.MustParseAddr("198.51.100.7")}

	// 1. Active V2 PACKET_PING parity.
	pingQuery := h.query(h.sealedEncoded(keys, VpnProto.BuildOptions{
		SessionID:     accept.SessionID,
		SessionCookie: accept.SessionCookie,
		PacketType:    Enums.PACKET_PING,
	}))
	parsedPing, err := DnsParser.ParseDNSRequestLite(pingQuery)
	if err != nil {
		t.Fatal(err)
	}
	wireResp := append([]byte(nil), h.s.handlePacketWithScratch(&ws, respBuf[:0], pingQuery, from)...)
	liteResp := h.s.handleParsedPacket(nil, pingQuery, parsedPing, nil, from)
	wirePkt, wireSealed, err := DnsParser.ExtractVPNResponseWith(wireResp, false, keys.OpenDown)
	if err != nil || !wireSealed {
		t.Fatalf("wire ping decode: sealed=%v err=%v", wireSealed, err)
	}
	litePkt, liteSealed, err := DnsParser.ExtractVPNResponseWith(liteResp, false, keys.OpenDown)
	if err != nil || !liteSealed {
		t.Fatalf("lite ping decode: sealed=%v err=%v", liteSealed, err)
	}
	if wirePkt.PacketType != litePkt.PacketType || wirePkt.PacketType != Enums.PACKET_PONG {
		t.Fatalf("ping reply mismatch: wire=%d lite=%d", wirePkt.PacketType, litePkt.PacketType)
	}

	// 2. Active V2 PACKET_STREAM_DATA parity (create stream 1 first).
	record, ok := h.s.sessions.Get(accept.SessionID)
	if !ok {
		t.Fatal("missing session")
	}
	stream := record.getOrCreateStream(1, h.s.streamARQConfig(record.DownloadCompression), nil, h.s.log)
	if stream == nil {
		t.Fatal("failed to create stream")
	}
	dataQuery := h.query(h.sealedEncoded(keys, VpnProto.BuildOptions{
		SessionID:     accept.SessionID,
		SessionCookie: accept.SessionCookie,
		PacketType:    Enums.PACKET_STREAM_DATA,
		StreamID:      1,
		SequenceNum:   0,
		Payload:       []byte("hello-wire-fastpath"),
	}))
	if resp := h.s.handlePacketWithScratch(&ws, respBuf[:0], dataQuery, from); len(resp) == 0 {
		t.Fatal("expected response to stream data")
	}

	// 3. PACKET_PACKED_CONTROL_BLOCKS containing DATA_ACK + PING.
	var packedPayload []byte
	packedPayload = VpnProto.AppendPackedControlBlock(packedPayload, Enums.PACKET_STREAM_DATA_ACK, 1, 0, 0, 0)
	packedPayload = VpnProto.AppendPackedControlBlock(packedPayload, Enums.PACKET_PING, 0, 0, 0, 0)
	packedQuery := h.query(h.sealedEncoded(keys, VpnProto.BuildOptions{
		SessionID:     accept.SessionID,
		SessionCookie: accept.SessionCookie,
		PacketType:    Enums.PACKET_PACKED_CONTROL_BLOCKS,
		Payload:       packedPayload,
	}))
	if resp := h.s.handlePacketWithScratch(&ws, respBuf[:0], packedQuery, from); len(resp) == 0 {
		t.Fatal("expected response to packed control blocks")
	}

	// 4. Non-hot packet (PACKET_DNS_QUERY_REQ) payload must NOT alias ws.openBuf across subsequent queries.
	dnsPayload := []byte("dns-query-payload-must-stay-intact-1234567890")
	vpnPkt, _, sealed, _, err := h.s.parseTunnelLabelsBytes(&ws, tunnelLabelsBytes(t, h, h.query(h.sealedEncoded(keys, VpnProto.BuildOptions{
		SessionID:      accept.SessionID,
		SessionCookie:  accept.SessionCookie,
		PacketType:     Enums.PACKET_DNS_QUERY_REQ,
		SequenceNum:    7,
		TotalFragments: 2,
		FragmentID:     0,
		Payload:        dnsPayload,
	}))))
	if err != nil || !sealed {
		t.Fatalf("parseTunnelLabelsBytes dns: sealed=%v err=%v", sealed, err)
	}
	// Overwrite ws.openBuf via another sealed packet immediately.
	overwriteQuery := h.query(h.sealedEncoded(keys, VpnProto.BuildOptions{
		SessionID:     accept.SessionID,
		SessionCookie: accept.SessionCookie,
		PacketType:    Enums.PACKET_STREAM_DATA,
		StreamID:      1,
		SequenceNum:   1,
		Payload:       bytes.Repeat([]byte("Z"), len(dnsPayload)),
	}))
	if _, _, _, _, err := h.s.parseTunnelLabelsBytes(&ws, tunnelLabelsBytes(t, h, overwriteQuery)); err != nil {
		t.Fatalf("overwrite parseTunnelLabelsBytes: %v", err)
	}
	if !bytes.Equal(vpnPkt.Payload, dnsPayload) {
		t.Fatalf("DNS payload aliased ws.openBuf: got %q, want %q", vpnPkt.Payload, dnsPayload)
	}

	// 5. Cold path parity: unauthorized domain, unsupported qtype with/without nxdomainBelowTunnel, empty qname, orphan sealed frame.
	compareRCodes := func(name string, q []byte, s *Server) {
		t.Helper()
		parsed, parseErr := DnsParser.ParseDNSRequestLite(q)
		wireR := append([]byte(nil), s.handlePacketWithScratch(&ws, respBuf[:0], q, from)...)
		liteR := s.handleParsedPacket(nil, q, parsed, parseErr, from)
		wPkt, err1 := DnsParser.ParsePacketLite(wireR)
		lPkt, err2 := DnsParser.ParsePacketLite(liteR)
		if (err1 != nil) != (err2 != nil) {
			t.Fatalf("%s: err mismatch wire=%v lite=%v", name, err1, err2)
		}
		if err1 == nil && wPkt.Header.RCode != lPkt.Header.RCode {
			t.Fatalf("%s: rcode mismatch wire=%d lite=%d", name, wPkt.Header.RCode, lPkt.Header.RCode)
		}
	}

	unauthQ, err := DnsParser.BuildTXTQuestionPacket("sub.other.example", Enums.DNS_RECORD_TYPE_TXT, 512)
	if err != nil {
		t.Fatal(err)
	}
	compareRCodes("unauthorized", unauthQ, h.s)

	aBelowQ, err := DnsParser.BuildTXTQuestionPacket("abc."+v2Domain, Enums.DNS_RECORD_TYPE_A, 512)
	if err != nil {
		t.Fatal(err)
	}
	noNXHarness := newV2Harness(t, func(cfg *config.ServerConfig) {
		cfg.NXDomainForNonTXTSubdomains = false
	})
	compareRCodes("unsupported-qtype-nodata", aBelowQ, noNXHarness.s)
	compareRCodes("unsupported-qtype-nxdomain", aBelowQ, h.s)

	emptyQ := make([]byte, 17)
	emptyQ[0] = 0x12
	emptyQ[1] = 0x34
	emptyQ[2] = 0x01
	emptyQ[5] = 1
	emptyQ[12] = 0x00 // empty root name
	emptyQ[14] = 16
	emptyQ[16] = 1
	compareRCodes("empty-qname", emptyQ, h.s)

	// Close session and confirm orphan sealed frame returns same drop rcode.
	h.s.sessions.Close(accept.SessionID, time.Now(), time.Minute)
	compareRCodes("closed-session-sealed", pingQuery, h.s)

	orphanKeys, err := sessioncrypto.DeriveKeys(sessioncrypto.DeriveUserKey([]byte(v2Secret), "ghost"), signatureWith(0x99), sessioncrypto.DeviceHash("ghost"))
	if err != nil {
		t.Fatal(err)
	}
	orphanQ := h.query(h.sealedEncoded(orphanKeys, VpnProto.BuildOptions{
		SessionID:     250,
		SessionCookie: 1,
		PacketType:    Enums.PACKET_PING,
	}))
	compareRCodes("orphan-sealed", orphanQ, h.s)
}

func tunnelLabelsBytes(t *testing.T, h *v2Harness, query []byte) []byte {
	t.Helper()
	parsed, err := DnsParser.ParseDNSRequestLite(query)
	if err != nil {
		t.Fatal(err)
	}
	decision := h.s.domainMatcher.Match(parsed)
	if decision.Labels == "" {
		t.Fatal("query has no tunnel labels")
	}
	return []byte(decision.Labels)
}

func newBenchV2Server(b *testing.B) (*Server, VpnProto.SessionAcceptPayload, *sessioncrypto.Keys, sessioncrypto.MaskKey) {
	b.Helper()
	cfg := config.DefaultServerConfig()
	cfg.Domain = []string{v2Domain}
	cfg.UDPPort = 5353
	cfg.DataEncryptionMethod = 2
	cfg.NodeSecret = v2Secret
	cfg, err := config.FinalizeServerConfig(cfg)
	if err != nil {
		b.Fatal(err)
	}
	codec, err := security.NewCodec(2, v2Key)
	if err != nil {
		b.Fatal(err)
	}
	s := New(cfg, logger.New("bench", "ERROR"), codec)
	s.users.add("bench")
	mask := sessioncrypto.DeriveMaskKey([]byte(v2Secret))
	payload, keys := v2InitPayload("bench", signatureWith(0x11), "bench-device")
	raw, err := VpnProto.BuildRaw(VpnProto.BuildOptions{PacketType: Enums.PACKET_SESSION_INIT, Payload: payload})
	if err != nil {
		b.Fatal(err)
	}
	enc, err := codec.EncryptAndEncodeBytes(raw)
	if err != nil {
		b.Fatal(err)
	}
	initQ, err := DnsParser.BuildTunnelTXTQuestionPacket(v2Domain, enc, Enums.DNS_RECORD_TYPE_TXT, 4096)
	if err != nil {
		b.Fatal(err)
	}
	resp := s.handlePacket(initQ, "198.51.100.7")
	pkt, sealed, err := DnsParser.ExtractVPNResponseWith(resp, false, keys.OpenDown)
	if err != nil || !sealed {
		b.Fatalf("bench init: sealed=%v err=%v", sealed, err)
	}
	accept, err := VpnProto.DecodeSessionAcceptPayload(pkt.Payload)
	if err != nil {
		b.Fatal(err)
	}
	return s, accept, keys, mask
}

func makeBenchSealedQuery(b *testing.B, keys *sessioncrypto.Keys, mask *sessioncrypto.MaskKey, opts VpnProto.BuildOptions) []byte {
	b.Helper()
	raw, err := VpnProto.BuildRaw(opts)
	if err != nil {
		b.Fatal(err)
	}
	sealed, err := keys.SealUp(mask, opts.SessionID, raw)
	if err != nil {
		b.Fatal(err)
	}
	enc := baseCodec.EncodeToBytes(sealed)
	q, err := DnsParser.BuildTunnelTXTQuestionPacket(v2Domain, enc, Enums.DNS_RECORD_TYPE_TXT, 4096)
	if err != nil {
		b.Fatal(err)
	}
	return q
}

func BenchmarkServerHandlePacketV2Ping(b *testing.B) {
	s, accept, keys, mask := newBenchV2Server(b)
	q := makeBenchSealedQuery(b, keys, &mask, VpnProto.BuildOptions{
		SessionID:     accept.SessionID,
		SessionCookie: accept.SessionCookie,
		PacketType:    Enums.PACKET_PING,
	})
	ws := newWorkerScratch()
	respBuf := make([]byte, 0, 1536)
	from := clientAddr{addr: netip.MustParseAddr("198.51.100.7")}

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		resp := s.handlePacketWithScratch(&ws, respBuf[:0], q, from)
		if len(resp) == 0 {
			b.Fatal("empty response")
		}
	}
}

func BenchmarkServerHandlePacketV2Data(b *testing.B) {
	s, accept, keys, mask := newBenchV2Server(b)
	record, ok := s.sessions.Get(accept.SessionID)
	if !ok {
		b.Fatal("missing session")
	}
	stream := record.getOrCreateStream(1, s.streamARQConfig(record.DownloadCompression), nil, s.log)
	if stream == nil {
		b.Fatal("missing stream")
	}

	payload := bytes.Repeat([]byte("A"), 96)
	q := makeBenchSealedQuery(b, keys, &mask, VpnProto.BuildOptions{
		SessionID:     accept.SessionID,
		SessionCookie: accept.SessionCookie,
		PacketType:    Enums.PACKET_STREAM_DATA,
		StreamID:      1,
		SequenceNum:   0,
		Payload:       payload,
	})
	ws := newWorkerScratch()
	respBuf := make([]byte, 0, 1536)
	from := clientAddr{addr: netip.MustParseAddr("198.51.100.7")}

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		resp := s.handlePacketWithScratch(&ws, respBuf[:0], q, from)
		if len(resp) == 0 {
			b.Fatal("empty response")
		}
	}
}
