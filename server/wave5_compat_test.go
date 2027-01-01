package server_test

import (
	"bytes"
	"crypto/rand"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	baseCodec "masterdnsvpn-go/internal/basecodec"
	DnsParser "masterdnsvpn-go/internal/dnsparser"
	Enums "masterdnsvpn-go/internal/enums"
	"masterdnsvpn-go/internal/security"
	"masterdnsvpn-go/internal/sessioncrypto"
	VpnProto "masterdnsvpn-go/internal/vpnproto"
	mdns "masterdnsvpn-go/server"
)

func extractQueryLabels(packet []byte, domain string) ([]byte, bool) {
	if len(packet) < 13 {
		return nil, false
	}
	suffix := "." + strings.ToLower(strings.TrimSuffix(domain, "."))
	offset := 12
	var labels []string
	for offset < len(packet) {
		l := int(packet[offset])
		if l == 0 {
			break
		}
		if l&0xC0 != 0 || offset+1+l > len(packet) {
			return nil, false
		}
		labels = append(labels, string(packet[offset+1:offset+1+l]))
		offset += 1 + l
	}
	if len(labels) == 0 {
		return nil, false
	}
	qname := strings.ToLower(strings.Join(labels, "."))
	if !strings.HasSuffix(qname, suffix) {
		return nil, false
	}
	prefix := strings.TrimSuffix(qname, suffix)
	return []byte(strings.ReplaceAll(prefix, ".", "")), len(prefix) > 0
}

func startWave5Relay(
	t *testing.T,
	node *net.UDPAddr,
	stripCapsMode string, // "", "early_data", "omit_byte20"
) (*net.UDPAddr, *wave5WireStats) {
	t.Helper()
	front, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = front.Close() })

	codec, err := security.NewCodec(2, e2eKey)
	if err != nil {
		t.Fatal(err)
	}
	mask := sessioncrypto.DeriveMaskKey([]byte(e2eSecret))
	userKey := sessioncrypto.DeriveUserKey([]byte(e2eSecret), e2eUUID)

	stats := &wave5WireStats{}
	var mu sync.Mutex
	back := map[string]*net.UDPConn{}
	var keysPtr atomic.Pointer[sessioncrypto.Keys]
	var lastQmu sync.Mutex
	lastQByID := map[uint16][]byte{}

	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := front.ReadFromUDP(buf)
			if err != nil {
				return
			}
			datagram := append([]byte(nil), buf[:n]...)
			if len(datagram) >= 12 {
				qid := uint16(datagram[0])<<8 | uint16(datagram[1])
				lastQmu.Lock()
				lastQByID[qid] = datagram
				lastQmu.Unlock()
			}

			if labels, ok := extractQueryLabels(datagram, e2eDomain); ok {
				if wire, err := baseCodec.Decode(labels); err == nil {
					if sid, compact, ok := sessioncrypto.PeekRouteMode(&mask, wire); ok {
						if compact {
							stats.upCompact.Add(1)
						} else {
							stats.upStandardV2.Add(1)
						}
						if keys := keysPtr.Load(); keys != nil {
							if pt, opened := keys.OpenUp(wire); opened {
								var pkt VpnProto.Packet
								var parseErr error
								if compact {
									pkt, parseErr = VpnProto.ParseCompact(sid, 0, pt)
								} else {
									pkt, parseErr = VpnProto.Parse(pt)
								}
								if parseErr == nil {
									switch pkt.PacketType {
									case Enums.PACKET_STREAM_SACK:
										stats.upSACK.Add(1)
									case Enums.PACKET_BUNDLED_FRAMES:
										stats.upBundled.Add(1)
									case Enums.PACKET_SESSION_CAPS:
										stats.upCaps.Add(1)
									}
								}
							}
						}
					} else if plain, decErr := codec.Decrypt(wire); decErr == nil {
						if pkt, pErr := VpnProto.Parse(plain); pErr == nil && pkt.PacketType == Enums.PACKET_SESSION_INIT {
							// Extract V2 init tail: [sig][8-byte cookie][ver][8-byte device][proof].
							if len(pkt.Payload) > 8+sessioncrypto.InitTailLen {
								sig := pkt.Payload[:len(pkt.Payload)-8-sessioncrypto.InitTailLen]
								tail := pkt.Payload[len(pkt.Payload)-sessioncrypto.InitTailLen:]
								var device [sessioncrypto.DeviceLen]byte
								copy(device[:], tail[1:9])
								if k, kErr := sessioncrypto.DeriveKeys(userKey, sig, device); kErr == nil {
									keysPtr.Store(k)
								}
							}
						}
					}
				}
			}

			mu.Lock()
			conn := back[from.String()]
			if conn == nil {
				conn, err = net.DialUDP("udp", nil, node)
				if err != nil {
					mu.Unlock()
					continue
				}
				back[from.String()] = conn
				go func(conn *net.UDPConn, client *net.UDPAddr) {
					rb := make([]byte, 65535)
					for {
						m, err := conn.Read(rb)
						if err != nil {
							return
						}
						resp := append([]byte(nil), rb[:m]...)
						if bytes.Contains(resp, []byte(e2eMarker)) {
							stats.cleartextSeen.Store(true)
						}
						if stripCapsMode != "" && len(resp) >= 12 {
							qid := uint16(resp[0])<<8 | uint16(resp[1])
							lastQmu.Lock()
							q := lastQByID[qid]
							lastQmu.Unlock()
							if keys := keysPtr.Load(); keys != nil && len(q) > 0 {
								if pkt, sealed, exErr := DnsParser.ExtractVPNResponseWithScratch(resp, false, keys.OpenDownTo, nil); exErr == nil && sealed && pkt.PacketType == Enums.PACKET_SESSION_ACCEPT && len(pkt.Payload) >= VpnProto.SessionAcceptPayloadSize {
									payload := append([]byte(nil), pkt.Payload...)
									if stripCapsMode == "omit_byte20" {
										payload = payload[:VpnProto.SessionAcceptPayloadSize]
									} else if len(payload) > VpnProto.SessionAcceptPayloadSize {
										payload[VpnProto.SessionAcceptPayloadSize] = VpnProto.SessionCapEarlyData
									} else {
										payload = append(payload, VpnProto.SessionCapEarlyData)
									}
									raw, bErr := VpnProto.BuildRaw(VpnProto.BuildOptions{
										SessionID:  0,
										PacketType: Enums.PACKET_SESSION_ACCEPT,
										Payload:    payload,
									})
									if bErr == nil {
										if resealed, sErr := keys.SealDown(raw); sErr == nil {
											if rebuilt, rErr := DnsParser.BuildSealedVPNResponsePacket(q, "a."+e2eDomain, resealed, false); rErr == nil {
												resp = rebuilt
												stats.strippedAccepts.Add(1)
											}
										}
									}
								}
							}
						}
						_, _ = front.WriteToUDP(resp, client)
					}
				}(conn, from)
			}
			mu.Unlock()
			_, _ = conn.Write(datagram)
		}
	}()
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		for _, c := range back {
			_ = c.Close()
		}
	})
	return front.LocalAddr().(*net.UDPAddr), stats
}

type wave5WireStats struct {
	upCompact       atomic.Int64
	upStandardV2    atomic.Int64
	upSACK          atomic.Int64
	upBundled       atomic.Int64
	upCaps          atomic.Int64
	strippedAccepts atomic.Int64
	cleartextSeen   atomic.Bool
}

func startEchoNode(t *testing.T) *net.UDPAddr {
	t.Helper()
	egress := startEgressProxy(t, startWeakNetworkEcho(t))
	port := freeUDPPort(t)
	srv, err := mdns.New(mdns.Options{
		Domains:           []string{e2eDomain},
		UDPHost:           "127.0.0.1",
		UDPPort:           port,
		EncryptionMethod:  2,
		EncryptionKey:     e2eKey,
		NodeSecret:        e2eSecret,
		LogLevel:          "error",
		UseExternalSOCKS5: true,
		ForwardIP:         "127.0.0.1",
		ForwardPort:       egress,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.AddUser(e2eUUID)
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
}

func runWave5EchoTransfer(t *testing.T, socksPort int, size int) {
	t.Helper()
	conn, reader, err := socksDial(socksPort, "", 30*time.Second)
	if err != nil {
		t.Fatalf("socksDial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))

	payload := make([]byte, size)
	copy(payload, []byte(e2eMarker))
	if size > len(e2eMarker) {
		if _, err := rand.Read(payload[len(e2eMarker):]); err != nil {
			t.Fatal(err)
		}
	}
	errCh := make(chan error, 1)
	go func() {
		_, wErr := conn.Write(payload)
		errCh <- wErr
	}()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(reader, got); err != nil {
		t.Fatalf("echo ReadFull: %v", err)
	}
	if wErr := <-errCh; wErr != nil {
		t.Fatalf("echo Write: %v", wErr)
	}
	if !bytes.Equal(payload, got) {
		t.Fatalf("echo payload mismatch (len=%d)", len(got))
	}
}

func TestWave5E2EFullFeatures(t *testing.T) {
	nodeAddr := startEchoNode(t)
	relay, stats := startWave5Relay(t, nodeAddr, "")
	socksPort := startClient(t, relay, "SESSION_V2 = \"on\"\n")

	runWave5EchoTransfer(t, socksPort, 32*1024)
	runWave5EchoTransfer(t, socksPort, 128)

	if stats.cleartextSeen.Load() {
		t.Fatal("cleartext application marker crossed the wire")
	}
	if stats.upCompact.Load() == 0 {
		t.Fatalf("expected Wave 5 Compact V2 upstream frames, got compact=%d std=%d", stats.upCompact.Load(), stats.upStandardV2.Load())
	}
	if stats.upCaps.Load() == 0 {
		t.Fatalf("expected PACKET_SESSION_CAPS on Wave 5 session, got %d", stats.upCaps.Load())
	}
	t.Logf("wave5 wire stats: compact=%d std=%d caps=%d sack=%d bundled=%d",
		stats.upCompact.Load(), stats.upStandardV2.Load(), stats.upCaps.Load(), stats.upSACK.Load(), stats.upBundled.Load())
}

func TestWave5E2EFallbackWhenServerStripsCaps(t *testing.T) {
	cases := []struct {
		name string
		mode string
	}{
		{name: "early_data_only", mode: "early_data"},
		{name: "omit_byte20", mode: "omit_byte20"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			nodeAddr := startEchoNode(t)
			relay, stats := startWave5Relay(t, nodeAddr, tc.mode)
			socksPort := startClient(t, relay, "SESSION_V2 = \"on\"\n")

			runWave5EchoTransfer(t, socksPort, 32*1024)
			runWave5EchoTransfer(t, socksPort, 128)

			if stats.strippedAccepts.Load() == 0 {
				t.Fatal("relay did not intercept and strip SESSION_ACCEPT caps")
			}
			if stats.cleartextSeen.Load() {
				t.Fatal("cleartext application marker crossed the wire")
			}
			if stats.upCompact.Load() != 0 {
				t.Fatalf("client sent %d Compact V2 frames to legacy server", stats.upCompact.Load())
			}
			if stats.upSACK.Load() != 0 {
				t.Fatalf("client sent %d PACKET_STREAM_SACK frames to legacy server", stats.upSACK.Load())
			}
			if stats.upBundled.Load() != 0 {
				t.Fatalf("client sent %d PACKET_BUNDLED_FRAMES frames to legacy server", stats.upBundled.Load())
			}
			if stats.upCaps.Load() != 0 {
				t.Fatalf("client sent %d PACKET_SESSION_CAPS frames to legacy server", stats.upCaps.Load())
			}
			if stats.upStandardV2.Load() == 0 {
				t.Fatal("expected standard V2 frames to legacy server")
			}
			t.Logf("fallback(%s) wire stats: std=%d stripped=%d compact=%d caps=%d sack=%d bundled=%d",
				tc.mode, stats.upStandardV2.Load(), stats.strippedAccepts.Load(),
				stats.upCompact.Load(), stats.upCaps.Load(), stats.upSACK.Load(), stats.upBundled.Load())
		})
	}
}
