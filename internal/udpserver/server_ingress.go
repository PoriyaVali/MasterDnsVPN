// ==============================================================================
// MasterDnsVPN
// Author: MasterkinG32
// Github: https://github.com/masterking32
// Year: 2026
// ==============================================================================

package udpserver

import (
	"errors"
	"fmt"
	"net"
	"time"

	baseCodec "masterdnsvpn-go/internal/basecodec"
	DnsParser "masterdnsvpn-go/internal/dnsparser"
	domainMatcher "masterdnsvpn-go/internal/domainmatcher"
	Enums "masterdnsvpn-go/internal/enums"
	"masterdnsvpn-go/internal/sessioncrypto"
	VpnProto "masterdnsvpn-go/internal/vpnproto"
)

// handlePacket answers packet from the client at clientIP (text, as the tests
// and the TCP path once gave it).
func (s *Server) handlePacket(packet []byte, clientIP string) []byte {
	return s.handlePacketFrom(nil, packet, clientAddr{text: clientIP})
}

func (s *Server) handlePacketFrom(responseBuf, packet []byte, from clientAddr) []byte {
	return s.handlePacketWithScratch(nil, responseBuf, packet, from)
}

func (s *Server) handlePacketWithScratch(ws *workerScratch, responseBuf, packet []byte, from clientAddr) []byte {
	resp, _ := s.handlePacketForRequest(ws, responseBuf, packet, nil, nil, from)
	return resp
}

func (s *Server) handlePacketForRequest(ws *workerScratch, responseBuf, packet []byte, req *request, defaultConn *net.UDPConn, from clientAddr) ([]byte, bool) {
	wireReq, err := DnsParser.ParseDNSRequestWire(packet)
	if err != nil {
		if errors.Is(err, DnsParser.ErrNotDNSRequest) || errors.Is(err, DnsParser.ErrPacketTooShort) {
			return nil, false
		}

		return s.buildNoDataResponseLogged(packet, "request-parse-failed"), false
	}

	if wireReq.Header.QR != 0 {
		return nil, false
	}

	if !wireReq.HasQuestion {
		return s.buildNoDataResponseLogged(packet, "request-has-no-question"), false
	}

	var labelsDst []byte
	if ws != nil {
		labelsDst = ws.labelsBuf[:0]
	}
	decision := s.domainMatcher.MatchWire(packet, wireReq, labelsDst)
	switch decision.Action {
	case domainMatcher.ActionProcess:
		response, parked := s.handleTunnelCandidateWireForRequest(ws, responseBuf, packet, wireReq, decision, req, defaultConn, from)
		if ws != nil && cap(decision.Labels) <= 4096 {
			ws.labelsBuf = decision.Labels[:0]
		}
		if parked {
			return nil, true
		}
		if response != nil {
			return response, false
		}

		parsed, parseErr := wireReq.ToLitePacket(packet)
		if parseErr != nil {
			return s.buildNoDataResponseLogged(packet, "domain-match-process-failed"), false
		}
		return s.buildNoDataResponseLiteLogged(packet, parsed, "domain-match-process-failed"), false
	case domainMatcher.ActionFormatError:
		parsed, parseErr := wireReq.ToLitePacket(packet)
		if parseErr != nil {
			return s.buildNoDataResponseLogged(packet, decision.Reason), false
		}
		return s.buildFormatErrorResponseLiteLogged(packet, parsed, decision.Reason), false
	case domainMatcher.ActionNoData:
		parsed, parseErr := wireReq.ToLitePacket(packet)
		if parseErr != nil {
			return s.buildNoDataResponseLogged(packet, decision.Reason), false
		}
		if decision.Reason == "unauthorized-domain" || (s.nxdomainBelowTunnel && decision.Reason == "unsupported-qtype" && decision.HasLabels) {
			return s.buildNameErrorResponseLiteLogged(packet, parsed, decision.Reason), false
		}
		return s.buildNoDataResponseLiteLogged(packet, parsed, decision.Reason), false
	default:
		parsed, parseErr := wireReq.ToLitePacket(packet)
		if parseErr != nil {
			return s.buildNoDataResponseLogged(packet, "domain-match-unknown-action"), false
		}
		return s.buildNoDataResponseLiteLogged(packet, parsed, "domain-match-unknown-action"), false
	}
}

// handleParsedPacket answers a query parsed already, as the UDP fallback's
// reader parses each datagram to tell DNS from other traffic.
func (s *Server) handleParsedPacket(responseBuf, packet []byte, parsed DnsParser.LitePacket, err error, from clientAddr) []byte {
	return s.handleParsedPacketWithScratch(nil, responseBuf, packet, parsed, err, from)
}

func (s *Server) handleParsedPacketWithScratch(ws *workerScratch, responseBuf, packet []byte, parsed DnsParser.LitePacket, err error, from clientAddr) []byte {
	if err != nil || parsed.Header.QR != 0 {
		return nil
	}

	if !parsed.HasQuestion {
		return s.buildNoDataResponseLogged(packet, "request-has-no-question")
	}

	decision := s.domainMatcher.Match(parsed)
	switch decision.Action {
	case domainMatcher.ActionProcess:
		response := s.handleTunnelCandidate(ws, responseBuf, packet, parsed, decision, from)
		if response != nil {
			return response
		}

		return s.buildNoDataResponseLiteLogged(packet, parsed, "domain-match-process-failed")
	case domainMatcher.ActionFormatError:
		return s.buildFormatErrorResponseLiteLogged(packet, parsed, decision.Reason)
	case domainMatcher.ActionNoData:
		if decision.Reason == "unauthorized-domain" || s.nameErrorBelowTunnelDomain(decision) {
			return s.buildNameErrorResponseLiteLogged(packet, parsed, decision.Reason)
		}
		return s.buildNoDataResponseLiteLogged(packet, parsed, decision.Reason)
	default:
		return s.buildNoDataResponseLiteLogged(packet, parsed, "domain-match-unknown-action")
	}
}

// nameErrorBelowTunnelDomain says whether a query for a name under a tunnel
// domain, of a type other than TXT, gets NXDOMAIN instead of NoData.
//
// Those queries come from resolvers doing QNAME minimisation: they walk down
// the tunnel's labels one at a time (A or NS queries for each ancestor) before
// they ask the real TXT query. NoData tells them each ancestor exists, so they
// keep walking, one round trip per label. NXDOMAIN makes Unbound, BIND and
// PowerDNS give up the walk and send the full TXT query at once. It is sent
// without an SOA, so it is not cached (RFC 2308) and cannot hide the TXT name
// that is asked next; resolvers only cut the tree below an NXDOMAIN (RFC 8020)
// when it is DNSSEC-validated. The tunnel domain itself keeps NoData.
func (s *Server) nameErrorBelowTunnelDomain(decision domainMatcher.Decision) bool {
	return s.nxdomainBelowTunnel &&
		decision.Reason == "unsupported-qtype" &&
		decision.Labels != ""
}

func (s *Server) materializeWireDecision(packet []byte, wireReq DnsParser.WireRequest) (DnsParser.LitePacket, domainMatcher.Decision) {
	parsed, _ := wireReq.ToLitePacket(packet)
	return parsed, s.domainMatcher.Match(parsed)
}

func (s *Server) handleTunnelCandidateWire(ws *workerScratch, responseBuf, packet []byte, wireReq DnsParser.WireRequest, decision domainMatcher.WireDecision, from clientAddr) []byte {
	resp, _ := s.handleTunnelCandidateWireForRequest(ws, responseBuf, packet, wireReq, decision, nil, nil, from)
	return resp
}

func (s *Server) handleTunnelCandidateWireForRequest(ws *workerScratch, responseBuf, packet []byte, wireReq DnsParser.WireRequest, decision domainMatcher.WireDecision, req *request, defaultConn *net.UDPConn, from clientAddr) ([]byte, bool) {
	vpnPacket, rawRecord, sealed, orphan, err := s.parseTunnelLabelsBytes(ws, decision.Labels)
	if err != nil {
		parsed, fullDecision := s.materializeWireDecision(packet, wireReq)
		if orphan >= 0 {
			return s.buildOrphanSealedDropResponse(packet, fullDecision.RequestName, uint8(orphan)), false
		}
		return s.buildNoDataResponseLiteLogged(packet, parsed, "vpn-proto-parse-failed"), false
	}

	if vpnPacket.PacketType == Enums.PACKET_SESSION_CLOSE {
		s.handleSessionCloseNotice(vpnPacket, sealed, time.Now())
		parsed, _ := wireReq.ToLitePacket(packet)
		return s.buildNoDataResponseLiteLogged(packet, parsed, "session-close-notice"), false
	}

	if !isPreSessionRequestType(vpnPacket.PacketType) {
		now := time.Now()
		var record *sessionRecord
		var view sessionRuntimeView
		if sealed && rawRecord != nil && !rawRecord.isClosed() && rawRecord.v2 && rawRecord.Cookie == vpnPacket.SessionCookie {
			rawRecord.setLastActivity(now)
			record = rawRecord
			view = rawRecord.runtimeView()
		} else {
			parsed, fullDecision := s.materializeWireDecision(packet, wireReq)
			validation := s.validatePostSessionPacket(packet, fullDecision.RequestName, vpnPacket, sealed)
			if !validation.ok {
				return validation.response, false
			}
			if validation.record == nil {
				return s.buildNoDataResponseLiteLogged(packet, parsed, "post-session-missing-record"), false
			}
			record = validation.rawRecord
			view = *validation.record
		}

		if !s.handlePostSessionPacketWithRecord(vpnPacket, record, &view) {
			parsed, _ := wireReq.ToLitePacket(packet)
			return s.buildNoDataResponseLiteLogged(packet, parsed, fmt.Sprintf("post-session-unhandled-%s", Enums.PacketTypeName(vpnPacket.PacketType))), false
		}
		// Refresh PeerCaps in case PACKET_SESSION_CAPS, SACK, or Bundling updated it.
		if record != nil {
			view.PeerCaps = uint8(record.peerCaps.Load())
		}

		if vpnPacket.PacketType == Enums.PACKET_PING && req != nil && record != nil {
			if holdDur := parseLongPollHold(vpnPacket.Payload); holdDur > 0 {
				if pkt, ok := s.dequeueSessionResponseRecord(ws, record, now); ok {
					response := s.buildSessionVPNResponseWithScratch(ws, responseBuf, packet, "", true, &view, pkt)
					record.noteTraffic(from, now, int64(len(packet)+len(response)))
					return response, false
				}
				if s.parkLongPoll(record, &view, packet, req, defaultConn, from, holdDur, now) {
					return nil, true
				}
			}
		}

		response := s.serveQueuedOrPongWithScratch(ws, responseBuf, packet, "", true, record, &view, now)
		if record != nil {
			record.noteTraffic(from, now, int64(len(packet)+len(response)))
		}
		return response, false
	}

	parsed, fullDecision := s.materializeWireDecision(packet, wireReq)
	if sealed {
		// Pre-session requests are never sealed: there is no session yet.
		return s.buildNoDataResponseLiteLogged(packet, parsed, "sealed-pre-session-request"), false
	}

	switch vpnPacket.PacketType {
	case Enums.PACKET_MTU_UP_REQ:
		return s.handleMTUUpRequest(packet, parsed, fullDecision, vpnPacket), false
	case Enums.PACKET_MTU_DOWN_REQ:
		return s.handleMTUDownRequest(packet, parsed, fullDecision, vpnPacket), false
	case Enums.PACKET_SESSION_INIT:
		return s.handleSessionInitRequest(packet, fullDecision, vpnPacket, from.String()), false
	default:
		return s.buildNoDataResponseLiteLogged(packet, parsed, fmt.Sprintf("pre-session-unhandled-%s", Enums.PacketTypeName(vpnPacket.PacketType))), false
	}
}

func (s *Server) handleTunnelCandidate(ws *workerScratch, responseBuf, packet []byte, parsed DnsParser.LitePacket, decision domainMatcher.Decision, from clientAddr) []byte {
	var labelsBytes []byte
	if ws != nil {
		labelsBytes = append(ws.labelsBuf[:0], decision.Labels...)
		if cap(labelsBytes) <= 4096 {
			ws.labelsBuf = labelsBytes[:0]
		}
	} else {
		labelsBytes = []byte(decision.Labels)
	}
	vpnPacket, _, sealed, orphan, err := s.parseTunnelLabelsBytes(ws, labelsBytes)
	if err != nil {
		if orphan >= 0 {
			// 🔴 A sealed frame for a session this node cannot open: it was
			// evicted, timed out, or the node restarted and the ID now belongs
			// to someone else. A v1 client in that spot is told "unknown
			// session" and starts over; without the same answer a v2 client
			// would keep sending into a session that no longer exists, for
			// ever. Nothing here needs the keys, and the answer only reaches
			// whoever sent this query.
			return s.buildOrphanSealedDropResponse(packet, decision.RequestName, uint8(orphan))
		}
		return s.buildNoDataResponseLiteLogged(packet, parsed, "vpn-proto-parse-failed")
	}

	if vpnPacket.PacketType == Enums.PACKET_SESSION_CLOSE {
		s.handleSessionCloseNotice(vpnPacket, sealed, time.Now())
		return s.buildNoDataResponseLiteLogged(packet, parsed, "session-close-notice")
	}

	if !isPreSessionRequestType(vpnPacket.PacketType) {
		validation := s.validatePostSessionPacket(packet, decision.RequestName, vpnPacket, sealed)
		if !validation.ok {
			return validation.response
		}

		if !s.handlePostSessionPacketWithRecord(vpnPacket, validation.rawRecord, validation.record) {
			return s.buildNoDataResponseLiteLogged(packet, parsed, fmt.Sprintf("post-session-unhandled-%s", Enums.PacketTypeName(vpnPacket.PacketType)))
		}
		if validation.rawRecord != nil && validation.record != nil {
			validation.record.PeerCaps = uint8(validation.rawRecord.peerCaps.Load())
		}

		now := time.Now()
		response := s.serveQueuedOrPongWithScratch(ws, responseBuf, packet, decision.RequestName, false, validation.rawRecord, validation.record, now)

		// Every authenticated data packet re-notes the address, not just the
		// handshake. Recording it only at SESSION_INIT left the sighting to age
		// out of its TTL while the session was still busy, so a user connected
		// for an hour reported no devices at all after the first two minutes.
		// The byte count is what lets the caller separate a real device from one
		// address out of a carrier's rotating pool.
		if validation.rawRecord != nil {
			validation.rawRecord.noteTraffic(from, now, int64(len(packet)+len(response)))
		} else if validation.record != nil {
			validation.record.user.noteAddr(validation.record.deviceKey(from), now, int64(len(packet)+len(response)))
		}
		return response
	}

	if sealed {
		// Pre-session requests are never sealed: there is no session yet.
		return s.buildNoDataResponseLiteLogged(packet, parsed, "sealed-pre-session-request")
	}

	switch vpnPacket.PacketType {
	case Enums.PACKET_MTU_UP_REQ:
		return s.handleMTUUpRequest(packet, parsed, decision, vpnPacket)
	case Enums.PACKET_MTU_DOWN_REQ:
		return s.handleMTUDownRequest(packet, parsed, decision, vpnPacket)
	case Enums.PACKET_SESSION_INIT:
		return s.handleSessionInitRequest(packet, decision, vpnPacket, from.String())
	default:
		return s.buildNoDataResponseLiteLogged(packet, parsed, fmt.Sprintf("pre-session-unhandled-%s", Enums.PacketTypeName(vpnPacket.PacketType)))
	}
}

func isSynchronousPayloadPacketType(packetType uint8) bool {
	switch packetType {
	case Enums.PACKET_STREAM_DATA,
		Enums.PACKET_STREAM_RESEND,
		Enums.PACKET_PACKED_CONTROL_BLOCKS,
		Enums.PACKET_STREAM_SACK,
		Enums.PACKET_BUNDLED_FRAMES,
		Enums.PACKET_SESSION_CAPS:
		return true
	default:
		return false
	}
}

// parseTunnelLabels decodes a query's tunnel payload. sealed reports that it
// was a session v2 frame that opened under its session's own keys - the only
// kind a v2 session accepts. Anything else is read as a v1 frame under the
// node's shared key, exactly as before v2 existed.
//
// When it fails, orphan is the session a sealed-looking frame was routed to
// (else -1), so the caller can tell that client its session is gone.
func (s *Server) parseTunnelLabels(labels string) (vpnPacket VpnProto.Packet, sealed bool, orphan int, err error) {
	vpnPacket, _, sealed, orphan, err = s.parseTunnelLabelsBytes(nil, []byte(labels))
	return vpnPacket, sealed, orphan, err
}

func (s *Server) parseTunnelLabelsBytes(ws *workerScratch, labels []byte) (vpnPacket VpnProto.Packet, rawRecord *sessionRecord, sealed bool, orphan int, err error) {
	orphan = -1
	if len(labels) == 0 {
		return VpnProto.Packet{}, nil, false, orphan, VpnProto.ErrInvalidEncodedData
	}
	var decodeDst []byte
	if ws != nil {
		decodeDst = ws.decodeBuf[:0]
	}
	decoded, err := baseCodec.DecodeInto(decodeDst, labels)
	if err != nil {
		return VpnProto.Packet{}, nil, false, orphan, err
	}
	if ws != nil && cap(decoded) <= 64*1024 {
		ws.decodeBuf = decoded[:0]
	}

	if s.users != nil {
		if sessionID, compact, ok := sessioncrypto.PeekRouteMode(&s.users.mask, decoded); ok {
			if record, ok := s.sessions.Get(sessionID); ok && record.v2 {
				var openDst []byte
				if ws != nil {
					openDst = ws.openBuf[:0]
				}
				if frame, ok := record.keys.OpenUpTo(openDst, decoded); ok {
					if ws != nil && cap(frame) <= 64*1024 {
						ws.openBuf = frame[:0]
					}
					var vpnPacket VpnProto.Packet
					var err error
					if compact {
						vpnPacket, err = VpnProto.ParseCompactInflated(sessionID, record.Cookie, frame)
						if err == nil {
							record.enablePeerCaps(VpnProto.SessionCapCompactV2)
						}
					} else {
						vpnPacket, err = parseTunnelFrame(frame)
					}
					if err == nil && vpnPacket.SessionID == sessionID {
						if ws != nil && len(vpnPacket.Payload) > 0 && !isSynchronousPayloadPacketType(vpnPacket.PacketType) {
							vpnPacket.Payload = append([]byte(nil), vpnPacket.Payload...)
						}
						return vpnPacket, record, true, -1, nil
					}
				}
			}
			orphan = int(sessionID)
		}
	}

	if s.codec == nil {
		return VpnProto.Packet{}, nil, false, orphan, VpnProto.ErrCodecUnavailable
	}
	raw := decoded
	if s.codec.Method() != 0 {
		if raw, err = s.codec.Decrypt(decoded); err != nil {
			return VpnProto.Packet{}, nil, false, orphan, err
		}
	}
	// A v1 frame that happened to show the route marker (1 in 256) is still
	// a v1 frame: if it parses, it is not an orphan.
	vpnPacket, err = parseTunnelFrame(raw)
	if err == nil {
		if ws != nil && len(vpnPacket.Payload) > 0 && !isSynchronousPayloadPacketType(vpnPacket.PacketType) {
			vpnPacket.Payload = append([]byte(nil), vpnPacket.Payload...)
		}
		return vpnPacket, nil, false, -1, nil
	}
	return vpnPacket, nil, false, orphan, err
}

// errCompressedPreSession is a pre-session frame that claims to be compressed.
var errCompressedPreSession = errors.New("pre-session frame must not be compressed")

// parseTunnelFrame parses a decrypted frame and inflates its payload. No
// client compresses an MTU probe or a SESSION_INIT, and those are the frames
// anyone holding the node key can send without a session, so a compressed
// one is refused before anything is decompressed.
func parseTunnelFrame(raw []byte) (VpnProto.Packet, error) {
	packet, err := VpnProto.Parse(raw)
	if err != nil {
		return packet, err
	}
	if isPreSessionRequestType(packet.PacketType) && packet.HasCompressionType && packet.CompressionType != 0 {
		return VpnProto.Packet{}, errCompressedPreSession
	}
	return VpnProto.InflatePayload(packet)
}

// buildOrphanSealedDropResponse answers a sealed frame whose session is gone
// with the same "unknown session" drop a v1 client gets.
func (s *Server) buildOrphanSealedDropResponse(questionPacket []byte, requestName string, sessionID uint8) []byte {
	mode := s.nextUnknownInvalidDropMode()
	if lookup, known := s.sessions.Lookup(sessionID); known {
		mode = lookup.ResponseMode
	}
	s.logInvalidSessionDrop("sealed frame for a gone session", sessionID, 0, 0, mode)
	return s.buildInvalidSessionErrorResponse(questionPacket, requestName, sessionID, mode)
}

// HandlePacket processes an incoming raw DNS query packet and returns the
// generated DNS response.
func (s *Server) HandlePacket(packet []byte) []byte {
	return s.handlePacket(packet, "")
}
