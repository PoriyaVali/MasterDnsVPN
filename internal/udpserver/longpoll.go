package udpserver

import (
	"net"
	"net/netip"
	"time"

	Enums "masterdnsvpn-go/internal/enums"
	VpnProto "masterdnsvpn-go/internal/vpnproto"
)

const (
	longPollMagic   byte          = 'L'
	maxLongPollHold time.Duration = 250 * time.Millisecond
)

type heldLongPoll struct {
	question []byte
	view     sessionRuntimeView
	addr     netip.AddrPort
	from     clientAddr
	send     func([]byte)
	timer    *time.Timer
	gen      uint64
}

func parseLongPollHold(payload []byte) time.Duration {
	if len(payload) != 2 || payload[0] != longPollMagic || payload[1] == 0 {
		return 0
	}
	d := time.Duration(payload[1]) * 10 * time.Millisecond
	if d > maxLongPollHold {
		return maxLongPollHold
	}
	return d
}

func (r *sessionRecord) triggerLongPollWake() {
	if r == nil || !r.hasHeldPoll.Load() {
		return
	}
	if fn := r.onTXReady; fn != nil {
		fn(r)
	}
}

func (r *sessionRecord) hasAnyPendingTX() bool {
	if r == nil || r.isClosed() {
		return false
	}
	if r.OrphanQueue != nil && r.OrphanQueue.FastSize() > 0 {
		return true
	}
	_, streams := r.activeStreamSnapshot()
	for _, s := range streams {
		if s != nil && s.FastTXQueueSize() > 0 {
			return true
		}
	}
	return false
}

// parkLongPoll holds one idle long-poll query without blocking a dnsWorker.
// Any pre-existing held poll is flushed immediately with a PONG so only one
// poll is ever parked per session.
func (s *Server) parkLongPoll(
	record *sessionRecord,
	view *sessionRuntimeView,
	questionPacket []byte,
	req *request,
	defaultConn *net.UDPConn,
	from clientAddr,
	hold time.Duration,
	now time.Time,
) bool {
	if s == nil || record == nil || view == nil || record.isClosed() || hold <= 0 {
		return false
	}

	writeConn := defaultConn
	if req != nil && req.conn != nil {
		writeConn = req.conn
	}
	var send func([]byte)
	var addr netip.AddrPort
	if req != nil && req.reply != nil {
		send = req.reply
	} else if writeConn != nil && req != nil {
		addr = req.addr
		fallbackEpoch := req.fallbackEpoch
		fallbackPeer := req.fallbackPeer
		send = func(resp []byte) {
			if len(resp) == 0 {
				return
			}
			if fallbackEpoch != nil {
				_ = fallbackEpoch.writeIfActive(writeConn, resp, fallbackPeer)
			} else {
				_, _ = writeConn.WriteToUDPAddrPort(resp, addr)
			}
		}
	} else {
		return false
	}

	qCopy := make([]byte, len(questionPacket))
	copy(qCopy, questionPacket)

	hp := &heldLongPoll{
		question: qCopy,
		view:     *view,
		addr:     addr,
		from:     from,
		send:     send,
	}

	var replaced *heldLongPoll
	record.longPollMu.Lock()
	if record.isClosed() {
		record.longPollMu.Unlock()
		return false
	}
	record.heldPollGen++
	hp.gen = record.heldPollGen
	replaced = record.heldPoll
	if replaced != nil && replaced.timer != nil {
		replaced.timer.Stop()
	}
	record.heldPoll = hp
	record.hasHeldPoll.Store(true)
	gen := hp.gen
	hp.timer = time.AfterFunc(hold, func() {
		s.flushHeldLongPoll(record, gen, false)
	})
	record.longPollMu.Unlock()

	if replaced != nil {
		s.sendLongPollResponse(record, replaced, false, now)
	}

	// Race-free recheck: if TX arrived while parking, flush immediately.
	if record.hasAnyPendingTX() {
		s.flushHeldLongPoll(record, gen, true)
	}
	return true
}

func (s *Server) wakeHeldLongPoll(record *sessionRecord) {
	if s == nil || record == nil || !record.hasHeldPoll.Load() {
		return
	}
	hp := s.takeHeldLongPoll(record, 0)
	if hp == nil {
		return
	}
	// Dispatch asynchronously because callers (e.g. ARQ.SendControlPacketWithTTL)
	// may hold a.mu while pushing TX; flushing synchronously would re-enter
	// ARQ.NoteTXPacketDequeued and self-deadlock.
	go s.sendLongPollResponse(record, hp, true, time.Now())
}

func (s *Server) takeHeldLongPoll(record *sessionRecord, wantGen uint64) *heldLongPoll {
	if s == nil || record == nil {
		return nil
	}
	record.longPollMu.Lock()
	hp := record.heldPoll
	if hp == nil || (wantGen != 0 && hp.gen != wantGen) {
		record.longPollMu.Unlock()
		return nil
	}
	record.heldPoll = nil
	record.hasHeldPoll.Store(false)
	if hp.timer != nil {
		hp.timer.Stop()
	}
	record.longPollMu.Unlock()
	return hp
}

func (s *Server) flushHeldLongPoll(record *sessionRecord, wantGen uint64, tryTX bool) {
	hp := s.takeHeldLongPoll(record, wantGen)
	if hp == nil {
		return
	}
	s.sendLongPollResponse(record, hp, tryTX, time.Now())
}

func (s *Server) sendLongPollResponse(record *sessionRecord, hp *heldLongPoll, tryTX bool, now time.Time) {
	if s == nil || hp == nil || hp.send == nil {
		return
	}
	view := hp.view
	if record != nil {
		view.PeerCaps = uint8(record.peerCaps.Load())
	}
	var response []byte
	if tryTX && record != nil && !record.isClosed() {
		response = s.serveQueuedOrPongWithScratch(nil, nil, hp.question, "", true, record, &view, now)
	} else if view.v2 {
		response = s.buildSessionVPNResponseWithScratch(nil, nil, hp.question, "", true, &view, VpnProto.Packet{PacketType: Enums.PACKET_PONG})
	} else {
		payload := s.nextPongPayload()
		response = s.buildSessionVPNResponseWithScratch(nil, nil, hp.question, "", true, &view, VpnProto.Packet{
			PacketType: Enums.PACKET_PONG,
			Payload:    payload[:],
		})
	}
	if len(response) > 0 {
		hp.send(response)
		if record != nil && !record.isClosed() {
			record.noteTraffic(hp.from, now, int64(len(hp.question)+len(response)))
		}
	}
}

func (r *sessionRecord) cancelHeldLongPoll() {
	if r == nil {
		return
	}
	r.longPollMu.Lock()
	hp := r.heldPoll
	r.heldPoll = nil
	r.hasHeldPoll.Store(false)
	if hp != nil && hp.timer != nil {
		hp.timer.Stop()
	}
	r.longPollMu.Unlock()
}
