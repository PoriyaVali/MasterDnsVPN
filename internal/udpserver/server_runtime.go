// ==============================================================================
// MasterDnsVPN
// Author: MasterkinG32
// Github: https://github.com/masterking32
// Year: 2026
// ==============================================================================

package udpserver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	DnsParser "masterdnsvpn-go/internal/dnsparser"
	"masterdnsvpn-go/internal/logger"
)

func (s *Server) configureSocketBuffers(conn *net.UDPConn) {
	if err := conn.SetReadBuffer(s.cfg.SocketBufferSize); err != nil {
		s.log.Warnf("\U0001F4E1 <yellow>UDP Read Buffer Setup Failed, <cyan>%v</cyan></yellow>", err)
	}

	if err := conn.SetWriteBuffer(s.cfg.SocketBufferSize); err != nil {
		s.log.Warnf("\U0001F4E1 <yellow>UDP Write Buffer Setup Failed, <cyan>%v</cyan></yellow>", err)
	}
}

func (s *Server) openUDPListeners(readerCount int) ([]*net.UDPConn, error) {
	var ip net.IP
	if s.cfg.UDPHost != "" {
		ip = net.ParseIP(s.cfg.UDPHost)
		if ip == nil {
			return nil, fmt.Errorf("invalid UDP_HOST %q: must be an unbracketed IP literal", s.cfg.UDPHost)
		}
	}
	addr := &net.UDPAddr{
		IP:   ip,
		Port: s.cfg.UDPPort,
	}
	desired := readerCount
	if desired < 1 {
		desired = 1
	}

	if desired > 1 {
		conns := make([]*net.UDPConn, 0, desired)
		for i := 0; i < desired; i++ {
			conn, err := listenUDPReusePort(addr)
			if err != nil {
				for _, opened := range conns {
					_ = opened.Close()
				}
				conns = nil
				break
			}
			s.configureSocketBuffers(conn)
			conns = append(conns, conn)
		}
		if len(conns) == desired {
			return conns, nil
		}
	}

	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return nil, err
	}
	s.configureSocketBuffers(conn)
	return []*net.UDPConn{conn}, nil
}

func (s *Server) startDNSWorkers(ctx context.Context, conn *net.UDPConn, reqCh <-chan *request, workerWG *sync.WaitGroup) {
	for i := range s.cfg.EffectiveDNSRequestWorkers() {
		workerWG.Add(1)
		go func(workerID int) {
			defer workerWG.Done()
			s.dnsWorker(ctx, conn, reqCh, workerID)
		}(i + 1)
	}
}

func (s *Server) startReaders(ctx context.Context, conns []*net.UDPConn, readerCount int, reqCh chan<- *request, readErrCh chan<- error, readerWG *sync.WaitGroup) {
	if len(conns) == 0 {
		return
	}

	if readerCount < 1 {
		readerCount = 1
	}

	if len(conns) > 1 {
		for i, conn := range conns {
			readerWG.Add(1)
			go func(readerID int, readerConn *net.UDPConn) {
				defer readerWG.Done()
				if err := s.readLoop(ctx, readerConn, reqCh, readerID); err != nil {
					select {
					case readErrCh <- err:
					default:
					}
				}
			}(i+1, conn)
		}
		return
	}

	conn := conns[0]
	for i := 0; i < readerCount; i++ {
		readerWG.Add(1)
		go func(readerID int) {
			defer readerWG.Done()
			if err := s.readLoop(ctx, conn, reqCh, readerID); err != nil {
				select {
				case readErrCh <- err:
				default:
				}
			}
		}(i + 1)
	}
}

func (s *Server) sessionCleanupLoop(ctx context.Context) {
	interval := s.cfg.SessionCleanupInterval()
	if interval <= 0 {
		interval = 30 * time.Second
	}
	recentlyClosedSweepInterval := 5 * time.Minute
	sessionTimeout := s.cfg.SessionTimeout()
	closedRetention := s.cfg.ClosedSessionRetention()
	invalidCookieWindow := s.invalidCookieWindow

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	lastRecentlyClosedSweep := time.Time{}

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			expired := s.sessions.Cleanup(now, sessionTimeout, closedRetention)
			idleDeferred := s.sessions.CollectIdleDeferredSessions(now, s.deferredIdleCleanupTimeout(interval, sessionTimeout))
			s.sessions.SweepTerminalStreams(now, s.cfg.TerminalStreamRetention())
			if lastRecentlyClosedSweep.IsZero() || now.Sub(lastRecentlyClosedSweep) >= recentlyClosedSweepInterval {
				s.sessions.SweepRecentlyClosedStreams(now)
				lastRecentlyClosedSweep = now
			}
			s.invalidCookieTracker.Cleanup(now, invalidCookieWindow)
			s.purgeDNSQueryFragments(now)
			s.purgeSOCKS5SynFragments(now)
			for _, idleSession := range idleDeferred {
				s.cleanupIdleDeferredSession(idleSession.ID, idleSession.lastActivityNano, now)
			}
			if len(expired) == 0 {
				continue
			}
			for _, expiredSession := range expired {
				s.cleanupClosedSession(expiredSession.ID, expiredSession.record)
			}
			s.log.Infof(
				"\U0001F4E1 <green>Expired Sessions Cleaned, Count: <cyan>%d</cyan></green>",
				len(expired),
			)
		}
	}
}

func (s *Server) deferredIdleCleanupTimeout(cleanupInterval time.Duration, sessionTimeout time.Duration) time.Duration {
	timeout := s.deferredConnectAttemptTimeout()
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	if cleanupInterval <= 0 {
		cleanupInterval = 30 * time.Second
	}
	idle := timeout + cleanupInterval
	if sessionTimeout > 0 && sessionTimeout < idle {
		return sessionTimeout
	}
	return idle
}

func (s *Server) getRequest() *request { return s.requestPool.Get().(*request) }

// putRequest pools req with its buffer, and without what a pooled request
// would otherwise keep alive: a socket, a TCP connection's reply.
func (s *Server) putRequest(req *request) {
	*req = request{buf: req.buf}
	s.requestPool.Put(req)
}

func (s *Server) readLoop(ctx context.Context, conn *net.UDPConn, reqCh chan<- *request, readerID int) error {
	if fallback := s.fallback; fallback != nil {
		return s.readLoopWithFallback(ctx, conn, reqCh, readerID, fallback)
	}
	if handled, err := s.readLoopBatch(ctx, conn, reqCh, readerID); handled {
		return err
	}
	for {
		req := s.getRequest()
		n, addr, err := conn.ReadFromUDPAddrPort(req.buf)
		if err != nil {
			s.putRequest(req)
			return s.readLoopError(ctx, readerID, err)
		}

		// A full queue drops rather than waits. Shutdown closes the socket,
		// which ends the read above.
		req.size, req.addr, req.conn = n, addr, conn
		select {
		case reqCh <- req:
		default:
			s.putRequest(req)
			s.onDrop(addr, len(reqCh), cap(reqCh))
		}
	}
}

func (s *Server) readLoopError(ctx context.Context, readerID int, err error) error {
	if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
		return nil
	}

	s.log.Debugf(
		"\U0001F4A5 <yellow>UDP Read Error, Reader: <cyan>%d</cyan>, Error: <cyan>%v</cyan></yellow>",
		readerID,
		err,
	)
	return err
}

// readLoopWithFallback is the reader when FALLBACK is set: non-DNS datagrams,
// and every datagram of a source the fallback has taken over, go to the
// fallback target; DNS queries are queued as usual.
//
// The datagram is read into one buffer as large as any UDP datagram, so the
// fallback forwards it whole, and a DNS query is then copied into a pooled
// request. Pooled requests keep their small buffers: at 64KB each, a full
// request queue would pin a gigabyte. Fallback runs one reader, so one large
// buffer serves it.
func (s *Server) readLoopWithFallback(ctx context.Context, conn *net.UDPConn, reqCh chan<- *request, readerID int, fallback *udpFallbackManager) error {
	buffer := make([]byte, udpFallbackMaxUDPPacketSize)
	for {
		n, addr, err := conn.ReadFromUDPAddrPort(buffer)
		if err != nil {
			return s.readLoopError(ctx, readerID, err)
		}

		packet := buffer[:n]
		peer := net.UDPAddrFromAddrPort(addr)
		if fallback.ForwardIfActive(packet, peer, conn) {
			continue
		}
		parsed, parseErr, ok := s.safeParseDNSDatagram(packet)
		if !ok {
			continue
		}
		if parseErr != nil {
			fallback.RouteNonDNS(packet, peer, conn)
			continue
		}
		routeDNS, epoch := fallback.RouteDNS(packet, peer, conn)
		if !routeDNS || parsed.Header.QR != 0 {
			continue
		}

		req := s.getRequest()
		if n > len(req.buf) {
			// Larger than any query the server answers; the plain reader
			// would have truncated it and failed to parse it.
			s.putRequest(req)
			continue
		}
		copy(req.buf, packet)
		req.size, req.addr, req.conn = n, addr, conn
		// The parsed packet holds no slice of buffer (names are strings), so
		// it stays valid after the next read reuses buffer.
		req.parsed, req.parseErr, req.hasParsedDNS = parsed, parseErr, true
		req.fallbackEpoch, req.fallbackPeer = epoch, peer
		select {
		case reqCh <- req:
		default:
			s.putRequest(req)
			s.onDrop(addr, len(reqCh), cap(reqCh))
		}
	}
}

type workerScratch struct {
	labelsBuf []byte
	decodeBuf []byte
	openBuf   []byte
	frameBuf  []byte
	sealBuf   []byte
	packedBuf []byte
	bundleBuf []byte
}

func newWorkerScratch() workerScratch {
	return workerScratch{
		labelsBuf: make([]byte, 0, 256),
		decodeBuf: make([]byte, 0, 512),
		openBuf:   make([]byte, 0, 512),
		frameBuf:  make([]byte, 0, 2048),
		sealBuf:   make([]byte, 0, 2048),
		packedBuf: make([]byte, 0, 512),
		bundleBuf: make([]byte, 0, 2048),
	}
}

func (s *Server) dnsWorker(ctx context.Context, conn *net.UDPConn, reqCh <-chan *request, workerID int) {
	// UDP writes finish using the responses before the worker handles the next
	// batch. Larger replies can allocate as usual.
	udpResponses := make([][2048]byte, serverUDPWriteBatchSize)
	var reqBatch [serverUDPWriteBatchSize]*request
	var writeItems [serverUDPWriteBatchSize]udpBatchItem
	var batchWriter udpBatchWriter
	ws := newWorkerScratch()

	flushWrites := func(target *net.UDPConn, items []udpBatchItem) {
		if target == nil || len(items) == 0 {
			return
		}
		if len(items) == 1 {
			if _, err := target.WriteToUDPAddrPort(items[0].packet, items[0].addr); err != nil {
				s.log.Debugf(
					"\U0001F4A5 <yellow>UDP Write Error, Worker: <cyan>%d</cyan>, Remote: <cyan>%v</cyan>, Error: <cyan>%v</cyan></yellow>",
					workerID,
					items[0].addr,
					err,
				)
			}
			return
		}
		sent, err := batchWriter.writeBatch(target, items)
		if err != nil {
			for i := sent; i < len(items); i++ {
				if _, writeErr := target.WriteToUDPAddrPort(items[i].packet, items[i].addr); writeErr != nil {
					s.log.Debugf(
						"\U0001F4A5 <yellow>UDP Write Error, Worker: <cyan>%d</cyan>, Remote: <cyan>%v</cyan>, Error: <cyan>%v</cyan></yellow>",
						workerID,
						items[i].addr,
						writeErr,
					)
				}
			}
		}
	}

	// Run closes the queue once the readers have stopped, which ends this
	// loop. A plain receive, and a check of ctx that takes no lock, cost less
	// per packet than a select on both: every worker locked ctx's channel
	// each time it waited.
	for {
		req, ok := <-reqCh
		if !ok {
			return
		}
		reqBatch[0] = req
		batchLen := 1
		queueClosed := false
		for batchLen < len(reqBatch) {
			select {
			case next, nextOK := <-reqCh:
				if !nextOK {
					queueClosed = true
					break
				}
				reqBatch[batchLen] = next
				batchLen++
			default:
				goto drained
			}
			if queueClosed {
				break
			}
		}
	drained:
		select {
		case <-ctx.Done():
			// Shutting down: what is still queued is dropped, not answered.
			for i := range batchLen {
				s.putRequest(reqBatch[i])
				reqBatch[i] = nil
			}
			if queueClosed {
				return
			}
			continue
		default:
		}

		var batchConn *net.UDPConn
		writeLen := 0
		for i := range batchLen {
			r := reqBatch[i]
			// The client's address is known only here, where the packet was read;
			// everything below used to receive the bytes alone, which is why an
			// mdns node could not report a single online device. Its text is
			// made only for a packet that needs it.
			var responseBuf []byte
			if r.reply == nil {
				// A TCP writer queues the response and needs its own copy.
				responseBuf = udpResponses[i][:0]
			}
			var response []byte
			parked := false
			from := clientAddr{addr: r.addr.Addr()}
			if r.hasParsedDNS {
				response = s.safeHandleParsedPacketWithScratch(&ws, responseBuf, r.buf[:r.size], r.parsed, r.parseErr, from)
			} else {
				response, parked = s.safeHandlePacketForRequest(&ws, responseBuf, r, conn, from)
			}
			if !parked {
				if r.reply != nil {
					r.reply(response)
				} else if len(response) != 0 {
					writeConn := conn
					if r.conn != nil {
						writeConn = r.conn
					}
					if r.fallbackEpoch != nil {
						if err := r.fallbackEpoch.writeIfActive(writeConn, response, r.fallbackPeer); err != nil {
							s.log.Debugf(
								"\U0001F4A5 <yellow>UDP Write Error, Worker: <cyan>%d</cyan>, Remote: <cyan>%v</cyan>, Error: <cyan>%v</cyan></yellow>",
								workerID,
								r.addr,
								err,
							)
						}
					} else {
						if batchConn != nil && writeConn != batchConn {
							flushWrites(batchConn, writeItems[:writeLen])
							writeLen = 0
						}
						batchConn = writeConn
						writeItems[writeLen] = udpBatchItem{packet: response, addr: r.addr}
						writeLen++
					}
				}
			}
		}
		flushWrites(batchConn, writeItems[:writeLen])
		for i := range batchLen {
			s.putRequest(reqBatch[i])
			reqBatch[i] = nil
		}
		if queueClosed {
			return
		}
	}
}

func (s *Server) safeHandlePacket(responseBuf, packet []byte, from clientAddr) (response []byte) {
	return s.safeHandlePacketWithScratch(nil, responseBuf, packet, from)
}

func (s *Server) safeHandlePacketWithScratch(ws *workerScratch, responseBuf, packet []byte, from clientAddr) (response []byte) {
	defer func() {
		if recovered := recover(); recovered != nil {
			if s.log != nil {
				s.log.Errorf(
					"\U0001F4A5 <red>Packet Handler Panic Recovered, <yellow>%v</yellow></red>",
					recovered,
				)
			}
			response = nil
		}
	}()

	return s.handlePacketWithScratch(ws, responseBuf, packet, from)
}

func (s *Server) safeHandlePacketForRequest(ws *workerScratch, responseBuf []byte, req *request, defaultConn *net.UDPConn, from clientAddr) (response []byte, parked bool) {
	defer func() {
		if recovered := recover(); recovered != nil {
			if s.log != nil {
				s.log.Errorf(
					"\U0001F4A5 <red>Packet Handler Panic Recovered, <yellow>%v</yellow></red>",
					recovered,
				)
			}
			response = nil
			parked = false
		}
	}()

	return s.handlePacketForRequest(ws, responseBuf, req.buf[:req.size], req, defaultConn, from)
}

func (s *Server) safeParseDNSDatagram(packet []byte) (parsed DnsParser.LitePacket, parseErr error, ok bool) {
	defer func() {
		if recovered := recover(); recovered != nil {
			if s.log != nil {
				s.log.Errorf(
					"\U0001F4A5 <red>Packet Parser Panic Recovered, <yellow>%v</yellow></red>",
					recovered,
				)
			}
		}
	}()

	parsed, parseErr = DnsParser.ParseDNSDatagramLite(packet)
	return parsed, parseErr, true
}

func (s *Server) safeHandleParsedPacket(responseBuf, packet []byte, parsed DnsParser.LitePacket, parseErr error, from clientAddr) (response []byte) {
	return s.safeHandleParsedPacketWithScratch(nil, responseBuf, packet, parsed, parseErr, from)
}

func (s *Server) safeHandleParsedPacketWithScratch(ws *workerScratch, responseBuf, packet []byte, parsed DnsParser.LitePacket, parseErr error, from clientAddr) (response []byte) {
	defer func() {
		if recovered := recover(); recovered != nil {
			if s.log != nil {
				s.log.Errorf(
					"\U0001F4A5 <red>Packet Handler Panic Recovered, <yellow>%v</yellow></red>",
					recovered,
				)
			}
			response = nil
		}
	}()

	return s.handleParsedPacketWithScratch(ws, responseBuf, packet, parsed, parseErr, from)
}

func (s *Server) onDrop(addr netip.AddrPort, queueLen int, queueCap int) {
	total := s.droppedPackets.Add(1)

	now := logger.NowUnixNano()
	last := s.lastDropLogUnix.Load()
	interval := s.dropLogIntervalNanos
	if interval <= 0 {
		interval = 2_000_000_000
	}
	if now-last < interval {
		return
	}
	if !s.lastDropLogUnix.CompareAndSwap(last, now) {
		return
	}

	s.log.Warnf(
		"\U0001F6A8 <yellow>Request Queue Overloaded</yellow> <magenta>|</magenta> <blue>Dropped</blue>: <magenta>%d</magenta> <magenta>|</magenta> <blue>Queue</blue>: <cyan>%d/%d</cyan> <magenta>|</magenta> <blue>Remote</blue>: <cyan>%v</cyan>",
		total,
		queueLen,
		queueCap,
		addr,
	)
}
