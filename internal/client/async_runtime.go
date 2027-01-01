// ==============================================================================
// MasterDnsVPN
// Author: MasterkinG32
// Github: https://github.com/masterking32
// Year: 2026
// ==============================================================================
// Package client provides the core logic for the MasterDnsVPN client.
// This file (async_runtime.go) handles async parallel background workers.
// ==============================================================================
package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"masterdnsvpn-go/internal/arq"
	"masterdnsvpn-go/internal/client/handlers"
	DnsParser "masterdnsvpn-go/internal/dnsparser"
	Enums "masterdnsvpn-go/internal/enums"
	fragmentStore "masterdnsvpn-go/internal/fragmentstore"
	VpnProto "masterdnsvpn-go/internal/vpnproto"
)

const clientRXDropLogInterval = 2 * time.Second

type asyncReadPacket struct {
	data      []byte
	buf       *[]byte // pooled buffer data is read into; nil if not pooled
	addr      netip.AddrPort
	localAddr string
}

const minAdaptiveLossSamples = 20

func (c *Client) effectiveRecentLoss() (float64, uint64) {
	if c == nil {
		return 0, 0
	}
	var bLoss, qLoss float64
	var bSamples, qSamples uint64
	if c.balancer != nil {
		bLoss, bSamples = c.balancer.RecentActiveLossRatio()
	}
	if c.queries != nil {
		qLoss, qSamples = c.queries.recentLossRatio()
	}
	bOK := bSamples >= minAdaptiveLossSamples
	qOK := qSamples >= minAdaptiveLossSamples
	if bOK && qOK {
		loss := bLoss
		if qLoss > loss {
			loss = qLoss
		}
		samples := bSamples
		if qSamples > samples {
			samples = qSamples
		}
		return loss, samples
	}
	if qOK {
		return qLoss, qSamples
	}
	if bOK {
		return bLoss, bSamples
	}
	samples := bSamples
	if qSamples > samples {
		samples = qSamples
	}
	return 0, samples
}

func (c *Client) runtimePacketDuplicationCount(packetType uint8) int {
	return c.runtimePacketDuplicationCountForTask(packetType, false, nil, 0)
}

func (c *Client) runtimePacketDuplicationCountForTask(packetType uint8, ackOnly bool, selected *Stream_client, seq uint16) int {
	if c == nil {
		return 1
	}

	baseCount := c.cfg.PacketDuplicationCount
	if baseCount < 1 {
		baseCount = 1
	}

	if packetType == Enums.PACKET_PING {
		if c.pingManager != nil && c.pingManager.idle.Load() {
			// A quiet tunnel's keepalive: one lost costs one interval.
			return 1
		}
		return min(baseCount, 2)
	}

	isSetupControl := packetType == Enums.PACKET_STREAM_SYN ||
		packetType == Enums.PACKET_SOCKS5_SYN ||
		packetType == Enums.PACKET_STREAM_CLOSE_READ ||
		packetType == Enums.PACKET_STREAM_CLOSE_WRITE ||
		packetType == Enums.PACKET_SESSION_CAPS ||
		(packetType == Enums.PACKET_PACKED_CONTROL_BLOCKS && !ackOnly)
	if isSetupControl {
		count := baseCount
		if c.cfg.SetupPacketDuplicationCount > count {
			count = c.cfg.SetupPacketDuplicationCount
		}
		return count
	}

	if baseCount == 1 {
		return 1
	}

	lossRatio, samples := c.effectiveRecentLoss()

	if packetType == Enums.PACKET_STREAM_SACK ||
		(packetType == Enums.PACKET_BUNDLED_FRAMES && ackOnly) {
		if samples >= minAdaptiveLossSamples && lossRatio < 0.05 {
			if c.queries != nil && c.queries.inFlightFast() > 2 {
				return 1
			}
			return min(baseCount, 2)
		}
		return baseCount
	}

	if packetType == Enums.PACKET_STREAM_DATA_ACK ||
		(packetType == Enums.PACKET_PACKED_CONTROL_BLOCKS && ackOnly) {
		if samples >= minAdaptiveLossSamples && lossRatio < 0.05 {
			return min(baseCount, 2)
		}
		return baseCount
	}

	if packetType == Enums.PACKET_BUNDLED_FRAMES {
		if samples >= minAdaptiveLossSamples && lossRatio < 0.05 {
			return min(baseCount, 2)
		}
		return baseCount
	}

	if packetType == Enums.PACKET_STREAM_RESEND {
		if samples >= minAdaptiveLossSamples && lossRatio < 0.03 {
			return min(baseCount, 2)
		}
		return baseCount
	}

	if packetType == Enums.PACKET_STREAM_DATA {
		if samples < minAdaptiveLossSamples || lossRatio >= 0.05 {
			return baseCount
		}
		isBulk := false
		if selected != nil && seq >= 2 {
			if arqObj, ok := selected.Stream.(*arq.ARQ); ok && arqObj != nil && arqObj.PendingSendCount() > 2 {
				isBulk = true
			}
		}
		if isBulk && lossRatio < 0.002 && c.queries != nil && c.queries.isCleanLink(time.Now().UnixNano()) {
			return 1
		}
		return min(baseCount, 2)
	}

	return baseCount
}

// StopAsyncRuntime stops all running workers (Readers, Writers, Processors).
// It ensures the UDP socket is closed and all goroutines exit.
func (c *Client) StopAsyncRuntime() {
	c.runtimeReady.Store(false)
	c.queries.reset()
	c.pullsQueued.Store(0)
	if c.asyncCancel != nil {
		c.log.Debugf("\U0001F6D1 <yellow>Stopping Async Runtime...</yellow>")
		c.asyncCancel()
		c.closeTunnelSockets()
		c.asyncWG.Wait()
		c.asyncCancel = nil

		// Final drain to return all buffers to the pool and prevent memory leaks.
		c.drainQueues()
		c.log.Debugf("\U0001F232 <green>Async Runtime stopped cleanly.</green>")
	}

	if c.tcpListener != nil {
		c.tcpListener.Stop()
	}

	if c.dnsListener != nil {
		c.dnsListener.Stop()
	}

	if c.pingManager != nil {
		c.pingManager.Stop()
	}

	c.SaveRankedResolversToFile()
	c.resetRuntimeBindings(false)
}

func (c *Client) resetRuntimeBindings(resetSession bool) {
	if c == nil {
		return
	}

	c.CloseAllStreams()

	c.streamsMu.Lock()
	c.last_stream_id = 0
	c.streamsMu.Unlock()
	c.bumpStreamSetVersion()

	c.dnsResponses = fragmentStore.New[dnsFragmentKey](c.cfg.EffectiveDNSResponseFragmentStoreCap())

	if c.localDNSCache != nil {
		c.localDNSCache.ClearPending()
	}

	if c.socksRateLimit == nil {
		c.socksRateLimit = newSocksRateLimiter()
	} else {
		c.socksRateLimit.Reset()
	}

	c.closeResolverConnPools()
	c.clearDispatchSignal()
	c.clearPlannerQueueSpaceSignal()
	c.clearSessionResetPending()
	if resetSession {
		c.resetSessionState(true)
	}
}

func (c *Client) clearDispatchSignal() {
	if c == nil || c.dispatchSignal == nil {
		return
	}
	for {
		select {
		case <-c.dispatchSignal:
		default:
			return
		}
	}
}

func (c *Client) clearPlannerQueueSpaceSignal() {
	if c == nil || c.plannerQueueSpaceSignal == nil {
		return
	}
	for {
		select {
		case <-c.plannerQueueSpaceSignal:
		default:
			return
		}
	}
}

func (c *Client) signalPlannerQueueSpace() {
	if c == nil || c.plannerQueueSpaceSignal == nil {
		return
	}
	select {
	case c.plannerQueueSpaceSignal <- struct{}{}:
	default:
	}
}

func (c *Client) plannerQueueHasCapacity(needed int) bool {
	if c == nil || c.plannerQueue == nil {
		return false
	}

	if needed <= 0 {
		needed = 1
	}

	return cap(c.plannerQueue)-len(c.plannerQueue) >= needed
}

func (c *Client) onRXDrop(addr netip.AddrPort) {
	if c == nil {
		return
	}

	total := c.rxDroppedPackets.Add(1)
	now := time.Now().UnixNano()
	last := c.lastRXDropLogUnix.Load()
	if now-last < clientRXDropLogInterval.Nanoseconds() {
		return
	}
	if !c.lastRXDropLogUnix.CompareAndSwap(last, now) {
		return
	}

	queueLen := 0
	queueCap := 0
	if c.rxChannel != nil {
		queueLen = len(c.rxChannel)
		queueCap = cap(c.rxChannel)
	}

	c.log.Warnf(
		"🚨 <yellow>RX queue overloaded</yellow> <magenta>|</magenta> <blue>Dropped</blue>: <cyan>%d</cyan> <magenta>|</magenta> <blue>Remote</blue>: <cyan>%v</cyan> <magenta>|</magenta> <blue>Queue</blue>: <cyan>%d/%d</cyan>",
		total,
		addr,
		queueLen,
		queueCap,
	)
}

func (c *Client) resetSessionState(resetSessionCookie bool) {
	if c == nil {
		return
	}
	c.sessionReady = false
	c.sessionID = 0
	c.sessionKeys.Store(nil)
	c.serverCaps.Store(0)
	if resetSessionCookie {
		c.sessionCookie = 0
	}
	c.responseMode = 0
	c.clearSessionInitBusyUntil()
	c.resetSessionInitState()
}

func (c *Client) requestSessionRestart(reason string) {
	if c == nil {
		return
	}
	if !c.runtimeResetPending.CompareAndSwap(false, true) {
		return
	}
	if c.log != nil {
		c.log.Warnf("🔄 <yellow>Session restart requested</yellow>: <cyan>%s</cyan>", reason)
	}
	if c.sessionResetSignal != nil {
		select {
		case c.sessionResetSignal <- struct{}{}:
		default:
		}
	}
}

func (c *Client) clearRuntimeResetRequest() {
	if c == nil {
		return
	}
	c.runtimeResetPending.Store(false)
	if c.sessionResetSignal == nil {
		return
	}
	for {
		select {
		case <-c.sessionResetSignal:
		default:
			return
		}
	}
}

// StartAsyncRuntime initializes the parallel system for tunnel I/O and processing.
func (c *Client) StartAsyncRuntime(parentCtx context.Context) error {
	// 1. Ensure any previous instance is completely stopped.
	c.StopAsyncRuntime()

	// 2. Setup session context.
	runtimeCtx, cancel := context.WithCancel(parentCtx)
	c.asyncCancel = cancel
	started := false
	defer func() {
		if started {
			return
		}
		cancel()
		if c.tcpListener != nil {
			c.tcpListener.Stop()
			c.tcpListener = nil
		}
		if c.dnsListener != nil {
			c.dnsListener.Stop()
			c.dnsListener = nil
		}
		c.closeTunnelSockets()
		c.asyncCancel = nil
		c.resetRuntimeBindings(false)
	}()

	// 3. Open dedicated UDP sockets for each RX/TX worker.
	conns := make([]*net.UDPConn, 0, c.tunnelRX_TX_Workers)
	for i := 0; i < c.tunnelRX_TX_Workers; i++ {
		conn, err := c.listenUDPProtected(runtimeCtx, ":0")
		if err != nil {
			for _, opened := range conns {
				_ = opened.Close()
			}
			cancel()
			c.asyncCancel = nil
			return fmt.Errorf("failed to open tunnel socket %d/%d: %w", i+1, c.tunnelRX_TX_Workers, err)
		}
		conns = append(conns, conn)
	}

	c.tunnelConns = conns

	c.log.Infof("\U0001F4E1 <cyan>Async Runtime Initialized: <green>%d RX/TX Workers</green>, <green>%d Processors</green></cyan>",
		c.tunnelRX_TX_Workers, c.tunnelProcessWorkers)

	// Start TCP/SOCKS Proxy Listener. A load-balanced server has none: the
	// pool listens once, for every server.
	if c.pool == nil {
		c.tcpListener = NewTCPListener(c, c.cfg.ProtocolType)
		if err := c.tcpListener.Start(runtimeCtx, c.cfg.ListenIP, c.cfg.ListenPort); err != nil {
			c.log.Errorf("<red>❌ Failed to start %s proxy: %v</red>", c.cfg.ProtocolType, err)
			return err
		}
	}

	// Start DNS Listener if enabled
	if c.cfg.LocalDNSEnabled && c.pool == nil {
		c.dnsListener = NewDNSListener(c)
		if err := c.dnsListener.Start(runtimeCtx, c.cfg.LocalDNSIP, c.cfg.LocalDNSPort); err != nil {
			c.log.Errorf("<red>❌ Failed to start DNS resolver: %v</red>", err)
			return err
		}
	}

	// 6. Spawn Reader Workers (High-speed ingestion)
	for i := 0; i < c.tunnelRX_TX_Workers; i++ {
		c.asyncWG.Add(1)
		go c.asyncReaderWorker(runtimeCtx, i, conns[i])
	}

	// 5. Spawn Processor Workers (Parallel data analysis)
	for i := 0; i < c.tunnelProcessWorkers; i++ {
		c.asyncWG.Add(1)
		go c.asyncProcessorWorker(runtimeCtx, i)
	}

	// 6. Spawn merged TX Workers (routing + encoding + UDP send stage)
	for i := 0; i < c.tunnelRX_TX_Workers; i++ {
		c.asyncWG.Add(1)
		go c.asyncTXWorker(runtimeCtx, i, conns[i])
	}

	// 8. Spawn Dispatcher (Fair Queuing & Packing)
	c.asyncWG.Add(1)
	go c.asyncStreamDispatcher(runtimeCtx)

	// 9. Stream lifecycle cleanup.
	c.asyncWG.Add(1)
	go c.asyncStreamCleanupWorker(runtimeCtx)

	started = true
	return nil
}

func (c *Client) asyncStreamCleanupWorker(ctx context.Context) {
	defer c.asyncWG.Done()

	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	fragmentPurgeCounter := 0

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			c.cleanupRecentlyClosedStreams(now)

			// Purge stale DNS response fragments every 10 seconds to prevent
			// memory leaks when no new fragments arrive for a given key.
			fragmentPurgeCounter++
			if fragmentPurgeCounter >= 10 {
				fragmentPurgeCounter = 0
				if c.dnsResponses != nil {
					c.dnsResponses.Purge(now, c.cfg.DNSResponseFragmentTimeout())
				}
			}

			c.streamsMu.RLock()
			streams := make([]*Stream_client, 0, len(c.active_streams))
			for _, s := range c.active_streams {
				if s != nil {
					streams = append(streams, s)
				}
			}
			c.streamsMu.RUnlock()

			var removeIDs []uint16
			for _, s := range streams {
				if s == nil || s.StreamID == 0 {
					continue
				}
				a, ok := s.Stream.(*arq.ARQ)
				if !ok || a == nil {
					continue
				}

				switch a.State() {
				case arq.StateDraining:
					if s.StatusValue() != streamStatusCancelled {
						s.SetStatus(streamStatusDraining)
					}
				case arq.StateHalfClosedLocal, arq.StateHalfClosedRemote, arq.StateClosing:
					if s.StatusValue() != streamStatusCancelled {
						s.SetStatus(streamStatusClosing)
					}
				case arq.StateTimeWait:
					if s.StatusValue() != streamStatusCancelled {
						s.SetStatus(streamStatusTimeWait)
					}
				}

				if !a.IsClosed() {
					if s.StatusValue() == streamStatusCancelled {
						if since := s.TerminalSince(); !since.IsZero() && now.Sub(since) >= c.cfg.ClientCancelledSetupRetention() {
							removeIDs = append(removeIDs, s.StreamID)
						}
					}
					continue
				}

				s.MarkTerminal(now)
				if s.StatusValue() != streamStatusCancelled {
					s.SetStatus(streamStatusTimeWait)
				}
				if since := s.TerminalSince(); !since.IsZero() && now.Sub(since) >= c.cfg.ClientTerminalStreamRetention() {
					removeIDs = append(removeIDs, s.StreamID)
				}
			}

			for _, streamID := range removeIDs {
				c.removeStream(streamID)
			}
		}
	}
}

// drainQueues removes any stale packets from TX and RX channels.
// Buffers from the RX channel are returned to the pool to prevent leaks.
func (c *Client) drainQueues() {
	// Drain TX
	for {
		select {
		case task := <-c.plannerQueue:
			if !task.wasPacked && task.selected != nil && task.item != nil {
				task.selected.ReleaseTXPacket(task.item)
			}
		default:
			goto drainRX
		}
	}
drainRX:
	// Drain RX and return buffers to pool
	for {
		select {
		case pkt := <-c.rxChannel:
			c.putRuntimeUDPBuffer(pkt.buf)
		default:
			return
		}
	}
}

func (c *Client) closeTunnelSockets() {
	if c == nil || len(c.tunnelConns) == 0 {
		return
	}
	for _, conn := range c.tunnelConns {
		if conn != nil {
			_ = conn.Close()
		}
	}
	c.tunnelConns = nil
}

// asyncTXWorker chooses runtime targets, applies fan-out policy, encodes the
// tunnel payload using worker-local scratch buffers, and sends DNS datagrams
// directly on its assigned socket.
func (c *Client) asyncTXWorker(ctx context.Context, id int, conn *net.UDPConn) {
	defer c.asyncWG.Done()
	c.log.Debugf("\U0001F680 <green>TX Worker <cyan>#%d</cyan> started</green>", id)
	defaultDomain := ""
	if len(c.cfg.Domains) > 0 {
		defaultDomain = c.cfg.Domains[0]
	}

	localAddr := ""
	if conn != nil && conn.LocalAddr() != nil {
		localAddr = conn.LocalAddr().String()
	}
	var lastDeadline time.Time
	refreshWindow := c.tunnelPacketTimeout / 2
	if refreshWindow < 250*time.Millisecond {
		refreshWindow = 250 * time.Millisecond
	}

	preparedDomainByName := make(map[string]preparedTunnelDomain, max(1, len(c.cfg.Domains)))
	packetByDomain := make(map[string][]byte)
	var connsBuf [8]Connection
	var framesBuf [8]encodedOutboundDatagram
	var batchWriter udpBatchWriter
	type txBatchMeta struct {
		serverKey string
		longPoll  bool
	}
	var txItems [clientUDPWriteBatchSize]udpBatchItem
	var txMeta [clientUDPWriteBatchSize]txBatchMeta
	var txTasks [4]plannerTask
	var txCopyBufs [clientUDPWriteBatchSize][2048]byte
	scratch := txEncodeScratch{
		rawBuf:     make([]byte, 0, 512),
		sealedBuf:  make([]byte, 0, 512),
		encodedBuf: make([]byte, 0, 512),
		dnsBuf:     make([]byte, 0, 512),
	}

	flushBatch := func(n int, now time.Time) {
		if n == 0 {
			return
		}
		if c.tunnelPacketTimeout > 0 {
			if lastDeadline.IsZero() || now.Add(refreshWindow).After(lastDeadline) {
				lastDeadline = now.Add(c.tunnelPacketTimeout)
				_ = conn.SetWriteDeadline(lastDeadline)
			}
		}
		if n == 1 {
			item := txItems[0]
			meta := txMeta[0]
			if _, err := conn.WriteToUDPAddrPort(item.packet, item.addr); err == nil {
				c.queries.sentAddrPortWithOptions(item.packet, item.addr, localAddr, now, meta.longPoll)
				c.balancer.TrackResolverSendAddrPortWithOptions(
					item.packet,
					item.addr,
					localAddr,
					meta.serverKey,
					now,
					c.tunnelPacketTimeout,
					meta.longPoll,
				)
			}
			return
		}
		sent, err := batchWriter.writeBatch(conn, txItems[:n])
		for i := range sent {
			item := txItems[i]
			meta := txMeta[i]
			c.queries.sentAddrPortWithOptions(item.packet, item.addr, localAddr, now, meta.longPoll)
			c.balancer.TrackResolverSendAddrPortWithOptions(
				item.packet,
				item.addr,
				localAddr,
				meta.serverKey,
				now,
				c.tunnelPacketTimeout,
				meta.longPoll,
			)
		}
		if err != nil {
			for i := sent; i < n; i++ {
				item := txItems[i]
				meta := txMeta[i]
				if _, writeErr := conn.WriteToUDPAddrPort(item.packet, item.addr); writeErr == nil {
					c.queries.sentAddrPortWithOptions(item.packet, item.addr, localAddr, now, meta.longPoll)
					c.balancer.TrackResolverSendAddrPortWithOptions(
						item.packet,
						item.addr,
						localAddr,
						meta.serverKey,
						now,
						c.tunnelPacketTimeout,
						meta.longPoll,
					)
				}
			}
		}
	}

	for {
		select {
		case <-ctx.Done():
			return
		case task, ok := <-c.plannerQueue:
			c.signalPlannerQueueSpace()
			if !ok {
				return
			}

			txTasks[0] = task
			taskCount := 1
			queueClosed := false
			for taskCount < len(txTasks) {
				select {
				case extra, ok := <-c.plannerQueue:
					c.signalPlannerQueueSpace()
					if !ok {
						queueClosed = true
						break
					}
					txTasks[taskCount] = extra
					taskCount++
				default:
					goto drained
				}
				if queueClosed {
					break
				}
			}
		drained:
			now := time.Now()
			if taskCount == 1 {
				t := txTasks[0]
				targetCount := t.dupCount
				if targetCount < 1 {
					targetCount = 1
				}
				minUploadBytes := len(t.opts.Payload)
				if c.usingCompactV2() && minUploadBytes > 0 {
					saving := 3
					if (t.opts.PacketType == Enums.PACKET_STREAM_DATA || t.opts.PacketType == Enums.PACKET_STREAM_RESEND) &&
						t.opts.FragmentID == 0 && t.opts.TotalFragments == 0 {
						saving = 5
					}
					minUploadBytes -= saving
					if minUploadBytes < 0 {
						minUploadBytes = 0
					}
				}
				conns, err := c.balancer.SelectTargetsForPayloadInto(connsBuf[:0], t.opts.PacketType, t.opts.StreamID, targetCount, minUploadBytes)
				if err != nil {
					conns = nil
				}
				if len(conns) == 0 {
					c.applyPlannerNoConnectionPolicy(t)
					if queueClosed {
						return
					}
					continue
				}
				if len(preparedDomainByName) >= 64 {
					clear(preparedDomainByName)
				}
				frames, err := c.buildPlannedOutboundFramesInto(t, conns, defaultDomain, packetByDomain, preparedDomainByName, framesBuf[:0], &scratch)
				if err != nil || len(frames) == 0 {
					c.releasePlannerTask(t)
					if queueClosed {
						return
					}
					continue
				}
				batchLen := 0
				for _, frame := range frames {
					if !frame.addr.IsValid() || len(frame.packet) == 0 {
						continue
					}
					if batchLen == len(txItems) {
						flushBatch(batchLen, now)
						batchLen = 0
					}
					txItems[batchLen] = udpBatchItem{packet: frame.packet, addr: frame.addr}
					txMeta[batchLen] = txBatchMeta{serverKey: frame.serverKey, longPoll: t.longPoll}
					batchLen++
				}
				flushBatch(batchLen, now)
				c.releasePlannerTask(t)
				if queueClosed {
					return
				}
				continue
			}

			batchLen := 0
			for ti := range taskCount {
				t := txTasks[ti]
				targetCount := t.dupCount
				if targetCount < 1 {
					targetCount = 1
				}
				minUploadBytes := len(t.opts.Payload)
				if c.usingCompactV2() && minUploadBytes > 0 {
					saving := 3
					if (t.opts.PacketType == Enums.PACKET_STREAM_DATA || t.opts.PacketType == Enums.PACKET_STREAM_RESEND) &&
						t.opts.FragmentID == 0 && t.opts.TotalFragments == 0 {
						saving = 5
					}
					minUploadBytes -= saving
					if minUploadBytes < 0 {
						minUploadBytes = 0
					}
				}
				conns, err := c.balancer.SelectTargetsForPayloadInto(connsBuf[:0], t.opts.PacketType, t.opts.StreamID, targetCount, minUploadBytes)
				if err != nil {
					conns = nil
				}
				if len(conns) == 0 {
					c.applyPlannerNoConnectionPolicy(t)
					continue
				}
				if len(preparedDomainByName) >= 64 {
					clear(preparedDomainByName)
				}
				frames, err := c.buildPlannedOutboundFramesInto(t, conns, defaultDomain, packetByDomain, preparedDomainByName, framesBuf[:0], &scratch)
				if err != nil || len(frames) == 0 {
					c.releasePlannerTask(t)
					continue
				}
				for _, frame := range frames {
					if !frame.addr.IsValid() || len(frame.packet) == 0 {
						continue
					}
					if batchLen == len(txItems) {
						flushBatch(batchLen, now)
						batchLen = 0
					}
					var pkt []byte
					if len(frame.packet) <= len(txCopyBufs[batchLen]) {
						n := copy(txCopyBufs[batchLen][:], frame.packet)
						pkt = txCopyBufs[batchLen][:n]
					} else {
						pkt = make([]byte, len(frame.packet))
						copy(pkt, frame.packet)
					}
					txItems[batchLen] = udpBatchItem{packet: pkt, addr: frame.addr}
					txMeta[batchLen] = txBatchMeta{serverKey: frame.serverKey, longPoll: t.longPoll}
					batchLen++
				}
				c.releasePlannerTask(t)
			}
			flushBatch(batchLen, now)
			if queueClosed {
				return
			}
		}
	}
}

func (c *Client) applyPlannerNoConnectionPolicy(task plannerTask) {
	switch {
	case c.shouldRetainPlannerTaskWithoutConnection(task):
		c.requeuePlannerTaskForRetry(task)
	case c.shouldDropPlannerTaskWithoutConnection(task):
		c.releasePlannerTask(task)
	default:
		c.releasePlannerTask(task)
	}
}

func (c *Client) shouldRetainPlannerTaskWithoutConnection(task plannerTask) bool {
	return task.opts.PacketType == Enums.PACKET_STREAM_DATA || task.opts.PacketType == Enums.PACKET_STREAM_RESEND
}

func (c *Client) shouldDropPlannerTaskWithoutConnection(task plannerTask) bool {
	return !c.shouldRetainPlannerTaskWithoutConnection(task)
}

func (c *Client) requeuePlannerTaskForRetry(task plannerTask) {
	if task.selected == nil || task.item == nil || task.wasPacked {
		return
	}
	task.selected.PushTXPacket(
		Enums.DefaultPacketPriority(task.item.PacketType),
		task.item.PacketType,
		task.item.SequenceNum,
		task.item.FragmentID,
		task.item.TotalFragments,
		task.item.CompressionType,
		task.item.TTL,
		task.item.Payload,
	)
	c.releasePlannerTask(task)
}

func (c *Client) releasePlannerTask(task plannerTask) {
	if task.pull {
		c.notePullSent()
	}
	if !task.wasPacked && task.selected != nil {
		task.selected.ReleaseTXPacket(task.item)
	}
}

func (c *Client) buildPlannedOutboundFramesInto(
	task plannerTask,
	conns []Connection,
	defaultDomain string,
	packetByDomain map[string][]byte,
	preparedDomainByName map[string]preparedTunnelDomain,
	frames []encodedOutboundDatagram,
	scratch *txEncodeScratch,
) ([]encodedOutboundDatagram, error) {
	encoded, err := c.buildEncodedAutoInto(scratch, task.opts)
	if err != nil {
		return nil, err
	}

	var (
		firstDomain    string
		firstDNSPacket []byte
	)

	if len(packetByDomain) > 0 {
		clear(packetByDomain)
	}

	frames = frames[:0]

	for _, resolverConn := range conns {
		domain := resolverConn.Domain
		if domain == "" {
			domain = defaultDomain
		}

		addr, err := c.getResolverAddrPort(resolverConn)
		if err != nil {
			continue
		}

		prepared, cachedPrepared := preparedDomainByName[domain]
		if !cachedPrepared {
			prepared, err = prepareTunnelDomain(domain)
			if err != nil {
				continue
			}
			if preparedDomainByName == nil {
				preparedDomainByName = make(map[string]preparedTunnelDomain, len(conns))
			}
			preparedDomainByName[domain] = prepared
		}

		var dnsPacket []byte
		switch {
		case firstDNSPacket == nil:
			var dnsDst []byte
			if scratch != nil {
				dnsDst = scratch.dnsBuf[:0]
			}
			dnsPacket, err = DnsParser.BuildTunnelTXTQuestionPacketPreparedInto(dnsDst, prepared.normalized, prepared.qname, encoded, Enums.DNS_RECORD_TYPE_TXT, EDnsSafeUDPSize)
			if err != nil {
				continue
			}
			if scratch != nil {
				scratch.dnsBuf = dnsPacket
			}
			firstDomain = domain
			firstDNSPacket = dnsPacket
		case domain == firstDomain:
			dnsPacket = firstDNSPacket
		default:
			if packetByDomain == nil {
				packetByDomain = make(map[string][]byte, max(0, len(conns)-1))
			}
			var cached bool
			dnsPacket, cached = packetByDomain[domain]
			if !cached {
				dnsPacket, err = DnsParser.BuildTunnelTXTQuestionPacketPrepared(prepared.normalized, prepared.qname, encoded, Enums.DNS_RECORD_TYPE_TXT, EDnsSafeUDPSize)
				if err != nil {
					continue
				}
				packetByDomain[domain] = dnsPacket
			}
		}

		frames = append(frames, encodedOutboundDatagram{
			addr:      addr,
			serverKey: resolverConn.Key,
			packet:    dnsPacket,
		})
	}

	return frames, nil
}

// asyncReaderWorker reads raw UDP data and pushes to the rxChannel (Internal Queue).
func (c *Client) asyncReaderWorker(ctx context.Context, id int, conn *net.UDPConn) {
	defer c.asyncWG.Done()
	c.log.Debugf("\U0001F442 <green>Reader Worker <cyan>#%d</cyan> started</green>", id)
	localAddr := ""
	if conn != nil && conn.LocalAddr() != nil {
		localAddr = conn.LocalAddr().String()
	}

	var batchReader udpBatchReader
	defer batchReader.release(c.putRuntimeUDPBuffer)
	var readSlots [clientUDPReadBatchSize]udpBatchReadSlot
	useBatch := true

	for {
		select {
		case <-ctx.Done():
			return
		default:
			if useBatch {
				n, err := batchReader.readBatch(c.getRuntimeUDPBuffer, c.putRuntimeUDPBuffer, conn, readSlots[:])
				if err != nil {
					if errors.Is(err, errBatchUnsupported) {
						batchReader.release(c.putRuntimeUDPBuffer)
						useBatch = false
						continue
					}
					if ctx.Err() != nil {
						return
					}
					continue
				}
				for i := range n {
					slot := readSlots[i]
					readSlots[i] = udpBatchReadSlot{}
					buf := *slot.buf
					if slot.n < 12 || (buf[2]&0x80) == 0 {
						c.putRuntimeUDPBuffer(slot.buf)
						continue
					}
					packetData := buf[:slot.n]
					normAddr := normalizeAddrPort(slot.addr)
					select {
					case c.rxChannel <- asyncReadPacket{data: packetData, buf: slot.buf, addr: normAddr, localAddr: localAddr}:
					default:
						c.putRuntimeUDPBuffer(slot.buf)
						c.onRXDrop(normAddr)
					}
				}
				continue
			}

			bufRef := c.getRuntimeUDPBuffer()
			buf := *bufRef
			n, addr, err := conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				c.putRuntimeUDPBuffer(bufRef)
				if ctx.Err() != nil {
					return
				}
				continue
			}

			if n < 12 { // Basic DNS header length
				c.putRuntimeUDPBuffer(bufRef)
				continue
			}

			// Shallow check: DNS Response bit (QR=1)
			// DNS Header: ID(2), Flags(2)... Flags first byte bit 7 is QR.
			if (buf[2] & 0x80) == 0 {
				// Not a response, we are a client, we only care about responses.
				c.putRuntimeUDPBuffer(bufRef)
				continue
			}

			packetData := buf[:n]
			normAddr := normalizeAddrPort(addr)

			select {
			case c.rxChannel <- asyncReadPacket{data: packetData, buf: bufRef, addr: normAddr, localAddr: localAddr}:
			default:
				// Queue full! Drop packet and RECYCLE buffer.
				c.putRuntimeUDPBuffer(bufRef)
				c.onRXDrop(normAddr)
			}
		}
	}
}

// asyncProcessorWorker pulls from rxChannel and performs the actual packet handling.
func (c *Client) asyncProcessorWorker(ctx context.Context, id int) {
	defer c.asyncWG.Done()
	c.log.Debugf("\U0001F3D7  <green>Processor Worker <cyan>#%d</cyan> started</green>", id)
	var scratch DnsParser.ExtractScratch
	for {
		select {
		case <-ctx.Done():
			return
		case pkt := <-c.rxChannel:
			c.handleInboundPacketAddrPort(pkt.data, pkt.addr, pkt.localAddr, &scratch)

			// RECYCLE buffer back to the pool.
			c.putRuntimeUDPBuffer(pkt.buf)
		}
	}
}

// handleInboundPacket is the central entry point for all received tunnel packets.
func (c *Client) handleInboundPacket(data []byte, addr *net.UDPAddr, localAddr string) {
	c.handleInboundPacketAddrPort(data, queryResolverEndpoint(addr), localAddr, nil)
}

func (c *Client) handleInboundPacketAddrPort(data []byte, addr netip.AddrPort, localAddr string, scratch *DnsParser.ExtractScratch) {
	now := time.Now()
	c.queries.answeredAddrPort(data, addr, localAddr, now)

	// 1. Extract VPN Packet from DNS Response
	vpnPacket, trusted, err := c.decodeInboundWithScratch(data, scratch)
	if err != nil {
		if errors.Is(err, DnsParser.ErrTXTAnswerMissing) {
			// 🔴 A failure, whatever the RCODE. In a session the server answers
			// every query with a TXT record - queued data or a PONG - so a
			// reply without one is a resolver that stripped, filtered or
			// truncated it: a path that carries nothing. It used to count as a
			// success, with the shortest round trip of all (the resolver never
			// asked anyone) and no loss, and the least-loss strategies then sent
			// every query to it while a working resolver sat idle. As a failure
			// it loses its rank at once, and auto-disable can take it out until
			// a recheck finds it carrying the tunnel again.
			c.balancer.TrackResolverFailureAddrPort(data, addr, localAddr, now)
			return
		}
		return
	}

	if !trusted {
		// Parsed, but nothing this session will act on: not credited, for the
		// same reason as an empty answer - the path delivered nothing.
		c.balancer.TrackResolverFailureAddrPort(data, addr, localAddr, now)
		return
	}
	c.balancer.TrackResolverSuccessAddrPort(
		data,
		addr,
		localAddr,
		now,
		0,
	)

	// 2. Notify activity monitor (PingManager)
	c.NotifyPacket(vpnPacket.PacketType, true)
	c.notePulledData(vpnPacket.PacketType, now)

	// 3. Queue deterministic non-data ACKs before any handler logic runs.
	if handled := c.preprocessInboundPacket(vpnPacket); handled {
		return
	}

	// 4. Dispatch to Packet Handlers via Registry
	if err := handlers.Dispatch(c, vpnPacket, nil); err != nil {
		c.log.Debugf("\U0001F6A8 <red>Handler execution failed: %v</red>", err)
	}
}

// decodeInbound reads a tunnel response. trusted=false means it parsed but
// must not be acted on.
//
// 🔴 A v2 session's server seals everything it sends. An unsealed packet
// claiming to be session traffic was made by someone without the keys - it is
// dropped before it can touch a stream.
func (c *Client) decodeInbound(data []byte) (VpnProto.Packet, bool, error) {
	return c.decodeInboundWithScratch(data, nil)
}

func (c *Client) decodeInboundWithScratch(data []byte, scratch *DnsParser.ExtractScratch) (VpnProto.Packet, bool, error) {
	var open func(dst, blob []byte) ([]byte, bool)
	keys := c.sessionKeys.Load()
	if keys != nil {
		open = keys.OpenDownTo
	}
	vpnPacket, sealed, err := DnsParser.ExtractVPNResponseWithSessionScratch(data, c.responseMode == mtuProbeBase64Reply, open, c.sessionID, c.sessionCookie, c.usingCompactV2(), scratch)
	if err != nil {
		return vpnPacket, false, err
	}
	if keys != nil && !sealed && !acceptUnsealedInV2Session(vpnPacket.PacketType) {
		return vpnPacket, false, nil
	}
	return vpnPacket, true, nil
}

// acceptUnsealedInV2Session lists what a v2 session still takes in clear: the
// replies a server gives without knowing (or before having) the session's keys
// - "that session is gone", "the node is full", and MTU probe answers. None of
// them carries data, and each is checked by its own handler.
func acceptUnsealedInV2Session(packetType uint8) bool {
	switch packetType {
	case Enums.PACKET_ERROR_DROP, Enums.PACKET_SESSION_BUSY, Enums.PACKET_MTU_UP_RES, Enums.PACKET_MTU_DOWN_RES:
		return true
	default:
		return false
	}
}
