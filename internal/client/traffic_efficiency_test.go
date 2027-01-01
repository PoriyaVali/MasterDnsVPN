package client

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"masterdnsvpn-go/internal/arq"
	baseCodec "masterdnsvpn-go/internal/basecodec"
	Enums "masterdnsvpn-go/internal/enums"
	"masterdnsvpn-go/internal/mlq"
	"masterdnsvpn-go/internal/sessioncrypto"
	VpnProto "masterdnsvpn-go/internal/vpnproto"
)

func compactV2Client(t *testing.T) *Client {
	t.Helper()
	c := v2Client(t, "on")
	_, _, _, keys, err := c.buildSessionInitPayload()
	if err != nil {
		t.Fatal(err)
	}
	c.sessionKeys.Store(keys)
	c.sessionID, c.sessionCookie = 5, 9
	c.cfg.PacketDuplicationCount, c.cfg.SetupPacketDuplicationCount = 3, 5
	return c
}

func TestV2PingDropsOnlyUnusedBody(t *testing.T) {
	c := compactV2Client(t)
	payload, err := c.sessionPingPayload()
	if err != nil || len(payload) != 0 {
		t.Fatalf("v2 ping body: len=%d err=%v", len(payload), err)
	}
	seen := make(map[string]bool)
	for i := 0; i < 64; i++ {
		raw, err := VpnProto.BuildRaw(VpnProto.BuildOptions{
			SessionID: c.sessionID, SessionCookie: c.sessionCookie, PacketType: Enums.PACKET_PING, Payload: payload,
		})
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := c.encodeFrame(c.sessionID, Enums.PACKET_PING, raw)
		if err != nil {
			t.Fatal(err)
		}
		if seen[string(encoded)] {
			t.Fatal("compact ping reused its encrypted query name")
		}
		seen[string(encoded)] = true
		wire, err := baseCodec.Decode(encoded)
		if err != nil || len(wire) != len(raw)+sessioncrypto.UpOverhead {
			t.Fatalf("AEAD overhead changed: sealed=%d raw=%d err=%v", len(wire), len(raw), err)
		}
		opened, ok := c.sessionKeys.Load().OpenUp(wire)
		if !ok || !bytes.Equal(opened, raw) {
			t.Fatal("compact ping did not authenticate and round trip")
		}
		for pos := range wire {
			corrupt := bytes.Clone(wire)
			corrupt[pos] ^= 1
			if _, ok := c.sessionKeys.Load().OpenUp(corrupt); ok {
				t.Fatalf("tampering with byte %d was accepted", pos)
			}
		}
	}
	legacyRaw, _ := VpnProto.BuildRaw(VpnProto.BuildOptions{SessionID: c.sessionID, SessionCookie: c.sessionCookie, PacketType: Enums.PACKET_PING, Payload: []byte("PO:1234")})
	legacyEncoded, err := c.encodeFrame(c.sessionID, Enums.PACKET_PING, legacyRaw)
	if err != nil {
		t.Fatal(err)
	}
	for compact := range seen {
		if got := len(legacyEncoded) - len(compact); got != 11 {
			t.Fatalf("query-label saving = %d bytes, want 11", got)
		}
	}
}

func TestLegacyPingRetainsCacheBustingBody(t *testing.T) {
	c := &Client{}
	first, err := c.sessionPingPayload()
	if err != nil || len(first) != 7 || string(first[:3]) != "PO:" {
		t.Fatalf("legacy ping format changed: len=%d err=%v", len(first), err)
	}
	second, err := c.sessionPingPayload()
	if err != nil || bytes.Equal(first, second) {
		t.Fatal("legacy ping lost its random cache-busting suffix")
	}
}

func TestDispatcherPreservesPackedACKCopies(t *testing.T) {
	// 1. Cold-start ackOnly packed block uses PacketDuplicationCount (3), not SetupPacketDuplicationCount (5).
	t.Run("AckOnlyColdStart", func(t *testing.T) {
		c := compactV2Client(t)
		c.maxPackedBlocks = 8
		c.plannerQueue = make(chan plannerTask, 4)
		s := &Stream_client{client: c, StreamID: 1, txQueue: mlq.New[*clientStreamTXPacket](8)}
		c.active_streams = map[uint16]*Stream_client{1: s}
		c.bumpStreamSetVersion()
		for seq := uint16(1); seq <= 2; seq++ {
			if !s.PushTXPacket(0, Enums.PACKET_STREAM_DATA_ACK, seq, 0, 0, 0, 0, nil) {
				t.Fatal("failed to queue ACK")
			}
		}
		ctx, cancel := context.WithCancel(context.Background())
		c.asyncWG.Add(1)
		go c.asyncStreamDispatcher(ctx)
		defer func() { cancel(); c.asyncWG.Wait() }()
		select {
		case task := <-c.plannerQueue:
			if task.opts.PacketType != Enums.PACKET_PACKED_CONTROL_BLOCKS || task.dupCount != 3 || len(task.opts.Payload) != 2*VpnProto.PackedControlBlockSize {
				t.Fatalf("unexpected cold ackOnly packed task: type=%d copies=%d payload=%d", task.opts.PacketType, task.dupCount, len(task.opts.Payload))
			}
		case <-time.After(time.Second):
			t.Fatal("dispatcher did not emit the ACK batch")
		}
	})

	// 2. Warm clean link ackOnly packed block caps at 2 copies.
	t.Run("AckOnlyWarmClean", func(t *testing.T) {
		c := compactV2Client(t)
		c.maxPackedBlocks = 8
		c.plannerQueue = make(chan plannerTask, 4)
		c.queries = newQueryTracker()
		c.queries.curAnswered = 50
		c.queries.updateRecentLossLocked(time.Now().UnixNano())
		s := &Stream_client{client: c, StreamID: 1, txQueue: mlq.New[*clientStreamTXPacket](8)}
		c.active_streams = map[uint16]*Stream_client{1: s}
		c.bumpStreamSetVersion()
		for seq := uint16(1); seq <= 2; seq++ {
			if !s.PushTXPacket(0, Enums.PACKET_STREAM_DATA_ACK, seq, 0, 0, 0, 0, nil) {
				t.Fatal("failed to queue ACK")
			}
		}
		ctx, cancel := context.WithCancel(context.Background())
		c.asyncWG.Add(1)
		go c.asyncStreamDispatcher(ctx)
		defer func() { cancel(); c.asyncWG.Wait() }()
		select {
		case task := <-c.plannerQueue:
			if task.opts.PacketType != Enums.PACKET_PACKED_CONTROL_BLOCKS || task.dupCount != 2 || len(task.opts.Payload) != 2*VpnProto.PackedControlBlockSize {
				t.Fatalf("unexpected warm ackOnly packed task: type=%d copies=%d payload=%d", task.opts.PacketType, task.dupCount, len(task.opts.Payload))
			}
		case <-time.After(time.Second):
			t.Fatal("dispatcher did not emit the warm ACK batch")
		}
	})

	// 3. Mixed packed block (ACK + CLOSE_WRITE_ACK) still preserves SetupPacketDuplicationCount (5).
	t.Run("MixedPreservesSetupCopies", func(t *testing.T) {
		c := compactV2Client(t)
		c.maxPackedBlocks = 8
		c.plannerQueue = make(chan plannerTask, 4)
		c.queries = newQueryTracker()
		c.queries.curAnswered = 50
		c.queries.updateRecentLossLocked(time.Now().UnixNano())
		s := &Stream_client{client: c, StreamID: 1, txQueue: mlq.New[*clientStreamTXPacket](8)}
		c.active_streams = map[uint16]*Stream_client{1: s}
		c.bumpStreamSetVersion()
		if !s.PushTXPacket(0, Enums.PACKET_STREAM_DATA_ACK, 1, 0, 0, 0, 0, nil) {
			t.Fatal("failed to queue ACK")
		}
		if !s.PushTXPacket(0, Enums.PACKET_STREAM_CLOSE_WRITE_ACK, 2, 0, 0, 0, 0, nil) {
			t.Fatal("failed to queue CLOSE_WRITE_ACK")
		}
		ctx, cancel := context.WithCancel(context.Background())
		c.asyncWG.Add(1)
		go c.asyncStreamDispatcher(ctx)
		defer func() { cancel(); c.asyncWG.Wait() }()
		select {
		case task := <-c.plannerQueue:
			if task.opts.PacketType != Enums.PACKET_PACKED_CONTROL_BLOCKS || task.dupCount != 5 || len(task.opts.Payload) != 2*VpnProto.PackedControlBlockSize {
				t.Fatalf("unexpected mixed packed task: type=%d copies=%d payload=%d", task.opts.PacketType, task.dupCount, len(task.opts.Payload))
			}
		case <-time.After(time.Second):
			t.Fatal("dispatcher did not emit the mixed packed batch")
		}
	})
}

func TestRuntimePacketDuplicationAdaptiveLoss(t *testing.T) {
	c := compactV2Client(t)
	c.queries = newQueryTracker()

	appConn, peerConn := net.Pipe()
	defer appConn.Close()
	defer peerConn.Close()

	s := &Stream_client{
		client:   c,
		StreamID: 1,
		txQueue:  mlq.New[*clientStreamTXPacket](16),
	}
	a := arq.NewARQ(1, 1, s, peerConn, 100, nil, arq.Config{IsClient: true})
	s.Stream = a
	a.Start()
	defer a.Close("test done", arq.CloseOptions{Force: true})

	// Queue 4 chunks so PendingSendCount() > 2 (bulk transfer).
	if _, err := appConn.Write(bytes.Repeat([]byte("a"), 350)); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	deadline := time.Now().Add(time.Second)
	for a.PendingSendCount() <= 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if a.PendingSendCount() <= 2 {
		t.Fatalf("expected PendingSendCount > 2, got %d", a.PendingSendCount())
	}

	setLoss := func(answered, expired uint64, lastExpAgo time.Duration) {
		now := time.Now()
		nowNs := now.UnixNano()
		c.queries.mu.Lock()
		c.queries.lossBucketStart = nowNs
		c.queries.prevAnswered = 0
		c.queries.prevExpired = 0
		c.queries.curAnswered = answered
		c.queries.curExpired = expired
		c.queries.firstSampleAtNs.Store(now.Add(-time.Second).UnixNano())
		if expired > 0 {
			c.queries.lastExpiredAtNs.Store(nowNs)
		} else if lastExpAgo > 0 {
			c.queries.lastExpiredAtNs.Store(now.Add(-lastExpAgo).UnixNano())
		} else {
			c.queries.lastExpiredAtNs.Store(0)
		}
		c.queries.updateRecentLossLocked(nowNs)
		c.queries.mu.Unlock()
	}

	// Cold start (< 20 samples): full baseCount (3).
	setLoss(5, 0, 0)
	if got := c.runtimePacketDuplicationCountForTask(Enums.PACKET_STREAM_DATA, false, s, 5); got != 3 {
		t.Fatalf("cold bulk DATA = %d, want 3", got)
	}

	// Clean link (0% loss, >= 100 samples, observed >= 400ms, no recent expiry):
	// bulk = 1, head (seq < 2) = 2, RESEND = 2.
	setLoss(120, 0, 0)
	if got := c.runtimePacketDuplicationCountForTask(Enums.PACKET_STREAM_DATA, false, s, 5); got != 1 {
		t.Fatalf("0%% loss clean bulk DATA = %d, want 1", got)
	}
	if got := c.runtimePacketDuplicationCountForTask(Enums.PACKET_STREAM_DATA, false, s, 1); got != 2 {
		t.Fatalf("0%% loss head DATA = %d, want 2", got)
	}
	if got := c.runtimePacketDuplicationCountForTask(Enums.PACKET_STREAM_DATA, false, nil, 5); got != 2 {
		t.Fatalf("0%% loss nil-stream DATA = %d, want 2", got)
	}
	if got := c.runtimePacketDuplicationCountForTask(Enums.PACKET_STREAM_RESEND, false, s, 5); got != 2 {
		t.Fatalf("0%% loss RESEND = %d, want 2", got)
	}
	if got := c.runtimePacketDuplicationCountForTask(Enums.PACKET_STREAM_SYN, false, s, 0); got != 5 {
		t.Fatalf("SYN = %d, want setup count 5", got)
	}

	// Even when current window loss is 0%, a recent expiry within 5s keeps bulk DATA at 2x.
	setLoss(120, 0, time.Second)
	if got := c.runtimePacketDuplicationCountForTask(Enums.PACKET_STREAM_DATA, false, s, 5); got != 2 {
		t.Fatalf("recent-expiry bulk DATA = %d, want 2", got)
	}

	// Low loss (1%): bulk = 2 (avoids 200ms RTO stalls while saving 33% vs 3x), RESEND = 2.
	setLoss(99, 1, 0)
	if got := c.runtimePacketDuplicationCountForTask(Enums.PACKET_STREAM_DATA, false, s, 5); got != 2 {
		t.Fatalf("1%% loss bulk DATA = %d, want 2", got)
	}
	if got := c.runtimePacketDuplicationCountForTask(Enums.PACKET_STREAM_RESEND, false, s, 5); got != 2 {
		t.Fatalf("1%% loss RESEND = %d, want 2", got)
	}

	// Moderate/heavy loss (5%, 10%, and 20%): full baseCount (3).
	setLoss(95, 5, 0)
	if got := c.runtimePacketDuplicationCountForTask(Enums.PACKET_STREAM_DATA, false, s, 5); got != 3 {
		t.Fatalf("5%% loss bulk DATA = %d, want 3", got)
	}
	if got := c.runtimePacketDuplicationCountForTask(Enums.PACKET_STREAM_RESEND, false, s, 5); got != 3 {
		t.Fatalf("5%% loss RESEND = %d, want 3", got)
	}
	setLoss(90, 10, 0)
	if got := c.runtimePacketDuplicationCountForTask(Enums.PACKET_STREAM_DATA, false, s, 5); got != 3 {
		t.Fatalf("10%% loss bulk DATA = %d, want 3", got)
	}
	setLoss(80, 20, 0)
	if got := c.runtimePacketDuplicationCountForTask(Enums.PACKET_STREAM_DATA, false, s, 5); got != 3 {
		t.Fatalf("20%% loss bulk DATA = %d, want 3", got)
	}

	// Tail/interactive (PendingSendCount <= 2) at 0% loss: 2 copies.
	for sn := uint16(0); sn < 10 && a.PendingSendCount() > 2; sn++ {
		a.ReceiveAck(Enums.PACKET_STREAM_DATA_ACK, sn)
	}
	setLoss(120, 0, 0)
	if got := c.runtimePacketDuplicationCountForTask(Enums.PACKET_STREAM_DATA, false, s, 10); got != 2 {
		t.Fatalf("0%% loss tail DATA = %d, want 2", got)
	}

	// baseCount == 1 stays 1 regardless of loss.
	c.cfg.PacketDuplicationCount = 1
	setLoss(50, 50, 0)
	if got := c.runtimePacketDuplicationCountForTask(Enums.PACKET_STREAM_DATA, false, s, 5); got != 1 {
		t.Fatalf("baseCount=1 DATA = %d, want 1", got)
	}
}
