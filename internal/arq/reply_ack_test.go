package arq

import (
	"net"
	"testing"
	"time"

	Enums "masterdnsvpn-go/internal/enums"
)

// Don't start rxLoop. The ACK must be available before the DNS worker
// selects a response, independently of when the receiver is scheduled.
func TestReceiveDataForReplyAcknowledgesAcceptedPayload(t *testing.T) {
	q := NewMockPacketEnqueuer()
	a := NewARQ(1, 1, q, nil, 512, nil, Config{})
	defer a.cancel()
	data := []byte("request")
	if !a.ReceiveDataForReply(0, data) {
		t.Fatal("data rejected")
	}
	data[0] = 'X' // the UDP worker reuses its read buffer
	if string(a.rcvBuf[0]) != "request" || a.pendingInbound != 0 || a.rxQueue.len() != 0 {
		t.Fatal("payload not retained independently or still pending")
	}
	select {
	case p := <-q.Packets:
		if p.packetType != Enums.PACKET_STREAM_DATA_ACK || p.sequenceNum != 0 {
			t.Fatalf("unexpected reply %+v", p)
		}
	default:
		t.Fatal("ACK missed the response to the data query")
	}
	// Empty TX backlog on server reply path: immediate duplicate skips rxQueue
	// and emits a free redundant ACK (better than answering with a PONG).
	if !a.ReceiveDataForReply(0, []byte("duplicate")) || a.rxQueue.len() != 0 || a.pendingInbound != 0 {
		t.Fatal("duplicate should be dropped early without queuing")
	}
	if string(a.rcvBuf[0]) != "request" {
		t.Fatal("duplicate changed accepted data")
	}
	select {
	case p := <-q.Packets:
		if p.packetType != Enums.PACKET_STREAM_DATA_ACK || p.sequenceNum != 0 {
			t.Fatalf("unexpected empty-backlog dup reply %+v", p)
		}
	default:
		t.Fatal("expected free redundant ACK when TX backlog is empty")
	}

	// Non-empty TX backlog: immediate duplicate suppresses ACK within cooldown
	// so it does not preempt the pending application reply.
	q.PushTXPacket(0, Enums.PACKET_STREAM_DATA, 0, 0, 0, 0, 0, []byte("reply"))
	if !a.ReceiveDataForReply(0, []byte("duplicate-with-reply")) || a.rxQueue.len() != 0 || a.pendingInbound != 0 {
		t.Fatal("duplicate with pending TX should be dropped early without queuing")
	}
	if len(q.Packets) != 1 {
		t.Fatalf("duplicate with pending TX emitted %d packets within cooldown, want only the 1 pending reply", len(q.Packets))
	}

	// Once cooldown elapses, even with pending TX, a retransmit emits a fresh ACK.
	a.mu.Lock()
	a.recentDataAcks[0].atNs = time.Now().Add(-maxDupDataAckCooldown - time.Millisecond).UnixNano()
	a.mu.Unlock()
	if !a.ReceiveDataForReply(0, []byte("retransmit")) || a.rxQueue.len() != 0 || a.pendingInbound != 0 {
		t.Fatal("post-cooldown retransmit should not queue")
	}
	if len(q.Packets) != 2 {
		t.Fatalf("expected pending reply + fresh post-cooldown ACK, got %d packets", len(q.Packets))
	}
	<-q.Packets // drain dummy pending reply
	p := <-q.Packets
	if p.packetType != Enums.PACKET_STREAM_DATA_ACK || p.sequenceNum != 0 {
		t.Fatalf("unexpected post-cooldown reply %+v", p)
	}
}

func TestReceiveDataForReplyHonorsBackpressure(t *testing.T) {
	q := NewMockPacketEnqueuer()
	a := NewARQ(1, 1, q, nil, 512, nil, Config{InboundQueueSize: 1})
	defer a.cancel()
	if !a.ReceiveDataForReply(1, []byte("later")) || a.rxQueue.len() != 1 {
		t.Fatal("out-of-order data bypassed receiver")
	}
	if a.ReceiveDataForReply(0, []byte("first")) || a.pendingInbound != 1 || len(q.Packets) != 0 {
		t.Fatal("full queue must not accept or acknowledge another packet")
	}
	a.processReceivedDataBatch(a.rxQueue.take(nil))
	if !a.ReceiveDataForReply(0, []byte("first")) || a.rxQueue.len() != 1 {
		t.Fatal("gap fill must follow buffered data through the receiver")
	}
	a.processReceivedDataBatch(a.rxQueue.take(nil))
	if a.pendingInbound != 0 || a.contiguousReadyLocked() != 2 {
		t.Fatal("retransmission did not fill gap")
	}
}

func TestReceiveDataEarlyDuplicateBufferedAndDelivered(t *testing.T) {
	q := NewMockPacketEnqueuer()
	a := NewARQ(1, 1, q, nil, 512, nil, Config{
		DataNackMaxGap:              8,
		DataNackInitialDelaySeconds: 0.01,
		DataNackRepeatSeconds:       0.01,
	})
	defer a.cancel()

	// Out-of-order sn=1 buffered.
	if !a.ReceiveData(1, []byte("one")) {
		t.Fatal("failed to accept sn=1")
	}
	a.processReceivedDataBatch(a.rxQueue.take(nil))
	if len(q.Packets) != 1 {
		t.Fatalf("expected 1 ACK for sn=1, got %d", len(q.Packets))
	}
	<-q.Packets

	// Immediate duplicate of buffered sn=1: zero queue, zero ACK.
	if !a.ReceiveData(1, []byte("one-dup")) || a.rxQueue.len() != 0 {
		t.Fatal("buffered duplicate should drop before queuing")
	}
	if len(q.Packets) != 0 {
		t.Fatalf("buffered duplicate emitted %d packets within cooldown", len(q.Packets))
	}

	// After cooldown and NACK initial delay, duplicate re-ACKs AND sends NACK(0).
	past := time.Now().Add(-maxDupDataAckCooldown - 50*time.Millisecond)
	a.mu.Lock()
	a.recentDataAcks[1].atNs = past.UnixNano()
	a.firstDataNackSeen[0] = past
	a.mu.Unlock()
	if !a.ReceiveData(1, []byte("one-rtx")) || a.rxQueue.len() != 0 {
		t.Fatal("post-cooldown buffered duplicate should not queue")
	}
	var sawAck, sawNack bool
	for len(q.Packets) > 0 {
		p := <-q.Packets
		if p.packetType == Enums.PACKET_STREAM_DATA_ACK && p.sequenceNum == 1 {
			sawAck = true
		}
		if p.packetType == Enums.PACKET_STREAM_DATA_NACK && p.sequenceNum == 0 {
			sawNack = true
		}
	}
	if !sawAck || !sawNack {
		t.Fatalf("expected both ACK(1) and NACK(0), got ack=%v nack=%v", sawAck, sawNack)
	}

	// Already-delivered sn=0 (rcvNxt=1): first dup re-ACKs, immediate second suppresses.
	a.mu.Lock()
	a.rcvNxt = 1
	a.mu.Unlock()
	if !a.ReceiveData(0, []byte("zero-old")) || a.rxQueue.len() != 0 {
		t.Fatal("delivered duplicate should drop before queuing")
	}
	if len(q.Packets) != 1 {
		t.Fatalf("expected 1 ACK for already-delivered sn=0, got %d", len(q.Packets))
	}
	<-q.Packets
	if !a.ReceiveData(0, []byte("zero-old-2")) || a.rxQueue.len() != 0 {
		t.Fatal("second delivered duplicate should drop before queuing")
	}
	if len(q.Packets) != 0 {
		t.Fatalf("expected cooldown to suppress second delivered ACK, got %d", len(q.Packets))
	}
}

func TestARQ_PendingSendCountLifecycle(t *testing.T) {
	q := NewMockPacketEnqueuer()
	appConn, peerConn := net.Pipe()
	defer appConn.Close()
	defer peerConn.Close()

	a := NewARQ(1, 1, q, peerConn, 512, nil, Config{IsClient: true})
	a.Start()
	defer a.Close("test done", CloseOptions{Force: true})

	if got := a.PendingSendCount(); got != 0 {
		t.Fatalf("initial PendingSendCount = %d, want 0", got)
	}
	if _, err := appConn.Write([]byte("hello")); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	deadline := time.Now().Add(time.Second)
	for a.PendingSendCount() != 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := a.PendingSendCount(); got != 1 {
		t.Fatalf("PendingSendCount after send = %d, want 1", got)
	}
	if !a.ReceiveAck(Enums.PACKET_STREAM_DATA_ACK, 0) {
		t.Fatal("expected ReceiveAck to handle sn=0")
	}
	if got := a.PendingSendCount(); got != 0 {
		t.Fatalf("PendingSendCount after ACK = %d, want 0", got)
	}

	if _, err := appConn.Write([]byte("again")); err != nil {
		t.Fatalf("second write failed: %v", err)
	}
	deadline = time.Now().Add(time.Second)
	for a.PendingSendCount() != 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := a.PendingSendCount(); got != 1 {
		t.Fatalf("PendingSendCount before close-write = %d, want 1", got)
	}
	a.MarkCloseWriteReceived()
	if got := a.PendingSendCount(); got != 0 {
		t.Fatalf("PendingSendCount after MarkCloseWriteReceived = %d, want 0", got)
	}

	a.mu.Lock()
	a.sndBuf[5] = &arqDataItem{Data: []byte("x")}
	a.sndBufLen.Store(1)
	a.clearAllQueues(true)
	a.mu.Unlock()
	if got := a.PendingSendCount(); got != 0 {
		t.Fatalf("PendingSendCount after clearAllQueues = %d, want 0", got)
	}
}
