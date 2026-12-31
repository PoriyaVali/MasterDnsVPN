package arq

import (
	"testing"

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
	if !a.ReceiveDataForReply(0, []byte("duplicate")) || a.rxQueue.len() != 1 {
		t.Fatal("duplicate bypassed queued processing")
	}
	a.processReceivedDataBatch(a.rxQueue.take(nil))
	if string(a.rcvBuf[0]) != "request" || a.pendingInbound != 0 {
		t.Fatal("duplicate changed accepted data")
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
