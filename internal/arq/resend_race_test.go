package arq

import (
	"sync/atomic"
	"testing"
	"time"

	Enums "masterdnsvpn-go/internal/enums"
)

// instantEnqueuer sends each data packet before PushTXPacket returns, as a
// sender that waits for work on another goroutine now and then does.
type instantEnqueuer struct {
	a     *ARQ
	sends atomic.Int32
}

func (e *instantEnqueuer) PushTXPacket(priority int, packetType uint8, sequenceNum uint16, fragmentID uint8, totalFragments uint8, compressionType uint8, ttl time.Duration, payload []byte) bool {
	if packetType == Enums.PACKET_STREAM_DATA || packetType == Enums.PACKET_STREAM_RESEND {
		e.sends.Add(1)
		e.a.NoteTXPacketDequeued(packetType, sequenceNum, fragmentID)
	}
	return true
}

// A repeated packet that left the queue before checkRetransmits had noted that
// it was queued was marked as still waiting there, and never repeated again. If
// it or its ACK was lost, the stream never drained: the peer had all the data
// and was told that it had ended by the drain timeout, two minutes later.
func TestARQ_RepeatedPacketThatLeavesAtOnceIsRepeatedAgain(t *testing.T) {
	enq := &instantEnqueuer{}
	a := NewARQ(1, 1, enq, nil, 1200, nil, Config{WindowSize: 32, RTO: 0.1, MaxRTO: 0.2})
	enq.a = a

	sent := time.Now().Add(-time.Minute)
	a.sndBuf[9] = &arqDataItem{Data: []byte("last"), CreatedAt: sent, LastSentAt: sent, Dispatched: true, CurrentRTO: 100 * time.Millisecond}
	for want := int32(1); want <= 3; want++ {
		a.checkRetransmits()
		if got := enq.sends.Load(); got != want {
			t.Fatalf("sent %d times, want %d: %+v", got, want, *a.sndBuf[9])
		}
		if info := a.sndBuf[9]; !info.Dispatched || time.Since(info.LastSentAt) > time.Second || info.Retries != int(want) {
			t.Fatalf("after %d repeats: %+v", want, *info)
		}
		time.Sleep(210 * time.Millisecond)
	}
}

// refusingEnqueuer has a copy of the packet in its queue already, which leaves
// while another one is offered.
type refusingEnqueuer struct {
	a      *ARQ
	leaves bool
}

func (e *refusingEnqueuer) PushTXPacket(priority int, packetType uint8, sequenceNum uint16, fragmentID uint8, totalFragments uint8, compressionType uint8, ttl time.Duration, payload []byte) bool {
	if e.leaves {
		e.a.NoteTXPacketDequeued(packetType, sequenceNum, fragmentID)
	}
	return false
}

func TestARQ_RefusedRepeatKeepsTheTimer(t *testing.T) {
	for _, leaves := range []bool{false, true} {
		enq := &refusingEnqueuer{leaves: leaves}
		a := NewARQ(1, 1, enq, nil, 1200, nil, Config{WindowSize: 32, RTO: 0.1, MaxRTO: 0.2})
		enq.a = a
		sent := time.Now().Add(-time.Minute)
		before := arqDataItem{Data: []byte("last"), CreatedAt: sent, LastSentAt: sent, Dispatched: true, Retries: 2, CurrentRTO: 100 * time.Millisecond, SampleEligible: true}
		item := before
		a.sndBuf[9] = &item
		a.checkRetransmits()
		if !item.Dispatched || item.Retries != before.Retries || item.CurrentRTO != before.CurrentRTO || item.SampleEligible != before.SampleEligible {
			t.Fatalf("leaves %t: %+v, was %+v", leaves, item, before)
		}
		if leaves != (time.Since(item.LastSentAt) < time.Second) {
			t.Fatalf("leaves %t: last sent %v ago", leaves, time.Since(item.LastSentAt))
		}
	}
}
