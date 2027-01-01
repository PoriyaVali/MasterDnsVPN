package arq

import (
	"sync"
	"testing"
	"time"

	Enums "masterdnsvpn-go/internal/enums"
	VpnProto "masterdnsvpn-go/internal/vpnproto"
)

type sackTestEnqueuer struct {
	mu      sync.Mutex
	sacks   []sackEmit
	packets []enqueuedPkt
	removed []uint16
}

type sackEmit struct {
	priority int
	cumAck   uint16
	payload  []byte
}

type enqueuedPkt struct {
	priority   int
	packetType uint8
	sn         uint16
	payload    []byte
}

func (e *sackTestEnqueuer) PushTXPacket(priority int, packetType uint8, sn uint16, _ uint8, _ uint8, _ uint8, _ time.Duration, payload []byte) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.packets = append(e.packets, enqueuedPkt{
		priority:   priority,
		packetType: packetType,
		sn:         sn,
		payload:    append([]byte(nil), payload...),
	})
	return true
}

func (e *sackTestEnqueuer) PushOrReplaceSACK(priority int, cumAck uint16, payload []byte) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.sacks = append(e.sacks, sackEmit{
		priority: priority,
		cumAck:   cumAck,
		payload:  append([]byte(nil), payload...),
	})
	return true
}

func (e *sackTestEnqueuer) RemoveQueuedData(sn uint16) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.removed = append(e.removed, sn)
	return true
}

func (e *sackTestEnqueuer) lastSACK() (sackEmit, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.sacks) == 0 {
		return sackEmit{}, false
	}
	return e.sacks[len(e.sacks)-1], true
}

func (e *sackTestEnqueuer) resendSeqs() []uint16 {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []uint16
	for _, p := range e.packets {
		if p.packetType == Enums.PACKET_STREAM_RESEND {
			out = append(out, p.sn)
		}
	}
	return out
}

func (e *sackTestEnqueuer) nackCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := 0
	for _, p := range e.packets {
		if p.packetType == Enums.PACKET_STREAM_DATA_NACK {
			n++
		}
	}
	return n
}

func TestARQSACKCumulativeAndBitmapAndWraparound(t *testing.T) {
	enq := &sackTestEnqueuer{}
	a := NewARQ(1, 1, enq, nil, 128, nil, Config{
		WindowSize:     300,
		RTO:            1.0,
		MaxRTO:         5.0,
		DataNackMaxGap: 64,
		EnableSACK:     true,
	})
	if !a.SACKEnabled() {
		t.Fatal("expected SACKEnabled true")
	}

	// Simulate 16-bit wraparound starting at 65534.
	a.mu.Lock()
	a.rcvNxt = 65534
	a.mu.Unlock()

	a.processReceivedData(65534, []byte("a"), false) // contiguous -> cumAck=65535, bitmap=0
	s, ok := enq.lastSACK()
	if !ok || s.cumAck != 65535 || VpnProto.DecodeSACKBitmap(s.payload) != 0 {
		t.Fatalf("after 65534: ok=%v cum=%d bitmap=%#x", ok, s.cumAck, VpnProto.DecodeSACKBitmap(s.payload))
	}

	// Drop 65535; receive 0 (offset 1 -> bit 0) and 2 (offset 3 -> bit 2) and 63 (offset 64 -> bit 63).
	a.processReceivedData(0, []byte("b"), false)
	a.processReceivedData(2, []byte("c"), false)
	a.processReceivedData(63, []byte("d"), false)
	s, ok = enq.lastSACK()
	wantBitmap := (uint64(1) << 0) | (uint64(1) << 2) | (uint64(1) << 63)
	if !ok || s.cumAck != 65535 || VpnProto.DecodeSACKBitmap(s.payload) != wantBitmap {
		t.Fatalf("after out-of-order wrap: ok=%v cum=%d bitmap=%#x want=%#x", ok, s.cumAck, VpnProto.DecodeSACKBitmap(s.payload), wantBitmap)
	}
	if enq.nackCount() != 0 {
		t.Fatalf("expected DATA_NACK suppressed within 64-pkt SACK range, got %d", enq.nackCount())
	}

	// Fill hole 65535 -> cumAck advances past 65535 and 0 to 1!
	a.processReceivedData(65535, []byte("e"), false)
	s, ok = enq.lastSACK()
	wantBitmap = (uint64(1) << (2 - 1 - 1)) | (uint64(1) << (63 - 1 - 1))
	if !ok || s.cumAck != 1 || VpnProto.DecodeSACKBitmap(s.payload) != wantBitmap {
		t.Fatalf("after fill: ok=%v cum=%d bitmap=%#x want=%#x", ok, s.cumAck, VpnProto.DecodeSACKBitmap(s.payload), wantBitmap)
	}
}

func TestARQReceiveSackRetiresFastRetransmitsAndRejectsBogus(t *testing.T) {
	enq := &sackTestEnqueuer{}
	a := NewARQ(1, 1, enq, nil, 128, nil, Config{
		WindowSize:            300,
		RTO:                   1.0,
		MaxRTO:                5.0,
		DataNackRepeatSeconds: 0.2,
		EnableSACK:            true,
	})
	sentAt := time.Now().Add(-60 * time.Millisecond)

	a.mu.Lock()
	a.sndUna = 0
	a.sndNxt = 8
	for sn := uint16(0); sn < 8; sn++ {
		a.sndBuf[sn] = &arqDataItem{
			Data:           []byte{byte(sn)},
			CreatedAt:      sentAt,
			LastSentAt:     sentAt,
			Dispatched:     true,
			SampleEligible: true,
			CurrentRTO:     time.Second,
		}
	}
	// Make sn=1 un-dispatched so RemoveQueuedData is called when cumulatively acked.
	a.sndBuf[1].Dispatched = false
	a.sndBufLen.Store(8)
	a.mu.Unlock()

	// Bogus future cumAck must be rejected without touching sndBuf.
	if a.ReceiveSack(500, 0) {
		t.Fatal("expected bogus future cumAck to be rejected")
	}
	if a.PendingSendCount() != 8 {
		t.Fatalf("pending changed after bogus SACK: %d", a.PendingSendCount())
	}

	// Only 2 higher SACKed packets (4 and 5) with young age (60ms < 2*minDelay)
	// must NOT spuriously fast-retransmit under resolver jitter.
	if !a.ReceiveSack(2, 0b110) {
		t.Fatal("expected ReceiveSack to handle packets")
	}
	if a.PendingSendCount() != 4 {
		t.Fatalf("pending=%d want 4", a.PendingSendCount())
	}
	if rtx := enq.resendSeqs(); len(rtx) != 0 {
		t.Fatalf("unexpected spurious fast retransmit for 2 young SACKs: %v", rtx)
	}
	a.mu.RLock()
	gotUna := a.sndUna
	initRTO := a.dataAdaptiveRTO.initialized
	a.mu.RUnlock()
	if gotUna != 2 {
		t.Fatalf("sndUna=%d want 2", gotUna)
	}
	if !initRTO {
		t.Fatal("expected RTT sample to initialize dataAdaptiveRTO")
	}
	enq.mu.Lock()
	removedLen := len(enq.removed)
	enq.mu.Unlock()
	if removedLen == 0 {
		t.Fatal("expected RemoveQueuedData to be called for un-dispatched acked seq 1")
	}

	// Now age seq 2 and 3 to 90ms and selectively ACK seq 6 and 7 as well
	// (>= 3 higher SACKed packets: 4,5,6,7 -> actually 6,7 plus already-retired 4,5?
	// Only active bitmap bits count in ReceiveSack! Put 5,6,7 in bitmap for cumAck=2).
	older := time.Now().Add(-150 * time.Millisecond)
	a.mu.Lock()
	a.sndBuf[2].LastSentAt = older
	a.sndBuf[3].LastSentAt = older
	// Re-add 4 to test >=3 active bitmap bits (4, 6, 7) with holes at 2, 3.
	a.sndBuf[4] = &arqDataItem{Data: []byte{4}, CreatedAt: older, LastSentAt: older, Dispatched: true, CurrentRTO: time.Second}
	a.sndBufLen.Store(int32(len(a.sndBuf)))
	a.mu.Unlock()

	// bitmap bits relative to cumAck=2: off-1 -> seq 4 (bit 1), 6 (bit 3), 7 (bit 4).
	if !a.ReceiveSack(2, (1<<1)|(1<<3)|(1<<4)) {
		t.Fatal("expected ReceiveSack to retire 4,6,7 and fast-retransmit 2,3")
	}
	if a.PendingSendCount() != 2 || !a.HasPendingSequence(2) || !a.HasPendingSequence(3) {
		t.Fatalf("expected only seq 2 and 3 pending, got count=%d", a.PendingSendCount())
	}
	rtx := enq.resendSeqs()
	if len(rtx) != 2 {
		t.Fatalf("fast retransmit seqs=%v want 2 (seq 2 and 3)", rtx)
	}

	// Toggle SetSACKEnabled off and verify runtime update.
	a.SetSACKEnabled(false)
	if a.SACKEnabled() {
		t.Fatal("expected SACKEnabled false")
	}
}

func TestARQSACKFallbackDataAckBeyondHorizon(t *testing.T) {
	enq := &sackTestEnqueuer{}
	a := NewARQ(1, 1, enq, nil, 128, nil, Config{
		WindowSize:     300,
		RTO:            1.0,
		MaxRTO:         5.0,
		DataNackMaxGap: 16,
		EnableSACK:     true,
	})

	a.processReceivedData(70, []byte("far"), false)
	if _, ok := enq.lastSACK(); !ok {
		t.Fatal("expected SACK to be emitted")
	}
	enq.mu.Lock()
	var acks []uint16
	for _, p := range enq.packets {
		if p.packetType == Enums.PACKET_STREAM_DATA_ACK {
			acks = append(acks, p.sn)
		}
	}
	enq.mu.Unlock()
	if len(acks) != 1 || acks[0] != 70 {
		t.Fatalf("expected fallback DATA_ACK(70) beyond 64-bit SACK horizon, got %v", acks)
	}
}

func TestARQSACKWraparoundSndUna(t *testing.T) {
	enq := &sackTestEnqueuer{}
	a := NewARQ(1, 1, enq, nil, 128, nil, Config{
		WindowSize: 300,
		RTO:        1.0,
		MaxRTO:     5.0,
		EnableSACK: true,
	})
	now := time.Now()
	a.mu.Lock()
	a.sndUna = 65534
	a.sndNxt = 3
	for _, sn := range []uint16{65534, 65535, 0, 1, 2} {
		a.sndBuf[sn] = &arqDataItem{
			Data:           []byte{1},
			CreatedAt:      now,
			LastSentAt:     now,
			Dispatched:     true,
			SampleEligible: true,
			CurrentRTO:     time.Second,
		}
	}
	a.sndBufLen.Store(5)
	a.mu.Unlock()

	if !a.ReceiveSack(1, 0b1) {
		t.Fatal("expected wraparound ReceiveSack to handle packets")
	}
	a.mu.RLock()
	gotUna := a.sndUna
	a.mu.RUnlock()
	if gotUna != 1 {
		t.Fatalf("sndUna after wrap=%d want 1", gotUna)
	}
	if a.PendingSendCount() != 1 || !a.HasPendingSequence(1) {
		t.Fatalf("expected only seq 1 pending, got %d", a.PendingSendCount())
	}
}
