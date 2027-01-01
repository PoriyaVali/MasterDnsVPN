package vpnproto

import (
	"bytes"
	"testing"

	"masterdnsvpn-go/internal/compression"
	Enums "masterdnsvpn-go/internal/enums"
)

func TestSessionAcceptWave5CapsRoundTrip(t *testing.T) {
	allCaps := SessionCapEarlyData | SessionCapSACK | SessionCapBundling | SessionCapLongPoll | SessionCapCompactV2
	in := SessionAcceptPayload{
		SessionID:           9,
		SessionCookie:       42,
		HasClientPolicySync: true,
		ClientPolicy:        SessionAcceptClientPolicy{MaxUploadMTU: 150, MaxDownloadMTU: 1150, MaxRxTxWorkers: 16},
		Caps:                allCaps,
	}
	raw := EncodeSessionAcceptPayload(in)
	if len(raw) != SessionAcceptWireSize {
		t.Fatalf("len=%d want %d", len(raw), SessionAcceptWireSize)
	}
	out, err := DecodeSessionAcceptPayload(raw)
	if err != nil {
		t.Fatal(err)
	}
	if out.Caps != allCaps {
		t.Fatalf("caps=%#x want %#x", out.Caps, allCaps)
	}
}

func TestSACKBitmapRoundTripAndAllocs(t *testing.T) {
	cases := []struct {
		bitmap uint64
		wantN  int
	}{
		{0, 0},
		{1, 1},
		{0x80, 1},
		{0x0101, 2},
		{0x01000000, 4},
		{1 << 63, 8},
		{^uint64(0), 8},
	}
	var dst [8]byte
	for _, tc := range cases {
		enc := EncodeSACKBitmap(tc.bitmap)
		if len(enc) != tc.wantN {
			t.Fatalf("bitmap %#x: len=%d want %d", tc.bitmap, len(enc), tc.wantN)
		}
		app := AppendSACKBitmap(dst[:0], tc.bitmap)
		if !bytes.Equal(app, enc) {
			t.Fatalf("bitmap %#x: AppendSACKBitmap mismatch", tc.bitmap)
		}
		if got := DecodeSACKBitmap(enc); got != tc.bitmap {
			t.Fatalf("bitmap %#x: decoded %#x", tc.bitmap, got)
		}
	}
	if got := DecodeSACKBitmap([]byte{1, 2, 3, 4, 5, 6, 7, 8, 99, 100}); got != 0x0807060504030201 {
		t.Fatalf("oversized decode got %#x", got)
	}
	if allocs := testing.AllocsPerRun(100, func() {
		out := AppendSACKBitmap(dst[:0], 0x123456789ABCDEF0)
		if len(out) != 8 {
			t.Fatal("unexpected len")
		}
	}); allocs != 0 {
		t.Fatalf("AppendSACKBitmap allocs=%v want 0", allocs)
	}
}

func TestCompactFrameRoundTripAndAllocs(t *testing.T) {
	cases := []struct {
		name string
		opts BuildOptions
		want int
	}{
		{"ping", BuildOptions{PacketType: Enums.PACKET_PING}, 1},
		{"stream_data", BuildOptions{PacketType: Enums.PACKET_STREAM_DATA, StreamID: 7, SequenceNum: 513, Payload: []byte("hello")}, 10},
		{"stream_data_frag_comp", BuildOptions{PacketType: Enums.PACKET_STREAM_DATA, StreamID: 7, SequenceNum: 513, FragmentID: 1, TotalFragments: 2, CompressionType: compression.TypeZLIB, Payload: bytes.Repeat([]byte("a"), 64)}, 0},
		{"stream_sack", BuildOptions{PacketType: Enums.PACKET_STREAM_SACK, StreamID: 12, SequenceNum: 99, Payload: EncodeSACKBitmap(0x105)}, 7},
		{"session_caps", BuildOptions{PacketType: Enums.PACKET_SESSION_CAPS, Payload: []byte{SessionCapSACK | SessionCapBundling}}, 2},
	}

	buf := make([]byte, 0, 256)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.opts.CompressionType == compression.TypeZLIB {
				raw, err := BuildCompactAutoInto(buf[:0], tc.opts, 4, true)
				if err != nil {
					t.Fatal(err)
				}
				if raw[0] != 0x00 {
					t.Fatalf("expected leading zero marker")
				}
				got, err := ParseCompactInflated(5, 19, raw[1:])
				if err != nil {
					t.Fatal(err)
				}
				if got.PacketType != tc.opts.PacketType || got.FragmentID != tc.opts.FragmentID || got.TotalFragments != tc.opts.TotalFragments || !bytes.Equal(got.Payload, tc.opts.Payload) {
					t.Fatalf("roundtrip mismatch: %+v", got)
				}
				return
			}
			for _, prefixZero := range []bool{false, true} {
				raw, err := BuildCompactInto(buf[:0], tc.opts, prefixZero)
				if err != nil {
					t.Fatal(err)
				}
				start := 0
				if prefixZero {
					if raw[0] != 0x00 {
						t.Fatalf("missing leading zero marker")
					}
					start = 1
				}
				if tc.want > 0 && len(raw)-start != tc.want {
					t.Fatalf("len=%d want %d", len(raw)-start, tc.want)
				}
				got, err := ParseCompact(5, 19, raw[start:])
				if err != nil {
					t.Fatal(err)
				}
				if got.SessionID != 5 || got.SessionCookie != 19 || got.PacketType != tc.opts.PacketType ||
					got.StreamID != tc.opts.StreamID || got.SequenceNum != tc.opts.SequenceNum || !bytes.Equal(got.Payload, tc.opts.Payload) {
					t.Fatalf("roundtrip mismatch: %+v", got)
				}
			}
		})
	}

	if CanEncodeCompact(Enums.PACKET_ERROR_DROP) {
		t.Fatal("PACKET_ERROR_DROP (0xFF) must not encode compact")
	}

	opts := BuildOptions{PacketType: Enums.PACKET_STREAM_DATA, StreamID: 3, SequenceNum: 42, Payload: []byte("abcdef")}
	if allocs := testing.AllocsPerRun(100, func() {
		raw, err := BuildCompactInto(buf[:0], opts, true)
		if err != nil || len(raw) != 12 {
			t.Fatal("unexpected compact build result")
		}
	}); allocs != 0 {
		t.Fatalf("BuildCompactInto allocs=%v want 0", allocs)
	}
}

func TestBundledFramesRoundTripAndValidation(t *testing.T) {
	items := []BuildOptions{
		{PacketType: Enums.PACKET_STREAM_DATA, StreamID: 1, SequenceNum: 10, Payload: []byte("first")},
		{PacketType: Enums.PACKET_STREAM_SACK, StreamID: 1, SequenceNum: 10, Payload: EncodeSACKBitmap(0b1011)},
		{PacketType: Enums.PACKET_SOCKS5_CONNECTED, StreamID: 2, SequenceNum: 0},
	}
	payload := make([]byte, 0, 128)
	var err error
	for _, item := range items {
		payload, err = AppendBundledSubFrame(payload, item)
		if err != nil {
			t.Fatal(err)
		}
	}
	outer := Packet{
		SessionID:     8,
		SessionCookie: 21,
		PacketType:    Enums.PACKET_BUNDLED_FRAMES,
		Payload:       payload,
	}
	var got []Packet
	if err := ForEachBundledSubFrame(outer, func(p Packet) bool {
		got = append(got, p)
		return true
	}); err != nil {
		t.Fatal(err)
	}
	if len(got) != len(items) {
		t.Fatalf("got %d sub-frames, want %d", len(got), len(items))
	}
	for i, want := range items {
		if got[i].SessionID != 8 || got[i].SessionCookie != 21 || got[i].PacketType != want.PacketType ||
			got[i].StreamID != want.StreamID || got[i].SequenceNum != want.SequenceNum || !bytes.Equal(got[i].Payload, want.Payload) {
			t.Fatalf("sub-frame %d mismatch: got=%+v want=%+v", i, got[i], want)
		}
	}

	// Reject nested bundle.
	if _, err := AppendBundledSubFrame(nil, BuildOptions{PacketType: Enums.PACKET_BUNDLED_FRAMES, Payload: []byte{1}}); err == nil {
		t.Fatal("expected error when appending nested bundle")
	}
	// Reject hand-crafted nested bundle on decode.
	nested := make([]byte, 0, 8)
	rawSub, _ := BuildCompactInto(nil, BuildOptions{PacketType: Enums.PACKET_BUNDLED_FRAMES, Payload: []byte{0}}, false)
	nested = append(nested, 0, byte(len(rawSub)))
	nested = append(nested, rawSub...)
	if err := ForEachBundledSubFrame(Packet{SessionID: 1, Payload: nested}, func(Packet) bool { return true }); err == nil {
		t.Fatal("expected error decoding nested bundle")
	}
	// Reject truncated bundle.
	if err := ForEachBundledSubFrame(Packet{SessionID: 1, Payload: payload[:len(payload)-1]}, func(Packet) bool { return true }); err == nil {
		t.Fatal("expected error decoding truncated bundle")
	}
	// Reject too many sub-frames.
	tooMany := make([]byte, 0, (MaxBundledFrames+1)*3)
	for range MaxBundledFrames + 1 {
		tooMany, err = AppendBundledSubFrame(tooMany, BuildOptions{PacketType: Enums.PACKET_PING})
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := ForEachBundledSubFrame(Packet{SessionID: 1, Payload: tooMany}, func(Packet) bool { return true }); err == nil {
		t.Fatal("expected ErrBundleTooMany")
	}
}
