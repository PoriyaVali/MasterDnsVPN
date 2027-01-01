package dnsparser

import (
	"bytes"
	"testing"

	Enums "masterdnsvpn-go/internal/enums"
	VpnProto "masterdnsvpn-go/internal/vpnproto"
)

// An "encryption" that is trivially reversible, so the test is about framing.
func xorSeal(b []byte) []byte {
	out := make([]byte, len(b)+1)
	out[0] = 0xEE
	for i, v := range b {
		out[i+1] = v ^ 0x5C
	}
	return out
}

func xorOpen(b []byte) ([]byte, bool) {
	if len(b) < 1 || b[0] != 0xEE {
		return nil, false
	}
	out := make([]byte, len(b)-1)
	for i := range out {
		out[i] = b[i+1] ^ 0x5C
	}
	return out, true
}

func TestSealedResponseRoundTripsAtEverySize(t *testing.T) {
	q, err := BuildTunnelTXTQuestionPacket("t.example.com", []byte("abcdefgh"), Enums.DNS_RECORD_TYPE_TXT, 4096)
	if err != nil {
		t.Fatal(err)
	}
	for _, base64 := range []bool{false, true} {
		for _, size := range []int{0, 1, 100, 190, 191, 192, 254, 255, 256, 600, 1400, 3000} {
			payload := make([]byte, size)
			for i := range payload {
				payload[i] = byte(i * 13)
			}
			raw, err := VpnProto.BuildRaw(VpnProto.BuildOptions{
				SessionID: 9, SessionCookie: 4, PacketType: Enums.PACKET_STREAM_DATA,
				StreamID: 2, SequenceNum: 77, Payload: payload,
			})
			if err != nil {
				t.Fatal(err)
			}
			resp, err := BuildSealedVPNResponsePacket(q, "abcdefgh.t.example.com", xorSeal(raw), base64)
			if err != nil {
				t.Fatalf("size %d base64=%v: %v", size, base64, err)
			}
			got, sealed, err := ExtractVPNResponseWith(resp, base64, xorOpen)
			if err != nil || !sealed {
				t.Fatalf("size %d base64=%v: sealed=%v err=%v", size, base64, sealed, err)
			}
			if got.SequenceNum != 77 || got.StreamID != 2 || !bytes.Equal(got.Payload, payload) {
				t.Fatalf("size %d base64=%v: frame did not survive", size, base64)
			}
		}
	}
}

// A v1 answer offered to a client holding keys still parses - unsealed - so
// the caller can apply its own rule to it.
func TestUnsealedAnswerFallsThroughAsV1(t *testing.T) {
	q, _ := BuildTunnelTXTQuestionPacket("t.example.com", []byte("abcdefgh"), Enums.DNS_RECORD_TYPE_TXT, 4096)
	resp, err := BuildVPNResponsePacket(q, "abcdefgh.t.example.com", VpnProto.Packet{
		SessionID: 9, PacketType: Enums.PACKET_ERROR_DROP, Payload: []byte("INV12345"),
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	got, sealed, err := ExtractVPNResponseWith(resp, false, xorOpen)
	if err != nil || sealed || got.PacketType != Enums.PACKET_ERROR_DROP {
		t.Fatalf("v1 answer: type=%d sealed=%v err=%v", got.PacketType, sealed, err)
	}
}

func xorOpenInto(dst, b []byte) ([]byte, bool) {
	if len(b) < 1 || b[0] != 0xEE {
		return nil, false
	}
	n := len(b) - 1
	var out []byte
	if cap(dst) >= n {
		out = dst[:n]
	} else {
		out = make([]byte, n)
	}
	for i := range out {
		out[i] = b[i+1] ^ 0x5C
	}
	return out, true
}

func TestExtractVPNResponseWithScratchMatchesLegacy(t *testing.T) {
	q, err := BuildTunnelTXTQuestionPacket("t.example.com", []byte("abcdefgh"), Enums.DNS_RECORD_TYPE_TXT, 4096)
	if err != nil {
		t.Fatal(err)
	}

	var scratch ExtractScratch
	for _, base64 := range []bool{false, true} {
		for _, size := range []int{0, 1, 100, 190, 191, 254, 255, 256, 600, 1400} {
			payload := make([]byte, size)
			for i := range payload {
				payload[i] = byte(i*17 + 3)
			}
			raw, err := VpnProto.BuildRaw(VpnProto.BuildOptions{
				SessionID: 5, SessionCookie: 2, PacketType: Enums.PACKET_STREAM_DATA,
				StreamID: 11, SequenceNum: 33, Payload: payload,
			})
			if err != nil {
				t.Fatal(err)
			}
			sealedResp, err := BuildSealedVPNResponsePacket(q, "abcdefgh.t.example.com", xorSeal(raw), base64)
			if err != nil {
				t.Fatal(err)
			}
			want, wantSealed, wantErr := ExtractVPNResponseWith(sealedResp, base64, xorOpen)
			got, gotSealed, gotErr := ExtractVPNResponseWithScratch(sealedResp, base64, xorOpenInto, &scratch)
			if wantErr != gotErr || wantSealed != gotSealed || got.StreamID != want.StreamID ||
				got.SequenceNum != want.SequenceNum || !bytes.Equal(got.Payload, want.Payload) {
				t.Fatalf("sealed size=%d b64=%v mismatch: got=(%v,%v) want=(%v,%v)", size, base64, gotSealed, gotErr, wantSealed, wantErr)
			}

			// Tampered v2 falls through identically.
			tampered := append([]byte(nil), sealedResp...)
			tampered[len(tampered)-1] ^= 0x01
			_, wSealed, wErr := ExtractVPNResponseWith(tampered, base64, xorOpen)
			_, gSealed, gErr := ExtractVPNResponseWithScratch(tampered, base64, xorOpenInto, &scratch)
			if wSealed != gSealed || (wErr == nil) != (gErr == nil) {
				t.Fatalf("tampered size=%d b64=%v mismatch: got=(%v,%v) want=(%v,%v)", size, base64, gSealed, gErr, wSealed, wErr)
			}

			// v1 multi-chunk / multi-RR.
			v1Resp, err := BuildVPNResponsePacket(q, "abcdefgh.t.example.com", VpnProto.Packet{
				SessionID: 5, SessionCookie: 2, PacketType: Enums.PACKET_STREAM_DATA,
				HasStreamID: true, StreamID: 11, HasSequenceNum: true, SequenceNum: 44, Payload: payload,
			}, base64)
			if err != nil {
				t.Fatal(err)
			}
			want, wantSealed, wantErr = ExtractVPNResponseWith(v1Resp, base64, xorOpen)
			got, gotSealed, gotErr = ExtractVPNResponseWithScratch(v1Resp, base64, xorOpenInto, &scratch)
			if wantErr != gotErr || wantSealed != gotSealed || got.StreamID != want.StreamID ||
				got.SequenceNum != want.SequenceNum || !bytes.Equal(got.Payload, want.Payload) {
				t.Fatalf("v1 size=%d b64=%v mismatch: got=(%v,%v) want=(%v,%v)", size, base64, gotSealed, gotErr, wantSealed, wantErr)
			}
		}
	}

	// Malformed & missing TXT cases.
	emptyNoErr, _ := BuildEmptyNoErrorResponse(q)
	badCases := [][]byte{
		{},
		q[:6],
		emptyNoErr,
	}
	// Truncate authority/additional section.
	withBadNS := append([]byte(nil), emptyNoErr...)
	withBadNS[9] = 1 // NSCount = 1 with no bytes
	badCases = append(badCases, withBadNS)

	withBadAR := append([]byte(nil), emptyNoErr...)
	withBadAR[11] = 1 // ARCount = 1 with no bytes
	badCases = append(badCases, withBadAR)

	for i, tc := range badCases {
		_, ws, we := ExtractVPNResponseWith(tc, false, xorOpen)
		_, gs, ge := ExtractVPNResponseWithScratch(tc, false, xorOpenInto, &scratch)
		if ws != gs || we != ge {
			t.Fatalf("malformed case %d mismatch: got=(%v,%v) want=(%v,%v)", i, gs, ge, ws, we)
		}
	}
}

func BenchmarkExtractVPNResponse(b *testing.B) {
	q, _ := BuildTunnelTXTQuestionPacket("t.example.com", []byte("abcdefgh"), Enums.DNS_RECORD_TYPE_TXT, 4096)
	payload := make([]byte, 300)
	raw, _ := VpnProto.BuildRaw(VpnProto.BuildOptions{
		SessionID: 9, SessionCookie: 4, PacketType: Enums.PACKET_STREAM_DATA,
		StreamID: 2, SequenceNum: 77, Payload: payload,
	})
	resp, _ := BuildSealedVPNResponsePacket(q, "abcdefgh.t.example.com", xorSeal(raw), false)

	b.Run("legacy", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, ok, err := ExtractVPNResponseWith(resp, false, xorOpen); err != nil || !ok {
				b.Fatal(err)
			}
		}
	})
	b.Run("scratch", func(b *testing.B) {
		var scratch ExtractScratch
		b.ReportAllocs()
		for b.Loop() {
			if _, ok, err := ExtractVPNResponseWithScratch(resp, false, xorOpenInto, &scratch); err != nil || !ok {
				b.Fatal(err)
			}
		}
	})
}

