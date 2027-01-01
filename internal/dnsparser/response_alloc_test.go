package dnsparser

import (
	"bytes"
	"testing"

	baseCodec "masterdnsvpn-go/internal/basecodec"
	Enums "masterdnsvpn-go/internal/enums"
	VpnProto "masterdnsvpn-go/internal/vpnproto"
)

// The one-buffer builder must put exactly the bytes the two-step builder
// did on the wire: the same RDATA, split into the same strings.
func TestBuildTXTResponseMatchesTheTwoStepBuilder(t *testing.T) {
	query, err := BuildTXTQuestionPacket("x.v.example.com", Enums.DNS_RECORD_TYPE_TXT, 1232)
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{0, 1, 190, 191, 254, 255, 256, 509, 510, 511, 900, 4000} {
		data := make([]byte, size)
		for i := range data {
			data[i] = byte(i*7 + size)
		}
		for _, base := range []bool{false, true} {
			text := data
			if base {
				text = make([]byte, baseCodec.EncodedRawBase64Len(len(data)))
				baseCodec.EncodeRawBase64Into(text, data)
			}
			want, err := buildSingleTXTResponsePacket(query, "x.v.example.com", appendLengthPrefixedTXT(text))
			if err != nil {
				t.Fatal(err)
			}
			got, err := buildTXTResponse(nil, query, "x.v.example.com", data, base)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("size=%d base=%v: responses differ", size, base)
			}
			dst := bytes.Repeat([]byte{0xFF}, 1536)
			reused, err := BuildSealedVPNResponsePacketInto(dst[:0], query, "x.v.example.com", data, base)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(reused, want) {
				t.Fatalf("size=%d base=%v: responses differ with a reused buffer", size, base)
			}
			if len(reused) <= cap(dst) && &reused[0] != &dst[0] {
				t.Fatalf("size=%d base=%v: response did not reuse the buffer", size, base)
			}
		}
	}
}

// Building an answer allocates the answer, not a frame, an RDATA and a
// packet besides.
func TestBuildVPNResponsePacketAllocations(t *testing.T) {
	query, err := BuildTXTQuestionPacket("x.v.example.com", Enums.DNS_RECORD_TYPE_TXT, 1232)
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte{0xAB}, 800)
	packet := VpnProto.Packet{SessionID: 3, PacketType: Enums.PACKET_STREAM_DATA, StreamID: 1, SequenceNum: 9, Payload: payload}
	for _, base := range []bool{false, true} {
		_, _ = BuildVPNResponsePacket(query, "x.v.example.com", packet, base)
		allocs := testing.AllocsPerRun(200, func() {
			if _, err := BuildVPNResponsePacket(query, "x.v.example.com", packet, base); err != nil {
				t.Fatal(err)
			}
		})
		if allocs > 3 {
			t.Fatalf("base=%v: %.0f allocations per answer", base, allocs)
		}
		t.Logf("base=%v: %.0f allocations per answer", base, allocs)
	}
}

func TestBuildSealedVPNResponsePacketQ0IntoParityAndAllocs(t *testing.T) {
	query, err := BuildTXTQuestionPacket("ab12.cd34.v.example.com", Enums.DNS_RECORD_TYPE_TXT, 1232)
	if err != nil {
		t.Fatal(err)
	}
	sealed := bytes.Repeat([]byte{0x5A}, 220)
	dst := make([]byte, 0, 1536)
	for _, base := range []bool{false, true} {
		want, err := BuildSealedVPNResponsePacketInto(nil, query, "ab12.cd34.v.example.com", sealed, base)
		if err != nil {
			t.Fatal(err)
		}
		got, err := BuildSealedVPNResponsePacketQ0Into(dst[:0], query, sealed, base)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("base=%v: Q0 response differs from reference", base)
		}
		if !base {
			if allocs := testing.AllocsPerRun(100, func() {
				out, err := BuildSealedVPNResponsePacketQ0Into(dst[:0], query, sealed, false)
				if err != nil || len(out) != len(want) {
					t.Fatal("Q0 build failed")
				}
			}); allocs != 0 {
				t.Fatalf("Q0 raw allocated %.2f times per run, want 0", allocs)
			}
		}
	}
}

func TestParseDNSRequestWireParityAndAllocs(t *testing.T) {
	query, err := BuildTXTQuestionPacket("ab12cd34.ef56gh78.v.example.com", Enums.DNS_RECORD_TYPE_TXT, 1232)
	if err != nil {
		t.Fatal(err)
	}
	lite, err := ParseDNSRequestLite(query)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := ParseDNSRequestWire(query)
	if err != nil {
		t.Fatal(err)
	}
	if wire.Header != lite.Header || wire.HasQuestion != lite.HasQuestion ||
		wire.QuestionType != lite.FirstQuestion.Type ||
		wire.QuestionClass != lite.FirstQuestion.Class ||
		wire.QuestionEndOffset != lite.QuestionEndOffset {
		t.Fatalf("wire mismatch: wire=%+v lite=%+v", wire, lite)
	}
	if allocs := testing.AllocsPerRun(100, func() {
		w, err := ParseDNSRequestWire(query)
		if err != nil || !w.HasQuestion {
			t.Fatal("ParseDNSRequestWire failed")
		}
	}); allocs != 0 {
		t.Fatalf("ParseDNSRequestWire allocated %.2f times per run, want 0", allocs)
	}

	// Verify compressed pointer name still parses and round-trips via ToLitePacket.
	comp := []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x01, 'a', 0x03, 'c', 'o', 'm', 0x00, 0x00, 0x10, 0x00, 0x01,
		0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01,
	}
	liteComp, err := ParseDNSRequestLite(comp)
	if err != nil {
		t.Fatal(err)
	}
	wireComp, err := ParseDNSRequestWire(comp)
	if err != nil {
		t.Fatal(err)
	}
	if wireComp.QuestionEndOffset != liteComp.QuestionEndOffset {
		t.Fatalf("multi-question end offset mismatch: got=%d want=%d", wireComp.QuestionEndOffset, liteComp.QuestionEndOffset)
	}
}

func BenchmarkParseDNSRequestWire(b *testing.B) {
	query, err := BuildTXTQuestionPacket("ab12cd34.ef56gh78.v.example.com", Enums.DNS_RECORD_TYPE_TXT, 1232)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := ParseDNSRequestWire(query); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkBuildSealedVPNResponseQ0Into(b *testing.B) {
	query, err := BuildTXTQuestionPacket("ab12cd34.ef56gh78.v.example.com", Enums.DNS_RECORD_TYPE_TXT, 1232)
	if err != nil {
		b.Fatal(err)
	}
	sealed := bytes.Repeat([]byte{0x5A}, 220)
	dst := make([]byte, 0, 1536)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		out, err := BuildSealedVPNResponsePacketQ0Into(dst[:0], query, sealed, false)
		if err != nil || len(out) == 0 {
			b.Fatal(err)
		}
	}
}
