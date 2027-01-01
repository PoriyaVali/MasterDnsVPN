// ==============================================================================
// MasterDnsVPN
// Author: MasterkinG32
// Github: https://github.com/masterking32
// Year: 2026
// ==============================================================================

package domainmatcher

import (
	"testing"

	DnsParser "masterdnsvpn-go/internal/dnsparser"
	Enums "masterdnsvpn-go/internal/enums"
)

func TestMatcherReturnsNoDataForUnauthorizedDomain(t *testing.T) {
	matcher := New([]string{"a.com", "c.b.com", "cc.com"}, 3)

	decision := matcher.Match(litePacketWithQuestion("evil.com", Enums.DNS_RECORD_TYPE_TXT))
	if decision.Action != ActionNoData {
		t.Fatalf("unexpected action: got=%d want=%d", decision.Action, ActionNoData)
	}
	if decision.Reason != "unauthorized-domain" {
		t.Fatalf("unexpected reason: got=%q", decision.Reason)
	}
}

func TestMatcherReturnsNoDataForExactAllowedDomain(t *testing.T) {
	matcher := New([]string{"a.com", "c.b.com", "cc.com"}, 3)

	decision := matcher.Match(litePacketWithQuestion("c.b.com", Enums.DNS_RECORD_TYPE_TXT))
	if decision.Action != ActionNoData {
		t.Fatalf("unexpected action: got=%d want=%d", decision.Action, ActionNoData)
	}
	if decision.Reason != "missing-vpn-labels" {
		t.Fatalf("unexpected reason: got=%q", decision.Reason)
	}
}

func TestMatcherReturnsNoDataForUnsupportedType(t *testing.T) {
	matcher := New([]string{"a.com"}, 3)

	decision := matcher.Match(litePacketWithQuestion("vpn.a.com", Enums.DNS_RECORD_TYPE_A))
	if decision.Action != ActionNoData {
		t.Fatalf("unexpected action: got=%d want=%d", decision.Action, ActionNoData)
	}
	if decision.Reason != "unsupported-qtype" {
		t.Fatalf("unexpected reason: got=%q", decision.Reason)
	}
}

func TestMatcherReturnsProcessForTXTWithExtraLabels(t *testing.T) {
	matcher := New([]string{"a.com", "c.b.com", "cc.com"}, 3)

	decision := matcher.Match(litePacketWithQuestion("vpn-01.c.b.com", Enums.DNS_RECORD_TYPE_TXT))
	if decision.Action != ActionProcess {
		t.Fatalf("unexpected action: got=%d want=%d", decision.Action, ActionProcess)
	}
	if decision.BaseDomain != "c.b.com" {
		t.Fatalf("unexpected base domain: got=%q want=%q", decision.BaseDomain, "c.b.com")
	}
	if decision.Labels != "vpn-01" {
		t.Fatalf("unexpected labels: got=%q want=%q", decision.Labels, "vpn-01")
	}
}

func TestMatcherPreservesMultipleLabels(t *testing.T) {
	matcher := New([]string{"a.com"}, 3)

	decision := matcher.Match(litePacketWithQuestion("aa.bb.a.com", Enums.DNS_RECORD_TYPE_TXT))
	if decision.Action != ActionProcess {
		t.Fatalf("unexpected action: got=%d want=%d", decision.Action, ActionProcess)
	}
	if decision.Labels != "aabb" {
		t.Fatalf("unexpected labels: got=%q want=%q", decision.Labels, "aabb")
	}
}

func TestMatcherRespectsBoundaryBeforeSuffix(t *testing.T) {
	matcher := New([]string{"a.com"}, 3)

	decision := matcher.Match(litePacketWithQuestion("notreallya.com", Enums.DNS_RECORD_TYPE_TXT))
	if decision.Action != ActionNoData {
		t.Fatalf("unexpected action: got=%d want=%d", decision.Action, ActionNoData)
	}
	if decision.Reason != "unauthorized-domain" {
		t.Fatalf("unexpected reason: got=%q", decision.Reason)
	}
}

func litePacketWithQuestion(name string, qtype uint16) DnsParser.LitePacket {
	question := DnsParser.Question{
		Name:  name,
		Type:  qtype,
		Class: Enums.DNSQ_CLASS_IN,
	}

	return DnsParser.LitePacket{
		Header:        DnsParser.Header{QDCount: 1},
		Questions:     []DnsParser.Question{question},
		FirstQuestion: question,
		HasQuestion:   true,
	}
}

func TestMatchWireParityAndAllocs(t *testing.T) {
	matcher := New([]string{"a.com", "c.b.com", "cc.com"}, 3)
	cases := []struct {
		name  string
		qtype uint16
	}{
		{"evil.com", Enums.DNS_RECORD_TYPE_TXT},
		{"c.b.com", Enums.DNS_RECORD_TYPE_TXT},
		{"vpn.a.com", Enums.DNS_RECORD_TYPE_A},
		{"VPN-01.C.B.COM", Enums.DNS_RECORD_TYPE_TXT},
		{"ab12.cd34.a.com", Enums.DNS_RECORD_TYPE_TXT},
		{"notreallya.com", Enums.DNS_RECORD_TYPE_TXT},
		{"x.a.com", Enums.DNS_RECORD_TYPE_TXT},
		{"a.b.c.a.com", Enums.DNS_RECORD_TYPE_TXT},
	}
	var scratch [256]byte
	for _, tc := range cases {
		pkt, err := DnsParser.BuildTXTQuestionPacket(tc.name, tc.qtype, 1232)
		if err != nil {
			t.Fatalf("%s: build failed: %v", tc.name, err)
		}
		lite, err := DnsParser.ParseDNSRequestLite(pkt)
		if err != nil {
			t.Fatalf("%s: lite parse failed: %v", tc.name, err)
		}
		wire, err := DnsParser.ParseDNSRequestWire(pkt)
		if err != nil {
			t.Fatalf("%s: wire parse failed: %v", tc.name, err)
		}
		want := matcher.Match(lite)
		got := matcher.MatchWire(pkt, wire, scratch[:0])
		labelsMatch := got.HasLabels == (want.Labels != "") && (want.Action != ActionProcess || string(got.Labels) == want.Labels)
		if got.Action != want.Action || got.Reason != want.Reason || got.BaseDomain != want.BaseDomain ||
			!labelsMatch || got.QuestionType != want.QuestionType {
			t.Fatalf("%s: mismatch: got=%+v want=%+v", tc.name, got, want)
		}
	}

	// Verify embedded dot inside a wire label falls back and matches Match().
	dotPkt := []byte{
		0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x05, 'x', 'y', 'z', '.', 'a', 0x03, 'c', 'o', 'm', 0x00,
		0x00, 0x10, 0x00, 0x01,
	}
	liteDot, _ := DnsParser.ParseDNSRequestLite(dotPkt)
	wireDot, _ := DnsParser.ParseDNSRequestWire(dotPkt)
	wantDot := matcher.Match(liteDot)
	gotDot := matcher.MatchWire(dotPkt, wireDot, scratch[:0])
	if gotDot.Action != wantDot.Action || gotDot.Reason != wantDot.Reason || gotDot.BaseDomain != wantDot.BaseDomain || string(gotDot.Labels) != wantDot.Labels {
		t.Fatalf("embedded dot mismatch: got=%+v want=%+v", gotDot, wantDot)
	}

	hotPkt, _ := DnsParser.BuildTXTQuestionPacket("ab12cd34ef56.gh78ij90kl12.c.b.com", Enums.DNS_RECORD_TYPE_TXT, 1232)
	hotWire, _ := DnsParser.ParseDNSRequestWire(hotPkt)
	if allocs := testing.AllocsPerRun(100, func() {
		d := matcher.MatchWire(hotPkt, hotWire, scratch[:0])
		if d.Action != ActionProcess || len(d.Labels) == 0 {
			t.Fatal("unexpected hot decision")
		}
	}); allocs != 0 {
		t.Fatalf("MatchWire allocated %.2f times per run, want 0", allocs)
	}
}

func BenchmarkMatchWire(b *testing.B) {
	matcher := New([]string{"a.com", "c.b.com", "cc.com"}, 3)
	pkt, _ := DnsParser.BuildTXTQuestionPacket("ab12cd34ef56.gh78ij90kl12.c.b.com", Enums.DNS_RECORD_TYPE_TXT, 1232)
	wire, _ := DnsParser.ParseDNSRequestWire(pkt)
	var scratch [256]byte
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		d := matcher.MatchWire(pkt, wire, scratch[:0])
		if d.Action != ActionProcess {
			b.Fatal("unexpected decision")
		}
	}
}
