// ==============================================================================
// MasterDnsVPN
// Author: MasterkinG32
// Github: https://github.com/masterking32
// Year: 2026
// ==============================================================================

package domainmatcher

import (
	"bytes"
	"sort"
	"strings"

	DnsParser "masterdnsvpn-go/internal/dnsparser"
	Enums "masterdnsvpn-go/internal/enums"
)

type Action uint8

const (
	ActionFormatError Action = iota
	ActionNoData
	ActionProcess
)

type WireDecision struct {
	Action       Action
	Reason       string
	BaseDomain   string
	Labels       []byte
	HasLabels    bool
	QuestionType uint16
}

type Decision struct {
	Action       Action
	Reason       string
	Question     DnsParser.Question
	RequestName  string
	BaseDomain   string
	Labels       string
	QuestionType uint16
}

type Matcher struct {
	allowedDomains []string
	root           *domainNode
	minLabelLength int
}

type domainNode struct {
	children map[string]*domainNode
	domain   string
}

func New(domains []string, minLabelLength int) *Matcher {
	normalized := normalizeDomains(domains)
	if minLabelLength < 1 {
		minLabelLength = 3
	}

	return &Matcher{
		allowedDomains: normalized,
		root:           buildDomainTrie(normalized),
		minLabelLength: minLabelLength,
	}
}

func (m *Matcher) Domains() []string {
	if len(m.allowedDomains) == 0 {
		return nil
	}

	domains := make([]string, len(m.allowedDomains))
	copy(domains, m.allowedDomains)
	return domains
}

func (m *Matcher) Match(parsed DnsParser.LitePacket) Decision {
	if !parsed.HasQuestion {
		return Decision{Action: ActionFormatError, Reason: "missing-question"}
	}

	q0 := parsed.FirstQuestion
	requestName := normalizeParsedDomain(q0.Name)
	if requestName == "" || requestName == "." {
		return Decision{Action: ActionFormatError, Reason: "empty-qname"}
	}

	baseDomain, labels, matched := findAllowedDomain(requestName, m.root)
	if !matched {
		return Decision{
			Action:       ActionNoData,
			Reason:       "unauthorized-domain",
			Question:     q0,
			RequestName:  requestName,
			QuestionType: q0.Type,
		}
	}

	if q0.Type != Enums.DNS_RECORD_TYPE_TXT {
		return Decision{
			Action:       ActionNoData,
			Reason:       "unsupported-qtype",
			Question:     q0,
			RequestName:  requestName,
			BaseDomain:   baseDomain,
			Labels:       labels,
			QuestionType: q0.Type,
		}
	}

	if labels == "" {
		return Decision{
			Action:       ActionNoData,
			Reason:       "missing-vpn-labels",
			Question:     q0,
			RequestName:  requestName,
			BaseDomain:   baseDomain,
			QuestionType: q0.Type,
		}
	}

	if len(labels) < m.minLabelLength {
		return Decision{
			Action:       ActionNoData,
			Reason:       "labels-too-short",
			Question:     q0,
			RequestName:  requestName,
			BaseDomain:   baseDomain,
			Labels:       labels,
			QuestionType: q0.Type,
		}
	}

	return Decision{
		Action:       ActionProcess,
		Reason:       "matched-vpn-domain",
		Question:     q0,
		RequestName:  requestName,
		BaseDomain:   baseDomain,
		Labels:       labels,
		QuestionType: q0.Type,
	}
}

// MatchWire matches a parsed DNS wire request against allowed domains without
// allocating strings or slices on the common uncompressed ASCII label path.
func (m *Matcher) MatchWire(packet []byte, parsed DnsParser.WireRequest, labelsDst []byte) WireDecision {
	if !parsed.HasQuestion {
		return WireDecision{Action: ActionFormatError, Reason: "missing-question"}
	}
	wireName := packet[parsed.QuestionNameStart:parsed.QuestionNameEnd]
	if parsed.NameHasPointer || bytes.IndexByte(wireName, '.') >= 0 {
		lite, err := parsed.ToLitePacket(packet)
		if err != nil {
			return WireDecision{Action: ActionFormatError, Reason: "missing-question"}
		}
		d := m.Match(lite)
		var out []byte
		if d.Labels != "" {
			out = append(labelsDst[:0], d.Labels...)
		}
		return WireDecision{
			Action:       d.Action,
			Reason:       d.Reason,
			BaseDomain:   d.BaseDomain,
			Labels:       out,
			HasLabels:    d.Labels != "",
			QuestionType: d.QuestionType,
		}
	}

	type labelSpan struct{ start, end uint16 }
	var spans [128]labelSpan
	n := 0
	offset := parsed.QuestionNameStart
	for offset < parsed.QuestionNameEnd {
		length := int(packet[offset])
		if length == 0 {
			break
		}
		offset++
		end := offset + length
		if end > parsed.QuestionNameEnd || n >= len(spans) {
			return WireDecision{Action: ActionFormatError, Reason: "missing-question"}
		}
		spans[n] = labelSpan{start: uint16(offset), end: uint16(end)}
		n++
		offset = end
	}
	if n == 0 {
		return WireDecision{Action: ActionFormatError, Reason: "empty-qname"}
	}

	node := m.root
	matchedIdx := -1
	baseDomain := ""
	if node != nil {
		var lower [64]byte
		for i := n - 1; i >= 0; i-- {
			sp := spans[i]
			l := int(sp.end - sp.start)
			for j := range l {
				ch := packet[int(sp.start)+j]
				if ch >= 'A' && ch <= 'Z' {
					ch += 'a' - 'A'
				}
				lower[j] = ch
			}
			child := node.children[string(lower[:l])]
			if child == nil {
				break
			}
			node = child
			if node.domain != "" {
				baseDomain = node.domain
				matchedIdx = i
			}
		}
	}

	if matchedIdx < 0 {
		return WireDecision{
			Action:       ActionNoData,
			Reason:       "unauthorized-domain",
			QuestionType: parsed.QuestionType,
		}
	}

	if parsed.QuestionType != Enums.DNS_RECORD_TYPE_TXT {
		return WireDecision{
			Action:       ActionNoData,
			Reason:       "unsupported-qtype",
			BaseDomain:   baseDomain,
			HasLabels:    matchedIdx > 0,
			QuestionType: parsed.QuestionType,
		}
	}

	if matchedIdx == 0 {
		return WireDecision{
			Action:       ActionNoData,
			Reason:       "missing-vpn-labels",
			BaseDomain:   baseDomain,
			QuestionType: parsed.QuestionType,
		}
	}

	out := labelsDst[:0]
	for i := range matchedIdx {
		sp := spans[i]
		for j := int(sp.start); j < int(sp.end); j++ {
			ch := packet[j]
			if ch >= 'A' && ch <= 'Z' {
				ch += 'a' - 'A'
			}
			out = append(out, ch)
		}
	}
	if len(out) == 0 {
		return WireDecision{
			Action:       ActionNoData,
			Reason:       "missing-vpn-labels",
			BaseDomain:   baseDomain,
			QuestionType: parsed.QuestionType,
		}
	}
	if len(out) < m.minLabelLength {
		return WireDecision{
			Action:       ActionNoData,
			Reason:       "labels-too-short",
			BaseDomain:   baseDomain,
			Labels:       out,
			HasLabels:    true,
			QuestionType: parsed.QuestionType,
		}
	}
	return WireDecision{
		Action:       ActionProcess,
		Reason:       "matched-vpn-domain",
		BaseDomain:   baseDomain,
		Labels:       out,
		HasLabels:    true,
		QuestionType: parsed.QuestionType,
	}
}

func normalizeDomains(domains []string) []string {
	if len(domains) == 0 {
		return nil
	}

	unique := make(map[string]struct{}, len(domains))
	for _, domain := range domains {
		normalized := normalizeDomain(domain)
		if normalized == "" || normalized == "." {
			continue
		}
		unique[normalized] = struct{}{}
	}

	if len(unique) == 0 {
		return nil
	}

	normalized := make([]string, 0, len(unique))
	for domain := range unique {
		normalized = append(normalized, domain)
	}

	sort.Slice(normalized, func(i, j int) bool {
		if len(normalized[i]) == len(normalized[j]) {
			return normalized[i] < normalized[j]
		}
		return len(normalized[i]) > len(normalized[j])
	})

	return normalized
}

func buildDomainTrie(domains []string) *domainNode {
	if len(domains) == 0 {
		return nil
	}

	root := &domainNode{}
	for _, domain := range domains {
		node := root
		offset := len(domain)
		for offset > 0 {
			start := strings.LastIndexByte(domain[:offset], '.')
			labelStart := start + 1
			label := domain[labelStart:offset]
			if node.children == nil {
				node.children = make(map[string]*domainNode, 2)
			}
			child := node.children[label]
			if child == nil {
				child = &domainNode{}
				node.children[label] = child
			}
			node = child
			if start < 0 {
				break
			}
			offset = start
		}
		node.domain = domain
	}
	return root
}

func normalizeDomain(domain string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
}

func normalizeParsedDomain(domain string) string {
	if len(domain) != 0 && domain[len(domain)-1] == '.' {
		return domain[:len(domain)-1]
	}
	return domain
}

func findAllowedDomain(requestName string, root *domainNode) (baseDomain string, labels string, matched bool) {
	if root == nil || requestName == "" {
		return "", "", false
	}

	node := root
	offset := len(requestName)
	matchedPos := -1

	for offset > 0 {
		start := strings.LastIndexByte(requestName[:offset], '.')
		labelStart := start + 1
		child := node.children[requestName[labelStart:offset]]
		if child == nil {
			break
		}
		node = child
		if node.domain != "" {
			baseDomain = node.domain
			matchedPos = labelStart
		}
		if start < 0 {
			break
		}
		offset = start
	}

	if matchedPos < 0 {
		return "", "", false
	}
	if matchedPos == 0 {
		return baseDomain, "", true
	}

	labels = requestName[:matchedPos-1]
	if strings.IndexByte(labels, '.') >= 0 {
		labels = stripLabelDots(labels)
	}
	return baseDomain, labels, true
}

func stripLabelDots(labels string) string {
	if strings.IndexByte(labels, '.') == -1 {
		return labels
	}

	// Whole labels between the dots, not byte by byte: a query carries some
	// 250 characters of them on every packet.
	var b strings.Builder
	b.Grow(len(labels) - strings.Count(labels, "."))
	for {
		dot := strings.IndexByte(labels, '.')
		if dot < 0 {
			b.WriteString(labels)
			return b.String()
		}
		b.WriteString(labels[:dot])
		labels = labels[dot+1:]
	}
}
