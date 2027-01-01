// ==============================================================================
// MasterDnsVPN
// Author: MasterkinG32
// Github: https://github.com/masterking32
// Year: 2026
// ==============================================================================
package dnsparser

import (
	"encoding/binary"
	"errors"
	"strings"
)

var (
	ErrPacketTooShort  = errors.New("dns packet too short")
	ErrInvalidName     = errors.New("invalid dns name")
	ErrInvalidQuestion = errors.New("invalid dns question section")
	ErrInvalidAnswer   = errors.New("invalid dns resource record section")
	ErrNotDNSMessage   = errors.New("packet does not look like a complete dns message")
	ErrNotDNSRequest   = errors.New("packet does not look like a supported dns request")
)

const (
	dnsHeaderSize     = 12
	maxNameJumps      = 10
	maxNameWireLength = 255
)

type Header struct {
	ID      uint16
	Flags   uint16
	QR      uint8
	OpCode  uint8
	AA      uint8
	TC      uint8
	RD      uint8
	RA      uint8
	Z       uint8
	RCode   uint8
	QDCount uint16
	ANCount uint16
	NSCount uint16
	ARCount uint16
}

type Question struct {
	Name  string
	Type  uint16
	Class uint16
}

type ResourceRecord struct {
	Name  string
	Type  uint16
	Class uint16
	TTL   uint32
	RDLen uint16
	RData []byte
}

type Packet struct {
	Header      Header
	Questions   []Question
	Answers     []ResourceRecord
	Authorities []ResourceRecord
	Additional  []ResourceRecord
}

type LitePacket struct {
	Header            Header
	Questions         []Question
	FirstQuestion     Question
	HasQuestion       bool
	QuestionEndOffset int
}

func ParsePacketLite(data []byte) (LitePacket, error) {
	if len(data) < dnsHeaderSize {
		return LitePacket{}, ErrPacketTooShort
	}

	header := parseHeader(data)
	return parsePacketLiteWithHeader(data, header)
}

func ParseDNSRequestLite(data []byte) (LitePacket, error) {
	if len(data) < dnsHeaderSize {
		return LitePacket{}, ErrPacketTooShort
	}

	header := parseHeader(data)
	if !isLikelyDNSRequestHeader(header) {
		return LitePacket{}, ErrNotDNSRequest
	}

	return parsePacketLiteWithHeader(data, header)
}

// WireRequest describes the first question of a DNS request directly on the
// wire buffer with zero heap allocations.
type WireRequest struct {
	Header            Header
	HasQuestion       bool
	QuestionType      uint16
	QuestionClass     uint16
	QuestionNameStart int
	QuestionNameEnd   int // offset immediately after the name (root 0x00 or 2B pointer), before QTYPE/QCLASS
	QuestionEndOffset int
	NameHasPointer    bool
}

// ToLitePacket materializes the full LitePacket when a cold path needs text names.
func (w WireRequest) ToLitePacket(data []byte) (LitePacket, error) {
	return parsePacketLiteWithHeader(data, w.Header)
}

// ParseDNSRequestWire validates and extracts the first question of a DNS request
// without allocating strings or question slices.
func ParseDNSRequestWire(data []byte) (WireRequest, error) {
	dataLen := len(data)
	if dataLen < dnsHeaderSize {
		return WireRequest{}, ErrPacketTooShort
	}
	header := parseHeader(data)
	if !isLikelyDNSRequestHeader(header) {
		return WireRequest{}, ErrNotDNSRequest
	}
	req := WireRequest{Header: header}
	if header.QDCount == 0 {
		req.QuestionEndOffset = dnsHeaderSize
		return req, nil
	}

	offset := dnsHeaderSize
	var (
		jumped   bool
		jumps    int
		origNext = offset
		wireLen  = 1
	)
	for {
		if offset >= dataLen {
			return WireRequest{}, ErrInvalidQuestion
		}
		length := int(data[offset])
		if length == 0 {
			offset++
			if !jumped {
				origNext = offset
			}
			break
		}
		if length >= 192 {
			if offset+1 >= dataLen || jumps >= maxNameJumps {
				return WireRequest{}, ErrInvalidQuestion
			}
			ptr := int(binary.BigEndian.Uint16(data[offset:offset+2]) & 0x3FFF)
			if ptr < dnsHeaderSize || ptr >= offset || ptr >= dataLen {
				return WireRequest{}, ErrInvalidQuestion
			}
			if !jumped {
				origNext = offset + 2
				jumped = true
			}
			offset = ptr
			jumps++
			continue
		}
		if length > 63 || wireLen+length+1 > maxNameWireLength {
			return WireRequest{}, ErrInvalidQuestion
		}
		wireLen += length + 1
		offset++
		end := offset + length
		if end > dataLen {
			return WireRequest{}, ErrInvalidQuestion
		}
		offset = end
	}

	if origNext+4 > dataLen {
		return WireRequest{}, ErrInvalidQuestion
	}
	req.HasQuestion = true
	req.QuestionNameStart = dnsHeaderSize
	req.QuestionNameEnd = origNext
	req.QuestionType = binary.BigEndian.Uint16(data[origNext : origNext+2])
	req.QuestionClass = binary.BigEndian.Uint16(data[origNext+2 : origNext+4])
	req.NameHasPointer = jumped

	endOffset := origNext + 4
	if header.QDCount > 1 {
		next, err := skipQuestions(data, endOffset, int(header.QDCount)-1)
		if err != nil {
			return WireRequest{}, ErrInvalidQuestion
		}
		endOffset = next
	}
	req.QuestionEndOffset = endOffset
	return req, nil
}

// ParseDNSDatagramLite parses a complete, structurally plausible DNS request or
// response. Unlike ParseDNSRequestLite, it validates every declared section and
// rejects trailing data so callers can use success as a routing boundary.
func ParseDNSDatagramLite(data []byte) (LitePacket, error) {
	if len(data) < dnsHeaderSize {
		return LitePacket{}, ErrPacketTooShort
	}

	header := parseHeader(data)
	if !isLikelyDNSMessageHeader(header) {
		return LitePacket{}, ErrNotDNSMessage
	}

	offset, err := skipQuestions(data, dnsHeaderSize, int(header.QDCount))
	if err != nil {
		return LitePacket{}, err
	}
	offset, err = skipResourceRecords(data, offset, int(header.ANCount))
	if err != nil {
		return LitePacket{}, err
	}
	offset, err = skipResourceRecords(data, offset, int(header.NSCount))
	if err != nil {
		return LitePacket{}, err
	}
	offset, err = skipResourceRecords(data, offset, int(header.ARCount))
	if err != nil {
		return LitePacket{}, err
	}
	if offset != len(data) {
		return LitePacket{}, ErrNotDNSMessage
	}

	return parsePacketLiteWithHeader(data, header)
}

func parsePacketLiteWithHeader(data []byte, header Header) (LitePacket, error) {
	packet := LitePacket{Header: header}
	if header.QDCount == 0 {
		packet.QuestionEndOffset = dnsHeaderSize
		return packet, nil
	}

	questions, offset, err := parseQuestions(data, dnsHeaderSize, int(header.QDCount))
	if err != nil {
		return LitePacket{}, ErrInvalidQuestion
	}

	packet.Questions = questions
	packet.QuestionEndOffset = offset
	packet.HasQuestion = len(questions) > 0
	if packet.HasQuestion {
		packet.FirstQuestion = questions[0]
	}
	return packet, nil
}

func ParsePacket(data []byte) (Packet, error) {
	if len(data) < dnsHeaderSize {
		return Packet{}, ErrPacketTooShort
	}

	header := parseHeader(data)
	offset := dnsHeaderSize

	questions, nextOffset, err := parseQuestions(data, offset, int(header.QDCount))
	if err != nil {
		return Packet{}, err
	}
	offset = nextOffset

	answers, nextOffset, err := parseResourceRecords(data, offset, int(header.ANCount))
	if err != nil {
		return Packet{}, err
	}
	offset = nextOffset

	authorities, nextOffset, err := parseResourceRecords(data, offset, int(header.NSCount))
	if err != nil {
		return Packet{}, err
	}
	offset = nextOffset

	additional, _, err := parseResourceRecords(data, offset, int(header.ARCount))
	if err != nil {
		return Packet{}, err
	}

	return Packet{
		Header:      header,
		Questions:   questions,
		Answers:     answers,
		Authorities: authorities,
		Additional:  additional,
	}, nil
}

func parseHeader(data []byte) Header {
	flags := binary.BigEndian.Uint16(data[2:4])
	return Header{
		ID:      binary.BigEndian.Uint16(data[0:2]),
		Flags:   flags,
		QR:      uint8((flags >> 15) & 0x1),
		OpCode:  uint8((flags >> 11) & 0xF),
		AA:      uint8((flags >> 10) & 0x1),
		TC:      uint8((flags >> 9) & 0x1),
		RD:      uint8((flags >> 8) & 0x1),
		RA:      uint8((flags >> 7) & 0x1),
		Z:       uint8((flags >> 4) & 0x7),
		RCode:   uint8(flags & 0xF),
		QDCount: binary.BigEndian.Uint16(data[4:6]),
		ANCount: binary.BigEndian.Uint16(data[6:8]),
		NSCount: binary.BigEndian.Uint16(data[8:10]),
		ARCount: binary.BigEndian.Uint16(data[10:12]),
	}
}

func parseQuestions(data []byte, offset int, count int) ([]Question, int, error) {
	if count == 0 {
		return nil, offset, nil
	}

	questions := make([]Question, count)
	for i := range count {
		name, nextOffset, err := parseName(data, offset)
		if err != nil {
			return nil, offset, ErrInvalidQuestion
		}
		offset = nextOffset

		if offset+4 > len(data) {
			return nil, offset, ErrInvalidQuestion
		}

		questions[i] = Question{
			Name:  name,
			Type:  binary.BigEndian.Uint16(data[offset : offset+2]),
			Class: binary.BigEndian.Uint16(data[offset+2 : offset+4]),
		}
		offset += 4
	}

	return questions, offset, nil
}

func parseResourceRecords(data []byte, offset int, count int) ([]ResourceRecord, int, error) {
	if count == 0 {
		return nil, offset, nil
	}

	records := make([]ResourceRecord, count)
	for i := range count {
		name, nextOffset, err := parseName(data, offset)
		if err != nil {
			return nil, offset, ErrInvalidAnswer
		}
		offset = nextOffset

		if offset+10 > len(data) {
			return nil, offset, ErrInvalidAnswer
		}

		rType := binary.BigEndian.Uint16(data[offset : offset+2])
		rClass := binary.BigEndian.Uint16(data[offset+2 : offset+4])
		ttl := binary.BigEndian.Uint32(data[offset+4 : offset+8])
		rdLen := binary.BigEndian.Uint16(data[offset+8 : offset+10])
		offset += 10

		end := offset + int(rdLen)
		if end > len(data) {
			return nil, offset, ErrInvalidAnswer
		}

		records[i] = ResourceRecord{
			Name:  name,
			Type:  rType,
			Class: rClass,
			TTL:   ttl,
			RDLen: rdLen,
			RData: data[offset:end],
		}
		offset = end
	}

	return records, offset, nil
}

// parseName reads the name at offset as lower-case dotted text. It walks the
// labels twice, once to validate and measure them and once to copy them, so
// the text takes one allocation of its exact size. A tunnel query's name is
// some 250 bytes, and a builder that started at 64 grew, and copied, two or
// three times for every packet.
func parseName(data []byte, offset int) (string, int, error) {
	size, next, err := measureName(data, offset)
	if err != nil {
		return "", next, err
	}
	if size == 0 {
		return ".", next, nil
	}

	var name strings.Builder
	name.Grow(size)
	for {
		length := int(data[offset])
		if length == 0 {
			break
		}
		if length >= 192 {
			offset = int(binary.BigEndian.Uint16(data[offset:offset+2]) & 0x3FFF)
			continue
		}
		offset++
		if name.Len() != 0 {
			name.WriteByte('.')
		}
		writeLowerASCIILabel(&name, data[offset:offset+length])
		offset += length
	}
	return name.String(), next, nil
}

// measureName validates the name at offset and returns the length of its
// dotted text (0 for the root) and the offset just past the name where it
// starts. A name that parseName may copy has passed every check here, so the
// copy follows the same labels and pointers without checking them again.
func measureName(data []byte, offset int) (int, int, error) {
	dataLen := len(data)
	if offset >= dataLen {
		return 0, offset, ErrInvalidName
	}

	var (
		jumped   bool
		jumps    int
		origNext = offset
		size     int
		wireLen  = 1
	)

	for {
		if offset >= dataLen {
			return 0, origNext, ErrInvalidName
		}

		length := int(data[offset])
		if length == 0 {
			offset++
			if !jumped {
				origNext = offset
			}
			return size, origNext, nil
		}

		if length >= 192 { // 0xC0
			if offset+1 >= dataLen || jumps >= maxNameJumps {
				return 0, origNext, ErrInvalidName
			}
			ptr := int(binary.BigEndian.Uint16(data[offset:offset+2]) & 0x3FFF)
			// A pointer must point back into the message past the header,
			// which also rules out loops (RFC 1035 4.1.4).
			if ptr < dnsHeaderSize || ptr >= offset || ptr >= dataLen {
				return 0, origNext, ErrInvalidName
			}
			if !jumped {
				origNext = offset + 2
				jumped = true
			}
			offset = ptr
			jumps++
			continue
		}

		if length > 63 {
			return 0, origNext, ErrInvalidName
		}
		if wireLen+length+1 > maxNameWireLength {
			return 0, origNext, ErrInvalidName
		}
		wireLen += length + 1

		offset++
		end := offset + length
		if end > dataLen {
			return 0, origNext, ErrInvalidName
		}

		if size != 0 {
			size++
		}
		size += length
		offset = end
		if !jumped {
			origNext = offset
		}
	}
}

// writeLowerASCIILabel appends label lower-cased. Labels are at most 63
// bytes: one with capitals, as every label is from a resolver that randomises
// query case, is folded on the stack and appended in one write.
func writeLowerASCIILabel(dst *strings.Builder, label []byte) {
	upperIndex := -1
	for i, ch := range label {
		if ch-'A' < 26 {
			upperIndex = i
			break
		}
	}

	if upperIndex == -1 {
		dst.Write(label)
		return
	}

	var lower [63]byte
	n := copy(lower[:], label)
	for i := upperIndex; i < n; i++ {
		if ch := lower[i]; ch-'A' < 26 {
			lower[i] = ch + ('a' - 'A')
		}
	}
	dst.Write(lower[:n])
}
