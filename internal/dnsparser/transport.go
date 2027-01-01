// ==============================================================================
// MasterDnsVPN
// Author: MasterkinG32
// Github: https://github.com/masterking32
// Year: 2026
// ==============================================================================

package dnsparser

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"

	baseCodec "masterdnsvpn-go/internal/basecodec"
	"masterdnsvpn-go/internal/compression"
	Enums "masterdnsvpn-go/internal/enums"
	VpnProto "masterdnsvpn-go/internal/vpnproto"
)

var (
	ErrTXTAnswerMissing   = errors.New("dns txt answer missing")
	ErrTXTAnswerMalformed = errors.New("dns txt answer malformed")
	ErrTXTAnswerTooLarge  = errors.New("dns txt answer too large")
)

const (
	maxDNSNameLen       = 253
	maxDNSLabelLen      = 63
	maxTXTAnswerPayload = 255
	maxTXTEncodedChunk  = 191
)

func BuildTXTQuestionPacket(name string, qType uint16, ednsUDPSize uint16) ([]byte, error) {
	qname, err := encodeDNSNameStrict(name)
	if err != nil {
		return nil, err
	}

	requestID := nextDNSRequestID()

	arCount := uint16(0)
	optLen := 0
	if ednsUDPSize > 0 {
		arCount = 1
		optLen = 11
	}

	packet := make([]byte, dnsHeaderSize+len(qname)+4+optLen)
	binary.BigEndian.PutUint16(packet[0:2], requestID)
	binary.BigEndian.PutUint16(packet[2:4], 0x0100)
	binary.BigEndian.PutUint16(packet[4:6], 1)
	binary.BigEndian.PutUint16(packet[10:12], arCount)

	offset := dnsHeaderSize
	offset += copy(packet[offset:], qname)
	binary.BigEndian.PutUint16(packet[offset:offset+2], qType)
	binary.BigEndian.PutUint16(packet[offset+2:offset+4], Enums.DNSQ_CLASS_IN)
	offset += 4

	if ednsUDPSize > 0 {
		packet[offset] = 0x00
		offset++
		binary.BigEndian.PutUint16(packet[offset:offset+2], Enums.DNS_RECORD_TYPE_OPT)
		offset += 2
		binary.BigEndian.PutUint16(packet[offset:offset+2], ednsUDPSize)
		offset += 2
		offset += 4
		binary.BigEndian.PutUint16(packet[offset:offset+2], 0)
	}

	return packet, nil
}

func BuildTunnelTXTQuestionPacket(domain string, encodedFrame []byte, qType uint16, ednsUDPSize uint16) ([]byte, error) {
	normalizedDomain, domainQname, err := PrepareTunnelDomainQname(domain)
	if err != nil {
		return nil, err
	}

	return BuildTunnelTXTQuestionPacketPrepared(normalizedDomain, domainQname, encodedFrame, qType, ednsUDPSize)
}

func BuildTunnelTXTQuestionPacketPrepared(normalizedDomain string, domainQname []byte, encodedFrame []byte, qType uint16, ednsUDPSize uint16) ([]byte, error) {
	return BuildTunnelTXTQuestionPacketPreparedInto(nil, normalizedDomain, domainQname, encodedFrame, qType, ednsUDPSize)
}

// BuildTunnelTXTQuestionPacketPreparedInto is BuildTunnelTXTQuestionPacketPrepared
// writing into dst's storage when it is large enough. All header and OPT bytes
// are explicitly written so stale bytes in dst never leak onto the wire.
func BuildTunnelTXTQuestionPacketPreparedInto(dst []byte, normalizedDomain string, domainQname []byte, encodedFrame []byte, qType uint16, ednsUDPSize uint16) ([]byte, error) {
	if normalizedDomain == "" || len(domainQname) == 0 {
		return nil, ErrInvalidName
	}
	if len(encodedFrame) == 0 {
		return buildTXTQuestionPacketPreparedInto(dst, domainQname, qType, ednsUDPSize), nil
	}

	if encodedQNameLen(len(encodedFrame), len(normalizedDomain)) > maxDNSNameLen {
		return nil, ErrInvalidName
	}

	labelCount := (len(encodedFrame) + maxDNSLabelLen - 1) / maxDNSLabelLen
	qnameLen := len(encodedFrame) + labelCount + len(domainQname)

	arCount := uint16(0)
	optLen := 0
	if ednsUDPSize > 0 {
		arCount = 1
		optLen = 11
	}

	totalLen := dnsHeaderSize + qnameLen + 4 + optLen
	var packet []byte
	if cap(dst) >= totalLen {
		packet = dst[:totalLen]
	} else {
		packet = make([]byte, totalLen)
	}
	binary.BigEndian.PutUint16(packet[0:2], nextDNSRequestID())
	binary.BigEndian.PutUint16(packet[2:4], 0x0100)
	binary.BigEndian.PutUint16(packet[4:6], 1)
	binary.BigEndian.PutUint32(packet[6:10], 0)
	binary.BigEndian.PutUint16(packet[10:12], arCount)

	offset := dnsHeaderSize
	for start := 0; start < len(encodedFrame); start += maxDNSLabelLen {
		end := start + maxDNSLabelLen
		if end > len(encodedFrame) {
			end = len(encodedFrame)
		}
		packet[offset] = byte(end - start)
		offset++
		offset += copy(packet[offset:], encodedFrame[start:end])
	}
	offset += copy(packet[offset:], domainQname)
	binary.BigEndian.PutUint16(packet[offset:offset+2], qType)
	binary.BigEndian.PutUint16(packet[offset+2:offset+4], Enums.DNSQ_CLASS_IN)
	offset += 4

	if ednsUDPSize > 0 {
		packet[offset] = 0x00
		offset++
		binary.BigEndian.PutUint16(packet[offset:offset+2], Enums.DNS_RECORD_TYPE_OPT)
		offset += 2
		binary.BigEndian.PutUint16(packet[offset:offset+2], ednsUDPSize)
		offset += 2
		binary.BigEndian.PutUint32(packet[offset:offset+4], 0)
		offset += 4
		binary.BigEndian.PutUint16(packet[offset:offset+2], 0)
	}

	return packet, nil
}

func PrepareTunnelDomainQname(domain string) (string, []byte, error) {
	normalizedDomain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if normalizedDomain == "" {
		return "", nil, ErrInvalidName
	}

	domainQname, err := encodeDNSNameStrict(normalizedDomain)
	if err != nil {
		return "", nil, err
	}
	return normalizedDomain, domainQname, nil
}

func buildTXTQuestionPacketPrepared(qname []byte, qType uint16, ednsUDPSize uint16) []byte {
	return buildTXTQuestionPacketPreparedInto(nil, qname, qType, ednsUDPSize)
}

func buildTXTQuestionPacketPreparedInto(dst []byte, qname []byte, qType uint16, ednsUDPSize uint16) []byte {
	requestID := nextDNSRequestID()

	arCount := uint16(0)
	optLen := 0
	if ednsUDPSize > 0 {
		arCount = 1
		optLen = 11
	}

	totalLen := dnsHeaderSize + len(qname) + 4 + optLen
	var packet []byte
	if cap(dst) >= totalLen {
		packet = dst[:totalLen]
	} else {
		packet = make([]byte, totalLen)
	}
	binary.BigEndian.PutUint16(packet[0:2], requestID)
	binary.BigEndian.PutUint16(packet[2:4], 0x0100)
	binary.BigEndian.PutUint16(packet[4:6], 1)
	binary.BigEndian.PutUint32(packet[6:10], 0)
	binary.BigEndian.PutUint16(packet[10:12], arCount)

	offset := dnsHeaderSize
	offset += copy(packet[offset:], qname)
	binary.BigEndian.PutUint16(packet[offset:offset+2], qType)
	binary.BigEndian.PutUint16(packet[offset+2:offset+4], Enums.DNSQ_CLASS_IN)
	offset += 4

	if ednsUDPSize > 0 {
		packet[offset] = 0x00
		offset++
		binary.BigEndian.PutUint16(packet[offset:offset+2], Enums.DNS_RECORD_TYPE_OPT)
		offset += 2
		binary.BigEndian.PutUint16(packet[offset:offset+2], ednsUDPSize)
		offset += 2
		binary.BigEndian.PutUint32(packet[offset:offset+4], 0)
		offset += 4
		binary.BigEndian.PutUint16(packet[offset:offset+2], 0)
	}

	return packet
}

func BuildTXTResponsePacket(questionPacket []byte, answerName string, answerPayloads [][]byte) ([]byte, error) {
	if len(answerPayloads) == 1 {
		return buildSingleTXTResponsePacket(questionPacket, answerName, answerPayloads[0])
	}

	if len(questionPacket) < dnsHeaderSize {
		return nil, ErrPacketTooShort
	}

	header := parseHeader(questionPacket)
	questionBytes, questionCount, questionEndOffset := extractQuestionSection(questionPacket, header)
	optStart, optLen := findOPTRecordRange(questionPacket, header, questionEndOffset)

	nameBytes, err := responseAnswerNameBytes(questionPacket, questionBytes, answerName)
	if err != nil {
		return nil, err
	}

	answerLen := 0
	useAnswerNameCompression := len(answerPayloads) > 1
	for i, payload := range answerPayloads {
		nameLen := len(nameBytes)
		if useAnswerNameCompression && i > 0 {
			nameLen = 2
		}
		answerLen += nameLen + 10 + len(payload)
	}

	response := make([]byte, dnsHeaderSize+len(questionBytes)+answerLen+optLen)
	binary.BigEndian.PutUint16(response[0:2], header.ID)
	binary.BigEndian.PutUint16(response[2:4], buildAuthoritativeResponseFlags(header.Flags, Enums.DNSR_CODE_NO_ERROR))
	binary.BigEndian.PutUint16(response[4:6], questionCount)
	binary.BigEndian.PutUint16(response[6:8], uint16(len(answerPayloads)))
	binary.BigEndian.PutUint16(response[8:10], 0)
	binary.BigEndian.PutUint16(response[10:12], uint16(getARCount(optLen)))

	offset := dnsHeaderSize
	offset += copy(response[offset:], questionBytes)
	firstAnswerNameOffset := offset
	if isQuestionNamePointer(nameBytes) {
		firstAnswerNameOffset = dnsHeaderSize
	}

	for i, payload := range answerPayloads {
		if useAnswerNameCompression && i > 0 && firstAnswerNameOffset <= 0x3FFF {
			binary.BigEndian.PutUint16(response[offset:offset+2], uint16(0xC000|firstAnswerNameOffset))
			offset += 2
		} else {
			offset += copy(response[offset:], nameBytes)
		}
		binary.BigEndian.PutUint16(response[offset:offset+2], Enums.DNS_RECORD_TYPE_TXT)
		binary.BigEndian.PutUint16(response[offset+2:offset+4], Enums.DNSQ_CLASS_IN)
		binary.BigEndian.PutUint32(response[offset+4:offset+8], 0)
		binary.BigEndian.PutUint16(response[offset+8:offset+10], uint16(len(payload)))
		offset += 10
		offset += copy(response[offset:], payload)
	}

	if optLen > 0 {
		copy(response[offset:], questionPacket[optStart:optStart+optLen])
	}

	return response, nil
}

func BuildVPNResponsePacket(questionPacket []byte, answerName string, packet VpnProto.Packet, baseEncode bool) ([]byte, error) {
	return buildVPNResponsePacketImpl(nil, questionPacket, answerName, false, packet, baseEncode)
}

// BuildVPNResponsePacketQ0Into builds a plaintext VPN TXT response using the
// question-0 compression pointer (0xC0 0x0C) directly, skipping name parsing.
func BuildVPNResponsePacketQ0Into(dst, questionPacket []byte, packet VpnProto.Packet, baseEncode bool) ([]byte, error) {
	return buildVPNResponsePacketImpl(dst, questionPacket, "", true, packet, baseEncode)
}

func buildVPNResponsePacketImpl(dst, questionPacket []byte, answerName string, useQuestionPtr bool, packet VpnProto.Packet, baseEncode bool) ([]byte, error) {
	scratch := getResponseScratch()
	defer putResponseScratch(scratch)
	rawFrame, err := VpnProto.BuildRawAutoInto(*scratch, VpnProto.BuildOptions{
		SessionID:       packet.SessionID,
		PacketType:      packet.PacketType,
		SessionCookie:   packet.SessionCookie,
		StreamID:        packet.StreamID,
		SequenceNum:     packet.SequenceNum,
		FragmentID:      packet.FragmentID,
		TotalFragments:  packet.TotalFragments,
		CompressionType: packet.CompressionType,
		Payload:         packet.Payload,
	}, compression.DefaultMinSize)

	if err != nil {
		return nil, err
	}

	*scratch = rawFrame[:0]
	return buildTXTResponseImpl(dst, questionPacket, answerName, useQuestionPtr, rawFrame, baseEncode)
}

// responseScratch holds a frame (and its base64 text) while a response is
// built from it, so building a response allocates only the response. It
// used to copy the payload four times: frame, (sealed frame,) TXT RDATA,
// packet.
var responseScratch = sync.Pool{New: func() any {
	b := make([]byte, 0, 2048)
	return &b
}}

func getResponseScratch() *[]byte { return responseScratch.Get().(*[]byte) }

func putResponseScratch(b *[]byte) {
	if cap(*b) > 64*1024 {
		return
	}
	*b = (*b)[:0]
	responseScratch.Put(b)
}

// buildTXTResponse answers questionPacket with data as one TXT record, split
// into as many 255-byte character-strings as it needs, written straight
// into the packet. Clients have always read a single record by joining its
// strings; against one record per 255 bytes it saves 12 bytes of record
// header and a chunk byte for every extra string, and a resolver cannot
// reorder or drop part of it.
func buildTXTResponse(dst, questionPacket []byte, answerName string, data []byte, baseEncode bool) ([]byte, error) {
	return buildTXTResponseImpl(dst, questionPacket, answerName, false, data, baseEncode)
}

func buildTXTResponseImpl(dst, questionPacket []byte, answerName string, useQuestionPtr bool, data []byte, baseEncode bool) ([]byte, error) {
	if baseEncode {
		scratch := getResponseScratch()
		defer putResponseScratch(scratch)
		n := baseCodec.EncodedRawBase64Len(len(data))
		if cap(*scratch) < n {
			*scratch = make([]byte, 0, n)
		}
		encoded := (*scratch)[:n]
		baseCodec.EncodeRawBase64Into(encoded, data)
		data = encoded
	}

	strings := (len(data) + 254) / 255
	if strings == 0 {
		strings = 1
	}
	rdataLen := len(data) + strings
	if rdataLen > 0xFFFF {
		return nil, ErrTXTAnswerTooLarge
	}
	if len(questionPacket) < dnsHeaderSize {
		return nil, ErrPacketTooShort
	}

	header := parseHeader(questionPacket)
	questionBytes, questionCount, questionEndOffset := extractQuestionSection(questionPacket, header)
	optStart, optLen := findOPTRecordRange(questionPacket, header, questionEndOffset)
	var nameBytes []byte
	var err error
	if useQuestionPtr && len(questionBytes) > 0 {
		nameBytes = questionNamePointer
	} else {
		nameBytes, err = responseAnswerNameBytes(questionPacket, questionBytes, answerName)
		if err != nil {
			return nil, err
		}
	}

	size := dnsHeaderSize + len(questionBytes) + len(nameBytes) + 10 + rdataLen + optLen
	if cap(dst) < size {
		dst = make([]byte, size)
	}
	response := dst[:size]
	binary.BigEndian.PutUint16(response[0:2], header.ID)
	binary.BigEndian.PutUint16(response[2:4], buildAuthoritativeResponseFlags(header.Flags, Enums.DNSR_CODE_NO_ERROR))
	binary.BigEndian.PutUint16(response[4:6], questionCount)
	binary.BigEndian.PutUint16(response[6:8], 1)
	binary.BigEndian.PutUint16(response[8:10], 0)
	binary.BigEndian.PutUint16(response[10:12], uint16(getARCount(optLen)))

	offset := dnsHeaderSize
	offset += copy(response[offset:], questionBytes)
	offset += copy(response[offset:], nameBytes)
	binary.BigEndian.PutUint16(response[offset:offset+2], Enums.DNS_RECORD_TYPE_TXT)
	binary.BigEndian.PutUint16(response[offset+2:offset+4], Enums.DNSQ_CLASS_IN)
	binary.BigEndian.PutUint32(response[offset+4:offset+8], 0)
	binary.BigEndian.PutUint16(response[offset+8:offset+10], uint16(rdataLen))
	offset += 10
	if len(data) == 0 {
		response[offset] = 0
		offset++
	}
	for start := 0; start < len(data); start += 255 {
		end := min(start+255, len(data))
		response[offset] = byte(end - start)
		offset++
		offset += copy(response[offset:], data[start:end])
	}

	if optLen > 0 {
		copy(response[offset:], questionPacket[optStart:optStart+optLen])
	}
	return response, nil
}

func buildSingleTXTResponsePacket(questionPacket []byte, answerName string, answerPayload []byte) ([]byte, error) {
	if len(questionPacket) < dnsHeaderSize {
		return nil, ErrPacketTooShort
	}

	header := parseHeader(questionPacket)
	questionBytes, questionCount, questionEndOffset := extractQuestionSection(questionPacket, header)
	optStart, optLen := findOPTRecordRange(questionPacket, header, questionEndOffset)

	nameBytes, err := responseAnswerNameBytes(questionPacket, questionBytes, answerName)
	if err != nil {
		return nil, err
	}

	response := make([]byte, dnsHeaderSize+len(questionBytes)+len(nameBytes)+10+len(answerPayload)+optLen)
	binary.BigEndian.PutUint16(response[0:2], header.ID)
	binary.BigEndian.PutUint16(response[2:4], buildAuthoritativeResponseFlags(header.Flags, Enums.DNSR_CODE_NO_ERROR))
	binary.BigEndian.PutUint16(response[4:6], questionCount)
	binary.BigEndian.PutUint16(response[6:8], 1)
	binary.BigEndian.PutUint16(response[8:10], 0)
	binary.BigEndian.PutUint16(response[10:12], uint16(getARCount(optLen)))

	offset := dnsHeaderSize
	offset += copy(response[offset:], questionBytes)
	offset += copy(response[offset:], nameBytes)
	binary.BigEndian.PutUint16(response[offset:offset+2], Enums.DNS_RECORD_TYPE_TXT)
	binary.BigEndian.PutUint16(response[offset+2:offset+4], Enums.DNSQ_CLASS_IN)
	binary.BigEndian.PutUint32(response[offset+4:offset+8], 0)
	binary.BigEndian.PutUint16(response[offset+8:offset+10], uint16(len(answerPayload)))
	offset += 10
	offset += copy(response[offset:], answerPayload)

	if optLen > 0 {
		copy(response[offset:], questionPacket[optStart:optStart+optLen])
	}

	return response, nil
}

// questionNamePointer names the answer by pointing at the question's name,
// which always starts right after the header. It is two bytes instead of the
// full name (up to 255), and it keeps the question's exact letter case, which
// resolvers that randomise case (0x20) check the answer against.
var questionNamePointer = []byte{0xC0, dnsHeaderSize}

func isQuestionNamePointer(name []byte) bool {
	return len(name) == 2 && name[0] == questionNamePointer[0] && name[1] == questionNamePointer[1]
}

// responseAnswerNameBytes is the answer's owner name: a pointer to the question
// when it is the question's name and the question is copied into the response,
// otherwise the name itself.
func responseAnswerNameBytes(questionPacket []byte, questionBytes []byte, answerName string) ([]byte, error) {
	if len(questionBytes) > 0 {
		// Every tunnel answer names its question: compare the two in place
		// rather than parse the question's name a second time per response.
		if same, decided := firstQuestionNameIs(questionPacket, answerName); decided {
			if same {
				return questionNamePointer, nil
			}
			return encodeDNSNameStrict(answerName)
		}
	}
	_, parsedName, ok := extractFirstQuestionNameWire(questionPacket)
	if ok && len(questionBytes) > 0 && sameDNSName(parsedName, answerName) {
		return questionNamePointer, nil
	}
	return encodeDNSNameStrict(answerName)
}

// firstQuestionNameIs reports what sameDNSName would say of the first
// question's name and name, without building the question's text. It does not
// decide (decided is false) for a missing or malformed question, for a byte
// outside ASCII on either side, where strings.EqualFold folds more than ASCII
// case, or for a dot inside a label, whose text sameDNSName may trim: the
// caller then takes the slow path, which answers as it always did. Up to a
// mismatch both sides are ASCII, so the mismatch decides, as it does for
// EqualFold.
func firstQuestionNameIs(packet []byte, name string) (same bool, decided bool) {
	if len(packet) < dnsHeaderSize || binary.BigEndian.Uint16(packet[4:6]) == 0 {
		return false, false
	}
	name = strings.TrimSuffix(name, ".")
	for i := 0; i < len(name); i++ {
		if name[i] >= 0x80 {
			return false, false
		}
	}
	if _, _, err := measureName(packet, dnsHeaderSize); err != nil {
		return false, false
	}

	offset, pos := dnsHeaderSize, 0
	for {
		length := int(packet[offset])
		if length == 0 {
			return pos == len(name), true
		}
		if length >= 192 {
			offset = int(binary.BigEndian.Uint16(packet[offset:offset+2]) & 0x3FFF)
			continue
		}
		offset++
		if pos != 0 {
			if pos >= len(name) || name[pos] != '.' {
				return false, true
			}
			pos++
		}
		for _, ch := range packet[offset : offset+length] {
			if ch >= 0x80 || ch == '.' {
				return false, false
			}
			if pos >= len(name) || lowerASCII(ch) != lowerASCII(name[pos]) {
				return false, true
			}
			pos++
		}
		offset += length
	}
}

func lowerASCII(ch byte) byte {
	if ch-'A' < 26 {
		return ch + ('a' - 'A')
	}
	return ch
}

func extractFirstQuestionNameWire(packet []byte) ([]byte, string, bool) {
	if len(packet) < dnsHeaderSize {
		return nil, "", false
	}
	header := parseHeader(packet)
	if header.QDCount == 0 {
		return nil, "", false
	}

	name, nextOffset, err := parseName(packet, dnsHeaderSize)
	if err != nil || nextOffset <= dnsHeaderSize || nextOffset > len(packet) {
		return nil, "", false
	}

	return packet[dnsHeaderSize:nextOffset], name, true
}

func sameDNSName(a string, b string) bool {
	a = strings.TrimSuffix(a, ".")
	b = strings.TrimSuffix(b, ".")
	return strings.EqualFold(a, b)
}

func ExtractVPNResponse(packet []byte, baseEncoded bool) (VpnProto.Packet, error) {
	parsed, err := ParsePacket(packet)
	if err != nil {
		return VpnProto.Packet{}, err
	}

	rawAnswers := extractTXTAnswerPayloads(parsed)
	if len(rawAnswers) == 0 {
		return VpnProto.Packet{}, ErrTXTAnswerMissing
	}

	return assembleVPNResponse(rawAnswers, baseEncoded)
}

// ExtractScratch holds reusable buffers for ExtractVPNResponseWithScratch.
// A single ExtractScratch must only be used by one goroutine at a time.
type ExtractScratch struct {
	txtBuf   []byte
	b64Buf   []byte
	plainBuf []byte
}

// ExtractVPNResponseWith is ExtractVPNResponse for a client that may hold
// session v2 keys. open, when non-nil, is offered the reassembled answer first;
// if it authenticates, the frame inside is the packet and sealed is true.
// Otherwise the answer is read as a plain v1 frame and sealed is false - the
// caller decides what, if anything, it accepts unsealed.
func ExtractVPNResponseWith(packet []byte, baseEncoded bool, open func([]byte) ([]byte, bool)) (VpnProto.Packet, bool, error) {
	var openScratch func(dst, blob []byte) ([]byte, bool)
	if open != nil {
		openScratch = func(_, blob []byte) ([]byte, bool) {
			return open(blob)
		}
	}
	return ExtractVPNResponseWithScratch(packet, baseEncoded, openScratch, nil)
}

// ExtractVPNResponseWithScratch is ExtractVPNResponseWith without allocating
// Question/Answer name strings or per-packet TXT/base64/plaintext buffers.
// When scratch is non-nil, the returned packet's Payload may alias scratch
// storage until the next call with the same scratch.
func ExtractVPNResponseWithScratch(
	packet []byte,
	baseEncoded bool,
	open func(dst, blob []byte) ([]byte, bool),
	scratch *ExtractScratch,
) (VpnProto.Packet, bool, error) {
	return ExtractVPNResponseWithSessionScratch(packet, baseEncoded, open, 0, 0, false, scratch)
}

// ExtractVPNResponseWithSessionScratch decodes a DNS TXT response, accepting
// compact V2 inner frames (leading 0x00 byte) only when open authenticated the
// envelope and allowCompact && sessionID != 0.
func ExtractVPNResponseWithSessionScratch(
	packet []byte,
	baseEncoded bool,
	open func(dst, blob []byte) ([]byte, bool),
	sessionID uint8,
	sessionCookie uint8,
	allowCompact bool,
	scratch *ExtractScratch,
) (VpnProto.Packet, bool, error) {
	if len(packet) < dnsHeaderSize {
		return VpnProto.Packet{}, false, ErrPacketTooShort
	}

	header := parseHeader(packet)
	offset, err := skipQuestions(packet, dnsHeaderSize, int(header.QDCount))
	if err != nil {
		return VpnProto.Packet{}, false, err
	}

	var rawAnswersArr [8][]byte
	rawAnswers := rawAnswersArr[:0]
	for range int(header.ANCount) {
		nextOffset, err := skipName(packet, offset)
		if err != nil {
			return VpnProto.Packet{}, false, ErrInvalidAnswer
		}
		if nextOffset+10 > len(packet) {
			return VpnProto.Packet{}, false, ErrInvalidAnswer
		}
		rType := binary.BigEndian.Uint16(packet[nextOffset : nextOffset+2])
		rdLen := int(binary.BigEndian.Uint16(packet[nextOffset+8 : nextOffset+10]))
		rDataStart := nextOffset + 10
		end := rDataStart + rdLen
		if end > len(packet) {
			return VpnProto.Packet{}, false, ErrInvalidAnswer
		}
		if rType == Enums.DNS_RECORD_TYPE_TXT {
			rData := packet[rDataStart:end]
			var raw []byte
			if scratch != nil && len(rawAnswers) == 0 {
				raw, scratch.txtBuf = extractTXTBytesInto(scratch.txtBuf[:0], rData)
			} else {
				raw = extractTXTBytes(rData)
			}
			if len(raw) > 0 {
				rawAnswers = append(rawAnswers, raw)
			}
		}
		offset = end
	}

	offset, err = skipResourceRecords(packet, offset, int(header.NSCount))
	if err != nil {
		return VpnProto.Packet{}, false, err
	}
	if _, err = skipResourceRecords(packet, offset, int(header.ARCount)); err != nil {
		return VpnProto.Packet{}, false, err
	}

	if len(rawAnswers) == 0 {
		return VpnProto.Packet{}, false, ErrTXTAnswerMissing
	}

	if open != nil && len(rawAnswers) == 1 {
		blob := rawAnswers[0]
		decodeOK := true
		if baseEncoded {
			var b64Dst []byte
			if scratch != nil {
				b64Dst = scratch.b64Buf[:0]
			}
			decoded, err := baseCodec.DecodeRawBase64Into(b64Dst, blob)
			if err != nil {
				decodeOK = false
			} else {
				if scratch != nil {
					scratch.b64Buf = decoded
				}
				blob = decoded
			}
		}
		if decodeOK {
			var plainDst []byte
			if scratch != nil {
				plainDst = scratch.plainBuf[:0]
			}
			if frame, ok := open(plainDst, blob); ok {
				if scratch != nil {
					scratch.plainBuf = frame
				}
				var vpnPacket VpnProto.Packet
				var err error
				if allowCompact && sessionID != 0 && len(frame) >= 2 && frame[0] == 0x00 {
					vpnPacket, err = VpnProto.ParseCompactInflated(sessionID, sessionCookie, frame[1:])
				} else {
					vpnPacket, err = VpnProto.ParseInflated(frame)
				}
				return vpnPacket, err == nil, err
			}
		}
	}

	vpnPacket, err := assembleVPNResponseWithScratch(rawAnswers, baseEncoded, scratch)
	return vpnPacket, false, err
}

// BuildSealedVPNResponsePacket answers a tunnel query with an already-sealed
// session v2 frame, in one TXT record split into 255-byte strings - the same
// shape v1 answers now have. The sealed bytes are opaque; nothing in them is
// read here.
func BuildSealedVPNResponsePacket(questionPacket []byte, answerName string, sealed []byte, baseEncode bool) ([]byte, error) {
	return BuildSealedVPNResponsePacketInto(nil, questionPacket, answerName, sealed, baseEncode)
}

// BuildSealedVPNResponsePacketInto reuses dst's capacity for the answer when
// possible. dst must not overlap questionPacket or sealed.
func BuildSealedVPNResponsePacketInto(dst, questionPacket []byte, answerName string, sealed []byte, baseEncode bool) ([]byte, error) {
	return buildTXTResponse(dst, questionPacket, answerName, sealed, baseEncode)
}

// BuildSealedVPNResponsePacketQ0Into builds a sealed VPN TXT response using the
// question-0 compression pointer (0xC0 0x0C) directly, skipping name checks.
func BuildSealedVPNResponsePacketQ0Into(dst, questionPacket []byte, sealed []byte, baseEncode bool) ([]byte, error) {
	return buildTXTResponseImpl(dst, questionPacket, "", true, sealed, baseEncode)
}

// assembleSealedBlob reads a sealed answer back: always one record, its
// strings joined. v2 has only ever been sent that way.
func assembleSealedBlob(rawAnswers [][]byte, baseEncoded bool) ([]byte, error) {
	if len(rawAnswers) != 1 {
		return nil, ErrTXTAnswerMalformed
	}
	if !baseEncoded {
		return rawAnswers[0], nil
	}
	return baseCodec.DecodeRawBase64(rawAnswers[0])
}

func DescribeResponseWithoutTunnelPayload(packet []byte) string {
	parsed, err := ParsePacket(packet)
	if err != nil {
		return fmt.Sprintf("unparseable dns response: %v", err)
	}

	qName := "-"
	if len(parsed.Questions) > 0 && parsed.Questions[0].Name != "" {
		qName = parsed.Questions[0].Name
	}

	answerKinds := summarizeRecordTypes(parsed.Answers)
	if answerKinds == "" {
		answerKinds = "none"
	}

	return fmt.Sprintf(
		"RCODE=%d QD=%d AN=%d NS=%d AR=%d QName=%s Answers=%s",
		parsed.Header.RCode,
		parsed.Header.QDCount,
		parsed.Header.ANCount,
		parsed.Header.NSCount,
		parsed.Header.ARCount,
		qName,
		answerKinds,
	)
}

func summarizeRecordTypes(records []ResourceRecord) string {
	if len(records) == 0 {
		return ""
	}

	counts := make(map[uint16]int, len(records))
	order := make([]uint16, 0, len(records))
	for _, rr := range records {
		if _, ok := counts[rr.Type]; !ok {
			order = append(order, rr.Type)
		}
		counts[rr.Type]++
	}

	parts := make([]string, 0, len(order))
	for _, rrType := range order {
		parts = append(parts, fmt.Sprintf("%s x%d", Enums.DNSRecordTypeName(rrType), counts[rrType]))
	}
	return strings.Join(parts, ", ")
}

func CalculateMaxEncodedQNameChars(domain string) int {
	domainLen := len(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if domainLen <= 0 {
		return maxDNSNameLen
	}

	low := 0
	high := maxDNSNameLen
	best := 0
	for low <= high {
		mid := (low + high) / 2
		if encodedQNameLen(mid, domainLen) <= maxDNSNameLen {
			best = mid
			low = mid + 1
		} else {
			high = mid - 1
		}
	}
	return best
}

func EncodeDataToLabels(data string) string {
	if len(data) <= maxDNSLabelLen {
		return data
	}

	var b strings.Builder
	b.Grow(len(data) + len(data)/maxDNSLabelLen)
	for start := 0; start < len(data); start += maxDNSLabelLen {
		if start > 0 {
			b.WriteByte('.')
		}
		end := start + maxDNSLabelLen
		if end > len(data) {
			end = len(data)
		}
		b.WriteString(data[start:end])
	}
	return b.String()
}

func BuildTunnelQuestionName(domain string, encodedFrame string) (string, error) {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if domain == "" {
		return "", ErrInvalidName
	}
	if encodedFrame == "" {
		return domain, nil
	}

	name := EncodeDataToLabels(encodedFrame) + "." + domain
	if len(name) > maxDNSNameLen {
		return "", ErrInvalidName
	}
	return name, nil
}

// buildTXTAnswerChunks splits a frame over several TXT records, each with a
// chunk index. Servers before the single-record answer sent frames this way;
// clients still read it, and the tests use it to check that they do.
func buildTXTAnswerChunks(rawFrame []byte, baseEncode bool) ([][]byte, error) {
	maxChunk := maxTXTAnswerPayload
	if baseEncode {
		maxChunk = maxTXTEncodedChunk
	}

	if len(rawFrame) == 0 {
		return [][]byte{appendLengthPrefixedTXT(nil)}, nil
	}

	if len(rawFrame) <= maxChunk {
		return [][]byte{buildTXTAnswerChunk(rawFrame, baseEncode)}, nil
	}

	header, err := VpnProto.Parse(rawFrame)
	if err != nil {
		return [][]byte{buildTXTAnswerChunk(rawFrame, baseEncode)}, nil
	}

	headerLen := header.HeaderLength
	chunk0PrefixLen := 2
	maxChunk0Data := max(maxChunk-chunk0PrefixLen-headerLen, 0)

	remaining := len(header.Payload) - maxChunk0Data
	maxChunkNData := maxChunk - 1
	totalChunks := 1
	if remaining > 0 {
		totalChunks += (remaining + maxChunkNData - 1) / maxChunkNData
	}
	if totalChunks > 255 {
		return nil, ErrTXTAnswerTooLarge
	}

	chunks := make([][]byte, 0, totalChunks)
	chunk0DataLen := min(maxChunk0Data, len(header.Payload))
	rawChunk0 := make([]byte, 2+headerLen+chunk0DataLen)
	rawChunk0[0] = 0x00
	rawChunk0[1] = byte(totalChunks)
	copy(rawChunk0[2:], rawFrame[:headerLen])
	copy(rawChunk0[2+headerLen:], header.Payload[:chunk0DataLen])

	if !baseEncode {
		chunks = append(chunks, appendLengthPrefixedTXT(rawChunk0))
		return appendRawTXTAnswerChunks(chunks, header.Payload, maxChunk0Data, maxChunkNData), nil
	}

	chunks = append(chunks, appendLengthPrefixedBase64TXT(rawChunk0))
	return appendBase64TXTAnswerChunks(chunks, header.Payload, maxChunk0Data, maxChunkNData), nil
}

func buildTXTAnswerChunk(data []byte, baseEncode bool) []byte {
	if !baseEncode {
		return appendLengthPrefixedTXT(data)
	}
	return appendLengthPrefixedBase64TXT(data)
}

func appendRawTXTAnswerChunks(chunks [][]byte, payload []byte, cursor int, maxChunkNData int) [][]byte {
	for chunkID := 1; cursor < len(payload); chunkID++ {
		end := min(cursor+maxChunkNData, len(payload))
		chunks = append(chunks, buildLengthPrefixedTXTChunk(byte(chunkID), payload[cursor:end]))
		cursor = end
	}
	return chunks
}

func appendBase64TXTAnswerChunks(chunks [][]byte, payload []byte, cursor int, maxChunkNData int) [][]byte {
	rawChunk := make([]byte, 1+maxChunkNData)
	for chunkID := 1; cursor < len(payload); chunkID++ {
		end := min(cursor+maxChunkNData, len(payload))
		rawChunk[0] = byte(chunkID)
		size := copy(rawChunk[1:], payload[cursor:end])
		chunks = append(chunks, appendLengthPrefixedBase64TXT(rawChunk[:1+size]))
		cursor = end
	}
	return chunks
}

func buildLengthPrefixedTXTChunk(prefix byte, data []byte) []byte {
	out := make([]byte, 2+len(data))
	out[0] = byte(1 + len(data))
	out[1] = prefix
	copy(out[2:], data)
	return out
}

func appendLengthPrefixedTXT(data []byte) []byte {
	if len(data) <= 255 {
		out := make([]byte, 1+len(data))
		out[0] = byte(len(data))
		copy(out[1:], data)
		return out
	}

	parts := 1 + (len(data)-1)/255
	out := make([]byte, len(data)+parts)
	writeOffset := 0
	for start := 0; start < len(data); start += 255 {
		end := min(start+255, len(data))
		out[writeOffset] = byte(end - start)
		writeOffset++
		writeOffset += copy(out[writeOffset:], data[start:end])
	}
	return out
}

func appendLengthPrefixedBase64TXT(data []byte) []byte {
	encodedLen := baseCodec.EncodedRawBase64Len(len(data))
	out := make([]byte, 1+encodedLen)
	out[0] = byte(encodedLen)
	baseCodec.EncodeRawBase64Into(out[1:], data)
	return out
}

func extractTXTAnswerPayloads(parsed Packet) [][]byte {
	if len(parsed.Answers) == 0 {
		return nil
	}

	payloads := make([][]byte, 0, len(parsed.Answers))
	for _, answer := range parsed.Answers {
		if answer.Type != Enums.DNS_RECORD_TYPE_TXT {
			continue
		}
		raw := extractTXTBytes(answer.RData)
		if len(raw) == 0 {
			continue
		}
		payloads = append(payloads, raw)
	}
	return payloads
}

func extractTXTBytes(rData []byte) []byte {
	out, _ := extractTXTBytesInto(nil, rData)
	return out
}

func extractTXTBytesInto(dst []byte, rData []byte) ([]byte, []byte) {
	if len(rData) == 0 {
		return nil, dst
	}
	if int(rData[0])+1 == len(rData) {
		return rData[1:], dst
	}

	totalLen := 0
	for offset := 0; offset < len(rData); {
		size := int(rData[offset])
		offset++
		if size == 0 {
			continue
		}
		if offset+size > len(rData) {
			totalLen += len(rData) - offset
			break
		}
		totalLen += size
		offset += size
	}

	if totalLen == 0 {
		return nil, dst
	}

	var out []byte
	if cap(dst) >= totalLen {
		out = dst[:totalLen]
	} else {
		out = make([]byte, totalLen)
	}
	writeOffset := 0
	for offset := 0; offset < len(rData); {
		size := int(rData[offset])
		offset++
		if size == 0 {
			continue
		}
		if offset+size > len(rData) {
			writeOffset += copy(out[writeOffset:], rData[offset:])
			break
		}
		writeOffset += copy(out[writeOffset:], rData[offset:offset+size])
		offset += size
	}
	return out, out
}

func assembleVPNResponse(rawAnswers [][]byte, baseEncoded bool) (VpnProto.Packet, error) {
	return assembleVPNResponseWithScratch(rawAnswers, baseEncoded, nil)
}

func assembleVPNResponseWithScratch(rawAnswers [][]byte, baseEncoded bool, scratch *ExtractScratch) (VpnProto.Packet, error) {
	if len(rawAnswers) == 1 {
		raw := rawAnswers[0]
		if baseEncoded {
			var b64Dst []byte
			if scratch != nil {
				b64Dst = scratch.b64Buf[:0]
			}
			decoded, err := baseCodec.DecodeRawBase64Into(b64Dst, raw)
			if err != nil {
				return VpnProto.Packet{}, err
			}
			if scratch != nil {
				scratch.b64Buf = decoded
			}
			raw = decoded
		}
		return VpnProto.ParseInflated(raw)
	}

	var chunks [256][]byte
	totalExpected := 0
	seenChunks := 0
	var header VpnProto.Packet
	headerSeen := false

	for _, raw := range rawAnswers {
		if baseEncoded {
			decoded, err := baseCodec.DecodeRawBase64(raw)
			if err != nil {
				return VpnProto.Packet{}, err
			}
			raw = decoded
		}
		if len(raw) == 0 {
			continue
		}

		if raw[0] == 0x00 {
			if len(raw) < 3 {
				return VpnProto.Packet{}, ErrTXTAnswerMalformed
			}
			totalExpected = int(raw[1])
			if totalExpected <= 0 || totalExpected > len(chunks) {
				return VpnProto.Packet{}, ErrTXTAnswerMalformed
			}
			parsed, err := VpnProto.ParseAtOffset(raw, 2)
			if err != nil {
				return VpnProto.Packet{}, err
			}
			header = parsed
			headerSeen = true
			if chunks[0] == nil {
				seenChunks++
			}
			chunks[0] = parsed.Payload
			continue
		}

		chunkID := int(raw[0])
		if chunkID >= len(chunks) {
			return VpnProto.Packet{}, ErrTXTAnswerMalformed
		}
		if chunks[chunkID] == nil {
			seenChunks++
		}
		chunks[chunkID] = raw[1:]
	}

	if !headerSeen || totalExpected <= 0 || seenChunks != totalExpected {
		return VpnProto.Packet{}, ErrTXTAnswerMalformed
	}
	for i := range totalExpected {
		if chunks[i] == nil {
			return VpnProto.Packet{}, ErrTXTAnswerMalformed
		}
	}
	for i := totalExpected; i < len(chunks); i++ {
		if chunks[i] != nil {
			return VpnProto.Packet{}, ErrTXTAnswerMalformed
		}
	}

	payloadLen := 0
	for i := range totalExpected {
		payloadLen += len(chunks[i])
	}

	payload := make([]byte, 0, payloadLen)
	for i := range totalExpected {
		payload = append(payload, chunks[i]...)
	}
	header.Payload = payload
	return VpnProto.InflatePayload(header)
}

func encodeDNSNameStrict(name string) ([]byte, error) {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	if name == "" {
		return []byte{0}, nil
	}
	if len(name) > maxDNSNameLen {
		return nil, ErrInvalidName
	}

	encoded := make([]byte, len(name)+2)
	writeOffset := 0
	labelStart := 0
	for i := 0; i <= len(name); i++ {
		if i < len(name) && name[i] != '.' {
			continue
		}
		labelLen := i - labelStart
		if labelLen == 0 || labelLen > maxDNSLabelLen {
			return nil, ErrInvalidName
		}
		encoded[writeOffset] = byte(labelLen)
		writeOffset++
		writeOffset += copy(encoded[writeOffset:], name[labelStart:i])
		labelStart = i + 1
	}
	encoded[writeOffset] = 0
	writeOffset++
	return encoded[:writeOffset], nil
}

func encodedQNameLen(encodedChars int, domainLen int) int {
	if encodedChars <= 0 {
		return domainLen
	}
	labelSplits := (encodedChars - 1) / maxDNSLabelLen
	return encodedChars + labelSplits + 1 + domainLen
}

var dnsIDCounter atomic.Uint32
var dnsIDInit sync.Once

func nextDNSRequestID() uint16 {
	dnsIDInit.Do(func() {
		var seed [4]byte
		if _, err := rand.Read(seed[:]); err == nil {
			dnsIDCounter.Store(uint32(binary.BigEndian.Uint32(seed[:])))
		}
	})
	return uint16(dnsIDCounter.Add(1))
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
