package vpnproto

const (
	compactFlagFragment    uint8 = 1 << 6
	compactFlagCompression uint8 = 1 << 7
	compactTypeMask        uint8 = 0x3F
)

// CanEncodeCompact reports whether packetType fits in the 6-bit compact frame
// type field used inside authenticated V2 AEAD envelopes and bundles.
func CanEncodeCompact(packetType uint8) bool {
	return packetType <= compactTypeMask && packetFlags[packetType]&packetFlagValid != 0
}

// CompactHeaderSize returns the compact header length (excluding any leading
// 0x00 downstream marker byte) for opts.
func CompactHeaderSize(opts BuildOptions) int {
	flags := packetFlags[opts.PacketType]
	size := 1 // type + flags
	if flags&packetFlagStream != 0 {
		size += 2
	}
	if flags&packetFlagSequence != 0 {
		size += 2
	}
	if flags&packetFlagFragment != 0 && (opts.FragmentID != 0 || opts.TotalFragments != 0) {
		size += 2
	}
	if flags&packetFlagCompression != 0 && opts.CompressionType != 0 {
		size++
	}
	return size
}

// BuildCompactInto encodes opts into a compact inner frame for V2 AEAD use.
// SessionID, SessionCookie, and header check are omitted because the outer
// AEAD envelope already authenticates the session. When prefixZero is true
// (downstream V2), byte 0 is 0x00 to distinguish compact frames from standard
// frames (whose SessionID is always >= 1).
func BuildCompactInto(dst []byte, opts BuildOptions, prefixZero bool) ([]byte, error) {
	if !CanEncodeCompact(opts.PacketType) {
		return nil, ErrInvalidPacketType
	}
	flags := packetFlags[opts.PacketType]
	typeByte := opts.PacketType
	emitFrag := flags&packetFlagFragment != 0 && (opts.FragmentID != 0 || opts.TotalFragments != 0)
	emitComp := flags&packetFlagCompression != 0 && opts.CompressionType != 0
	if emitFrag {
		typeByte |= compactFlagFragment
	}
	if emitComp {
		typeByte |= compactFlagCompression
	}

	prefix := 0
	if prefixZero {
		prefix = 1
	}
	headerLen := prefix + CompactHeaderSize(opts)
	totalLen := headerLen + len(opts.Payload)

	var raw []byte
	if cap(dst) >= totalLen {
		raw = dst[:totalLen]
	} else {
		raw = make([]byte, totalLen)
	}
	offset := 0
	if prefixZero {
		raw[0] = 0x00
		offset = 1
	}
	raw[offset] = typeByte
	offset++

	if flags&packetFlagStream != 0 {
		raw[offset] = byte(opts.StreamID >> 8)
		raw[offset+1] = byte(opts.StreamID)
		offset += 2
	}
	if flags&packetFlagSequence != 0 {
		raw[offset] = byte(opts.SequenceNum >> 8)
		raw[offset+1] = byte(opts.SequenceNum)
		offset += 2
	}
	if emitFrag {
		raw[offset] = opts.FragmentID
		raw[offset+1] = opts.TotalFragments
		offset += 2
	}
	if emitComp {
		raw[offset] = opts.CompressionType
		offset++
	}
	copy(raw[offset:], opts.Payload)
	return raw, nil
}

// BuildCompactAutoInto applies compression (matching BuildRawAutoInto) and
// encodes the resulting frame in compact format.
func BuildCompactAutoInto(dst []byte, opts BuildOptions, minSize int, prefixZero bool) ([]byte, error) {
	payload, compressionType := PreparePayload(opts.PacketType, opts.Payload, opts.CompressionType, minSize)
	opts.Payload = payload
	opts.CompressionType = compressionType
	return BuildCompactInto(dst, opts, prefixZero)
}

// ParseCompact decodes a compact inner frame (without any leading 0x00 marker)
// and restores sessionID and sessionCookie from the authenticated outer context.
func ParseCompact(sessionID uint8, sessionCookie uint8, data []byte) (Packet, error) {
	if len(data) < 1 {
		return Packet{}, ErrPacketTooShort
	}
	typeByte := data[0]
	packetType := typeByte & compactTypeMask
	flags := packetFlags[packetType]
	if flags&packetFlagValid == 0 {
		return Packet{}, ErrInvalidPacketType
	}
	hasFrag := typeByte&compactFlagFragment != 0
	hasComp := typeByte&compactFlagCompression != 0
	if (hasFrag && flags&packetFlagFragment == 0) || (hasComp && flags&packetFlagCompression == 0) {
		return Packet{}, ErrInvalidPacketType
	}

	minLen := 1
	if flags&packetFlagStream != 0 {
		minLen += 2
	}
	if flags&packetFlagSequence != 0 {
		minLen += 2
	}
	if hasFrag {
		minLen += 2
	}
	if hasComp {
		minLen++
	}
	if len(data) < minLen {
		return Packet{}, ErrPacketTooShort
	}

	pkt := Packet{
		SessionID:     sessionID,
		PacketType:    packetType,
		SessionCookie: sessionCookie,
	}
	offset := 1
	if flags&packetFlagStream != 0 {
		pkt.HasStreamID = true
		pkt.StreamID = uint16(data[offset])<<8 | uint16(data[offset+1])
		offset += 2
	}
	if flags&packetFlagSequence != 0 {
		pkt.HasSequenceNum = true
		pkt.SequenceNum = uint16(data[offset])<<8 | uint16(data[offset+1])
		offset += 2
	}
	if hasFrag {
		pkt.HasFragmentInfo = true
		pkt.FragmentID = data[offset]
		pkt.TotalFragments = data[offset+1]
		offset += 2
	}
	if hasComp {
		pkt.HasCompressionType = true
		pkt.CompressionType = data[offset]
		offset++
	}
	pkt.HeaderLength = offset
	pkt.Payload = data[offset:]
	return pkt, nil
}

// ParseCompactInflated parses a compact inner frame and inflates its payload
// if compressed.
func ParseCompactInflated(sessionID uint8, sessionCookie uint8, data []byte) (Packet, error) {
	pkt, err := ParseCompact(sessionID, sessionCookie, data)
	if err != nil {
		return Packet{}, err
	}
	return InflatePayload(pkt)
}
