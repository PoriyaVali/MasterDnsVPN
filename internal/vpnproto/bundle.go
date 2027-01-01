package vpnproto

import (
	"errors"

	Enums "masterdnsvpn-go/internal/enums"
)

const MaxBundledFrames = 32

var (
	ErrInvalidBundleFrame = errors.New("invalid bundled vpn frame")
	ErrBundleTooMany      = errors.New("too many bundled vpn frames")
)

// BundledSubFrameSize returns the encoded compact sub-frame size for opts,
// excluding the 2-byte big-endian length prefix.
func BundledSubFrameSize(opts BuildOptions) int {
	if !CanEncodeCompact(opts.PacketType) {
		return 0
	}
	return CompactHeaderSize(opts) + len(opts.Payload)
}

func isBundleDisallowedPacketType(packetType uint8) bool {
	switch packetType {
	case Enums.PACKET_BUNDLED_FRAMES,
		Enums.PACKET_SESSION_INIT,
		Enums.PACKET_MTU_UP_REQ,
		Enums.PACKET_MTU_DOWN_REQ:
		return true
	default:
		return false
	}
}

// AppendBundledSubFrame appends [len uint16 BE][compact sub-frame] to dst.
func AppendBundledSubFrame(dst []byte, opts BuildOptions) ([]byte, error) {
	if isBundleDisallowedPacketType(opts.PacketType) || !CanEncodeCompact(opts.PacketType) {
		return dst, ErrInvalidBundleFrame
	}
	subLen := BundledSubFrameSize(opts)
	if subLen <= 0 || subLen > 0xFFFF {
		return dst, ErrInvalidBundleFrame
	}
	start := len(dst)
	needed := start + 2 + subLen
	if cap(dst) >= needed {
		dst = dst[:needed]
	} else {
		grown := make([]byte, needed, maxInt(needed, cap(dst)*2))
		copy(grown, dst)
		dst = grown
	}
	dst[start] = byte(subLen >> 8)
	dst[start+1] = byte(subLen)
	sub, err := BuildCompactInto(dst[start+2:start+2], opts, false)
	if err != nil {
		return dst[:start], err
	}
	if len(sub) != subLen {
		return dst[:start], ErrInvalidBundleFrame
	}
	return dst, nil
}

// ForEachBundledSubFrame decodes each length-prefixed compact sub-frame inside
// outer and passes it to yield. Nested bundles and pre-session requests are rejected.
func ForEachBundledSubFrame(outer Packet, yield func(Packet) bool) error {
	if yield == nil {
		return nil
	}
	payload := outer.Payload
	if len(payload) == 0 {
		return ErrInvalidBundleFrame
	}
	offset := 0
	count := 0
	for offset < len(payload) {
		if offset+2 > len(payload) {
			return ErrInvalidBundleFrame
		}
		subLen := int(payload[offset])<<8 | int(payload[offset+1])
		offset += 2
		if subLen <= 0 || offset+subLen > len(payload) {
			return ErrInvalidBundleFrame
		}
		count++
		if count > MaxBundledFrames {
			return ErrBundleTooMany
		}
		sub, err := ParseCompactInflated(outer.SessionID, outer.SessionCookie, payload[offset:offset+subLen])
		if err != nil {
			return err
		}
		if isBundleDisallowedPacketType(sub.PacketType) {
			return ErrInvalidBundleFrame
		}
		offset += subLen
		if !yield(sub) {
			break
		}
	}
	return nil
}
