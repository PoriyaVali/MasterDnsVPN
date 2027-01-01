package vpnproto

// AppendSACKBitmap appends bitmap in little-endian order trimmed to its highest
// non-zero byte (0 bytes when bitmap is zero).
func AppendSACKBitmap(dst []byte, bitmap uint64) []byte {
	for bitmap != 0 {
		dst = append(dst, byte(bitmap))
		bitmap >>= 8
	}
	return dst
}

// EncodeSACKBitmap returns nil when bitmap is zero, otherwise a 1..8 byte
// little-endian encoding trimmed to the highest non-zero byte.
func EncodeSACKBitmap(bitmap uint64) []byte {
	if bitmap == 0 {
		return nil
	}
	var buf [8]byte
	n := 0
	for bitmap != 0 {
		buf[n] = byte(bitmap)
		bitmap >>= 8
		n++
	}
	out := make([]byte, n)
	copy(out, buf[:n])
	return out
}

// DecodeSACKBitmap reads up to 8 little-endian bytes from payload into a
// 64-bit selective ACK bitmap.
func DecodeSACKBitmap(payload []byte) uint64 {
	var bitmap uint64
	limit := len(payload)
	if limit > 8 {
		limit = 8
	}
	for i := 0; i < limit; i++ {
		bitmap |= uint64(payload[i]) << uint(i*8)
	}
	return bitmap
}
