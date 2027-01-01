package sessioncrypto

import (
	"bytes"
	"crypto/rand"
	"net/netip"
	"testing"

	"golang.org/x/crypto/chacha20"
)

var (
	secret = []byte("node-secret-from-the-panel")
	sig    = []byte{0, 0x11, 0, 120, 1, 244, 9, 8, 7, 6}
)

func pair(t *testing.T, uuid string, device [DeviceLen]byte) (*Keys, *Keys) {
	t.Helper()
	client, err := DeriveKeys(DeriveUserKey(secret, uuid), sig, device)
	if err != nil {
		t.Fatal(err)
	}
	server, err := DeriveKeys(DeriveUserKey(secret, uuid), sig, device)
	if err != nil {
		t.Fatal(err)
	}
	return client, server
}

func TestRoundTripBothDirections(t *testing.T) {
	mask := DeriveMaskKey(secret)
	client, server := pair(t, "alice", DeviceHash("phone-1"))
	frame := []byte{7, 3, 0, 1, 0, 9, 0x42, 0x99, 'h', 'e', 'l', 'l', 'o'}

	up, err := client.SealUp(&mask, 7, frame)
	if err != nil {
		t.Fatal(err)
	}
	if len(up) != len(frame)+UpOverhead {
		t.Fatalf("upstream overhead %d, want %d", len(up)-len(frame), UpOverhead)
	}
	sid, ok := PeekRoute(&mask, up)
	if !ok || sid != 7 {
		t.Fatalf("route: sid=%d ok=%v", sid, ok)
	}
	got, ok := server.OpenUp(up)
	if !ok || !bytes.Equal(got, frame) {
		t.Fatal("upstream did not round-trip")
	}

	down, err := server.SealDown(frame)
	if err != nil {
		t.Fatal(err)
	}
	if len(down) != len(frame)+DownOverhead {
		t.Fatalf("downstream overhead %d, want %d", len(down)-len(frame), DownOverhead)
	}
	if bytes.Contains(down, []byte("hello")) || bytes.Contains(up, []byte("hello")) {
		t.Fatal("plaintext visible on the wire")
	}
	got, ok = client.OpenDown(down)
	if !ok || !bytes.Equal(got, frame) {
		t.Fatal("downstream did not round-trip")
	}
}

// The property the whole design is for: another subscriber - who holds the
// node secret and the transport key, but not this user's UUID - can neither
// read nor forge this session's traffic.
func TestAnotherSubscriberCannotReadOrForge(t *testing.T) {
	mask := DeriveMaskKey(secret)
	victim, server := pair(t, "victim-uuid", DeviceHash("a"))
	attacker, _ := pair(t, "attacker-uuid", DeviceHash("a"))

	down, _ := server.SealDown([]byte("victim's downstream"))
	if _, ok := attacker.OpenDown(down); ok {
		t.Fatal("another user's key opened the victim's downstream")
	}
	forged, _ := attacker.SealUp(&mask, 7, []byte{7, 1, 0, 0})
	if _, ok := server.OpenUp(forged); ok {
		t.Fatal("a frame sealed with another user's key was accepted")
	}
	_ = victim
}

func TestTamperingIsDetected(t *testing.T) {
	mask := DeriveMaskKey(secret)
	client, server := pair(t, "alice", [DeviceLen]byte{})
	up, _ := client.SealUp(&mask, 3, []byte{3, 1, 5, 6, 7, 8})
	for i := range up {
		b := append([]byte(nil), up...)
		b[i] ^= 0x01
		if _, ok := server.OpenUp(b); ok {
			t.Fatalf("flipping byte %d went unnoticed", i)
		}
	}
	down, _ := server.SealDown([]byte{3, 1, 5, 6, 7, 8})
	for i := range down {
		b := append([]byte(nil), down...)
		b[i] ^= 0x80
		if _, ok := client.OpenDown(b); ok {
			t.Fatalf("flipping downstream byte %d went unnoticed", i)
		}
	}
}

func TestKeysAreBoundToSignatureAndDevice(t *testing.T) {
	k := DeriveUserKey(secret, "alice")
	a, _ := DeriveKeys(k, sig, DeviceHash("phone"))
	otherSig := append([]byte(nil), sig...)
	otherSig[9] ^= 1
	b, _ := DeriveKeys(k, otherSig, DeviceHash("phone"))
	c, _ := DeriveKeys(k, sig, DeviceHash("laptop"))
	down, _ := a.SealDown([]byte("x"))
	if _, ok := b.OpenDown(down); ok {
		t.Fatal("a different session signature derived the same keys")
	}
	if _, ok := c.OpenDown(down); ok {
		t.Fatal("a different device derived the same keys")
	}
}

func TestV1BytesAreNotMistakenForV2(t *testing.T) {
	mask := DeriveMaskKey(secret)
	_, server := pair(t, "alice", [DeviceLen]byte{})
	hits := 0
	for i := 0; i < 4096; i++ {
		b := make([]byte, 40)
		for j := range b {
			b[j] = byte(i*31 + j*7)
		}
		if _, ok := PeekRoute(&mask, b); ok {
			hits++
			if _, opened := server.OpenUp(b); opened {
				t.Fatal("random bytes opened as a v2 frame")
			}
		}
	}
	// About 1 in 256 random frames show the marker; all of them must then fail
	// to open, which is what sends them down the v1 path.
	if hits > 64 {
		t.Fatalf("marker matched %d/4096 random frames", hits)
	}
}

func TestInitProof(t *testing.T) {
	k := DeriveUserKey(secret, "alice")
	dev := DeviceHash("phone")
	proof := InitProof(k, sig, Version, dev)
	if !VerifyInitProof(k, sig, Version, dev, proof[:]) {
		t.Fatal("valid proof rejected")
	}
	if VerifyInitProof(DeriveUserKey(secret, "mallory"), sig, Version, dev, proof[:]) {
		t.Fatal("proof accepted under another user's key")
	}
	if VerifyInitProof(k, sig, Version, DeviceHash("other"), proof[:]) {
		t.Fatal("proof accepted for another device")
	}
}

func TestDeviceAddr(t *testing.T) {
	if DeviceAddr([DeviceLen]byte{}) != "" {
		t.Fatal("no device must map to no address")
	}
	a := DeviceAddr(DeviceHash("phone"))
	addr, err := netip.ParseAddr(a)
	if err != nil || !addr.Is6() || !addr.IsPrivate() {
		t.Fatalf("device address %q is not a unique-local IPv6", a)
	}
	if a != DeviceAddr(DeviceHash("phone")) || a == DeviceAddr(DeviceHash("laptop")) {
		t.Fatal("device address is not a stable function of the device")
	}
	if DeviceHash("") != ([DeviceLen]byte{}) {
		t.Fatal("empty device id must hash to no device")
	}
}

func TestSealUpToAndOpenDownToReuseScratch(t *testing.T) {
	mask := DeriveMaskKey(secret)
	client, server := pair(t, "alice", DeviceHash("phone-1"))
	frame := []byte{7, 3, 0, 1, 0, 9, 0x42, 0x99, 'h', 'e', 'l', 'l', 'o'}

	upDst := make([]byte, 0, 256)
	up, err := client.SealUpTo(upDst, &mask, 7, frame)
	if err != nil {
		t.Fatal(err)
	}
	if cap(up) != cap(upDst) {
		t.Fatalf("SealUpTo allocated instead of reusing dst: got cap %d want %d", cap(up), cap(upDst))
	}
	got, ok := server.OpenUp(up)
	if !ok || !bytes.Equal(got, frame) {
		t.Fatal("SealUpTo output did not open cleanly")
	}

	// Undersized dst still works by allocating.
	upSmall, err := client.SealUpTo(make([]byte, 0, 4), &mask, 7, frame)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := server.OpenUp(upSmall); !ok || !bytes.Equal(got, frame) {
		t.Fatal("SealUpTo with small dst did not open cleanly")
	}

	down, err := server.SealDown(frame)
	if err != nil {
		t.Fatal(err)
	}
	plainDst := make([]byte, 0, 256)
	plain, ok := client.OpenDownTo(plainDst, down)
	if !ok || !bytes.Equal(plain, frame) {
		t.Fatal("OpenDownTo failed on valid frame")
	}
	if cap(plain) != cap(plainDst) {
		t.Fatalf("OpenDownTo allocated instead of reusing dst: got cap %d want %d", cap(plain), cap(plainDst))
	}

	tampered := append([]byte(nil), down...)
	tampered[len(tampered)-1] ^= 0x01
	if _, ok := client.OpenDownTo(plainDst, tampered); ok {
		t.Fatal("OpenDownTo accepted tampered frame")
	}
	if _, ok := client.OpenDownTo(plainDst, down[:DownOverhead-1]); ok {
		t.Fatal("OpenDownTo accepted undersized frame")
	}
	if allocs := testing.AllocsPerRun(100, func() {
		out, ok := client.OpenDownTo(plainDst, down)
		if !ok || len(out) != len(frame) {
			t.Fatal("OpenDownTo failed inside alloc test")
		}
	}); allocs != 0 {
		t.Fatalf("OpenDownTo allocated %.2f times per run, want 0", allocs)
	}
}

func TestRouteMaskMatchesChaCha20Reference(t *testing.T) {
	var mask MaskKey
	var r [upRandLen]byte
	var nonce [chacha20.NonceSize]byte
	for i := range 1000 {
		_, _ = rand.Read(mask[:])
		_, _ = rand.Read(r[:])
		got, err := routeMask(&mask, r[:])
		if err != nil {
			t.Fatalf("iter %d: routeMask error: %v", i, err)
		}
		copy(nonce[4:], r[:])
		stream, err := chacha20.NewUnauthenticatedCipher(mask[:], nonce[:])
		if err != nil {
			t.Fatalf("iter %d: reference chacha20 error: %v", i, err)
		}
		var want [upRouteLen]byte
		stream.XORKeyStream(want[:], want[:])
		if got != want {
			t.Fatalf("iter %d: routeMask mismatch: got=%x want=%x", i, got, want)
		}
	}
}

func TestOpenUpToReusesBuffer(t *testing.T) {
	mask := DeriveMaskKey(secret)
	client, server := pair(t, "alice", DeviceHash("phone-1"))
	frame := []byte{7, 3, 0, 1, 0, 9, 0x42, 0x99, 'h', 'e', 'l', 'l', 'o'}
	up, err := client.SealUp(&mask, 7, frame)
	if err != nil {
		t.Fatal(err)
	}
	dst := make([]byte, 0, 256)
	got, ok := server.OpenUpTo(dst, up)
	if !ok || !bytes.Equal(got, frame) {
		t.Fatal("OpenUpTo failed on valid frame")
	}
	if cap(got) != cap(dst) {
		t.Fatalf("OpenUpTo allocated instead of reusing dst: got cap %d want %d", cap(got), cap(dst))
	}
	tampered := append([]byte(nil), up...)
	tampered[len(tampered)-1] ^= 1
	if _, ok := server.OpenUpTo(dst, tampered); ok {
		t.Fatal("OpenUpTo accepted tampered frame")
	}
	if allocs := testing.AllocsPerRun(100, func() {
		out, ok := server.OpenUpTo(dst, up)
		if !ok || len(out) != len(frame) {
			t.Fatal("OpenUpTo failed inside alloc test")
		}
	}); allocs != 0 {
		t.Fatalf("OpenUpTo allocated %.2f times per run, want 0", allocs)
	}
}

func BenchmarkPeekRoute(b *testing.B) {
	mask := DeriveMaskKey(secret)
	client, _ := pair(&testing.T{}, "alice", DeviceHash("phone-1"))
	up, err := client.SealUp(&mask, 7, []byte{7, 3, 0, 1, 0, 9, 0x42, 0x99})
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		sid, ok := PeekRoute(&mask, up)
		if !ok || sid != 7 {
			b.Fatal("unexpected PeekRoute result")
		}
	}
}

func BenchmarkOpenUpTo(b *testing.B) {
	mask := DeriveMaskKey(secret)
	client, server := pair(&testing.T{}, "alice", DeviceHash("phone-1"))
	frame := bytes.Repeat([]byte("x"), 140)
	up, err := client.SealUp(&mask, 7, frame)
	if err != nil {
		b.Fatal(err)
	}
	dst := make([]byte, 0, 256)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		out, ok := server.OpenUpTo(dst, up)
		if !ok || len(out) != len(frame) {
			b.Fatal("OpenUpTo failed")
		}
	}
}

func TestCompactRouteRoundTripAndTamper(t *testing.T) {
	mask := DeriveMaskKey(secret)
	client, server := pair(t, "alice", DeviceHash("phone-1"))
	// 1-byte compact frame (e.g. PACKET_PING)
	frame := []byte{0x07}
	dst := make([]byte, 0, 128)
	up, err := client.SealUpCompactTo(dst, &mask, 11, frame)
	if err != nil {
		t.Fatal(err)
	}
	if cap(up) != cap(dst) {
		t.Fatalf("SealUpCompactTo allocated: cap=%d want %d", cap(up), cap(dst))
	}
	// Legacy PeekRoute must NOT match compact route marker.
	if _, ok := PeekRoute(&mask, up); ok {
		t.Fatal("PeekRoute unexpectedly matched compact route marker")
	}
	sid, compact, ok := PeekRouteMode(&mask, up)
	if !ok || !compact || sid != 11 {
		t.Fatalf("PeekRouteMode got sid=%d compact=%v ok=%v", sid, compact, ok)
	}
	plainDst := make([]byte, 0, 128)
	got, ok := server.OpenUpTo(plainDst, up)
	if !ok || !bytes.Equal(got, frame) {
		t.Fatalf("OpenUpTo failed on compact frame: ok=%v got=%x", ok, got)
	}
	// Tampering with route marker byte must fail AEAD authentication.
	tampered := bytes.Clone(up)
	tampered[upRandLen+1] ^= 0xFF
	if _, ok := server.OpenUpTo(plainDst, tampered); ok {
		t.Fatal("OpenUpTo accepted tampered route marker")
	}
	if allocs := testing.AllocsPerRun(100, func() {
		id, c, ok := PeekRouteMode(&mask, up)
		if !ok || !c || id != 11 {
			t.Fatal("unexpected PeekRouteMode result")
		}
	}); allocs != 0 {
		t.Fatalf("PeekRouteMode allocs=%v want 0", allocs)
	}
}
