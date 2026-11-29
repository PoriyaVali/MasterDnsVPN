package udpserver

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// fakeConn is a minimal net.Conn: Read drains a buffer, Write counts bytes.
type fakeConn struct {
	net.Conn
	readData []byte
	written  int
}

func (f *fakeConn) Read(p []byte) (int, error) {
	if len(f.readData) == 0 {
		return 0, io.EOF
	}
	n := copy(p, f.readData)
	f.readData = f.readData[n:]
	return n, nil
}

func (f *fakeConn) Write(p []byte) (int, error) {
	f.written += len(p)
	return len(p), nil
}

func TestCountingConn_MetersPerUser(t *testing.T) {
	r := newUserRegistry([]byte("s"))
	r.add("A")
	acc := r.lookup(DeriveUserToken(r.secret, "A"))

	fc := &fakeConn{readData: []byte("hello-download")} // 14 bytes down
	wrapped := wrapUserCounting(fc, acc)

	buf := make([]byte, 64)
	n, _ := wrapped.Read(buf) // download
	if n != 14 {
		t.Fatalf("read n = %d, want 14", n)
	}
	upPayload := []byte("client-upload") // 13 bytes up
	if _, err := wrapped.Write(upPayload); err != nil {
		t.Fatalf("write: %v", err)
	}

	if got := acc.down.Load(); got != 14 {
		t.Fatalf("download counted = %d, want 14", got)
	}
	if got := acc.up.Load(); got != 13 {
		t.Fatalf("upload counted = %d, want 13", got)
	}

	// The metered bytes surface through Traffic().
	samples := r.sample(false)
	if len(samples) != 1 || samples[0].UUID != "A" || samples[0].Upload != 13 || samples[0].Download != 14 {
		t.Fatalf("Traffic() sample wrong: %+v", samples)
	}
}

func TestWrapUserCounting_NilUserPassesThrough(t *testing.T) {
	fc := &fakeConn{}
	if got := wrapUserCounting(fc, nil); got != net.Conn(fc) {
		t.Fatalf("nil user must return the original conn unwrapped")
	}
}

func TestCountingConnCloseCancelsPacingAndKeepsMeteredBytes(t *testing.T) {
	const size = 8 << 10
	acc := &userAccount{}
	acc.setSpeedLimit(1024)
	bucket := acc.limiter()
	local, peer := net.Pipe()
	defer peer.Close()
	conn := wrapUserCounting(local, acc)
	defer conn.Close()

	type result struct {
		n   int
		err error
	}
	finished := make(chan result, 1)
	go func() {
		n, err := conn.Write(make([]byte, size))
		finished <- result{n: n, err: err}
	}()
	if _, err := io.CopyN(io.Discard, peer, size); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(time.Second); ; {
		bucket.mu.Lock()
		waiting := bucket.tokens < 0
		bucket.mu.Unlock()
		if waiting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("write never began waiting for tokens")
		}
		time.Sleep(time.Millisecond)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-finished:
		if got.n != size || !errors.Is(got.err, net.ErrClosed) {
			t.Fatalf("write after Close = %+v, want %d bytes and net.ErrClosed", got, size)
		}
	case <-time.After(time.Second):
		t.Fatal("Close left the write sleeping in the limiter")
	}
	if got := acc.up.Load(); got != size {
		t.Fatalf("metered upload = %d, want %d", got, size)
	}
}
