//go:build linux && !android && (amd64 || arm64)

package client

import (
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestClientUDPBatchRoundTripIPv4AndDualStack(t *testing.T) {
	testCases := []struct {
		name     string
		listenIP net.IP
		sendNet  string
		targetIP net.IP
	}{
		{name: "IPv4", listenIP: net.IPv4(127, 0, 0, 1), sendNet: "udp4", targetIP: net.IPv4(127, 0, 0, 1)},
		{name: "DualStackIPv4", listenIP: net.IPv6unspecified, sendNet: "udp4", targetIP: net.IPv4(127, 0, 0, 1)},
		{name: "DualStackIPv6", listenIP: net.IPv6unspecified, sendNet: "udp6", targetIP: net.IPv6loopback},
	}

	var pool sync.Pool
	pool.New = func() any {
		b := make([]byte, 2048)
		return &b
	}
	getBuf := func() *[]byte { return pool.Get().(*[]byte) }
	putBuf := func(b *[]byte) {
		if b != nil {
			pool.Put(b)
		}
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			recvConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: tc.listenIP})
			if err != nil {
				t.Skipf("listen %s unavailable: %v", tc.name, err)
			}
			defer recvConn.Close()
			recvPort := recvConn.LocalAddr().(*net.UDPAddr).Port

			sendConn, err := net.ListenUDP(tc.sendNet, &net.UDPAddr{})
			if err != nil {
				t.Skipf("sender %s unavailable: %v", tc.sendNet, err)
			}
			defer sendConn.Close()
			sendAddr := sendConn.LocalAddr().(*net.UDPAddr)

			if tc.name == "DualStackIPv4" {
				if err := recvConn.SetDeadline(time.Now().Add(time.Second)); err != nil {
					t.Fatal(err)
				}
				if _, err := sendConn.WriteToUDP([]byte("probe"), &net.UDPAddr{IP: tc.targetIP, Port: recvPort}); err != nil {
					t.Skipf("dual-stack IPv4 probe send failed: %v", err)
				}
				var pbuf [16]byte
				if _, _, err := recvConn.ReadFromUDP(pbuf[:]); err != nil {
					t.Skipf("dual-stack IPv4 probe recv failed: %v", err)
				}
				_ = recvConn.SetDeadline(time.Time{})
			}

			const count = 10
			var writer udpBatchWriter
			var items [count]udpBatchItem
			targetAddrPort := netip.AddrPortFrom(netip.MustParseAddr(tc.targetIP.String()), uint16(recvPort))
			for i := range count {
				items[i] = udpBatchItem{
					packet: []byte(fmt.Sprintf("cpkt-%02d", i)),
					addr:   targetAddrPort,
				}
			}

			sent, err := writer.writeBatch(sendConn, items[:])
			if err != nil {
				t.Fatalf("writeBatch failed after %d: %v", sent, err)
			}
			if sent != count {
				t.Fatalf("writeBatch sent %d, want %d", sent, count)
			}

			var reader udpBatchReader
			defer reader.release(putBuf)
			var slots [clientUDPReadBatchSize]udpBatchReadSlot
			if err := recvConn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			seen := make(map[string]bool, count)
			for len(seen) < count {
				n, err := reader.readBatch(getBuf, putBuf, recvConn, slots[:])
				if err != nil {
					t.Fatalf("readBatch failed: %v", err)
				}
				for i := range n {
					slot := slots[i]
					if !slot.addr.IsValid() || slot.addr.Port() != uint16(sendAddr.Port) {
						t.Fatalf("unexpected source addr: %v (want port %d)", slot.addr, sendAddr.Port)
					}
					if tc.sendNet == "udp4" && !slot.addr.Addr().Is4() {
						t.Fatalf("expected unmapped IPv4 addr, got %v", slot.addr)
					}
					seen[string((*slot.buf)[:slot.n])] = true
					putBuf(slot.buf)
				}
			}
			for i := range count {
				want := fmt.Sprintf("cpkt-%02d", i)
				if !seen[want] {
					t.Fatalf("missing packet %q", want)
				}
			}
		})
	}
}

func TestClientUDPBatchReaderCleanShutdownOnClose(t *testing.T) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	var pool sync.Pool
	pool.New = func() any {
		b := make([]byte, 2048)
		return &b
	}
	getBuf := func() *[]byte { return pool.Get().(*[]byte) }
	putBuf := func(b *[]byte) {
		if b != nil {
			pool.Put(b)
		}
	}

	var reader udpBatchReader
	var slots [clientUDPReadBatchSize]udpBatchReadSlot
	done := make(chan error, 1)
	go func() {
		defer reader.release(putBuf)
		_, err := reader.readBatch(getBuf, putBuf, conn, slots[:])
		done <- err
	}()

	time.Sleep(25 * time.Millisecond)
	_ = conn.Close()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected error after conn.Close(), got nil")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("readBatch did not unblock promptly after conn.Close()")
	}
}
