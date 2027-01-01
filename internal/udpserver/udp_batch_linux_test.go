//go:build linux && !android && (amd64 || arm64)

package udpserver

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"masterdnsvpn-go/internal/config"
	"masterdnsvpn-go/internal/logger"
)

func TestUDPBatchRoundTripIPv4AndDualStack(t *testing.T) {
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

			s := New(config.ServerConfig{SocketBufferSize: 64 * 1024}, logger.New("BatchTest", "ERROR"), nil)
			const count = 10
			var writer udpBatchWriter
			var items [count]udpBatchItem
			targetAddrPort := netip.AddrPortFrom(netip.MustParseAddr(tc.targetIP.String()), uint16(recvPort))
			for i := range count {
				items[i] = udpBatchItem{
					packet: []byte(fmt.Sprintf("pkt-%02d", i)),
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
			defer reader.release(s)
			var out [serverUDPReadBatchSize]*request
			if err := recvConn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			seen := make(map[string]bool, count)
			for len(seen) < count {
				n, err := reader.readBatch(s, recvConn, out[:])
				if err != nil {
					t.Fatalf("readBatch failed: %v", err)
				}
				for i := range n {
					req := out[i]
					if !req.addr.IsValid() || req.addr.Port() != uint16(sendAddr.Port) {
						t.Fatalf("unexpected source addr: %v (want port %d)", req.addr, sendAddr.Port)
					}
					if tc.sendNet == "udp4" && !req.addr.Addr().Is4() {
						t.Fatalf("expected unmapped IPv4 addr, got %v", req.addr)
					}
					seen[string(req.buf[:req.size])] = true
					s.putRequest(req)
				}
			}
			for i := range count {
				want := fmt.Sprintf("pkt-%02d", i)
				if !seen[want] {
					t.Fatalf("missing packet %q", want)
				}
			}
			_ = bytes.Equal(nil, nil)
		})
	}
}

func TestUDPBatchReaderCleanShutdownOnClose(t *testing.T) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	s := New(config.ServerConfig{SocketBufferSize: 64 * 1024}, logger.New("BatchCloseTest", "ERROR"), nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	reqCh := make(chan *request, 16)
	done := make(chan error, 1)
	go func() {
		handled, err := s.readLoopBatch(ctx, conn, reqCh, 1)
		if !handled {
			done <- errors.New("expected readLoopBatch to be handled on linux amd64/arm64")
			return
		}
		done <- err
	}()

	time.Sleep(25 * time.Millisecond)
	cancel()
	_ = conn.Close()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("readLoopBatch returned unexpected error on close: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("readLoopBatch did not exit promptly after conn.Close()")
	}
}
