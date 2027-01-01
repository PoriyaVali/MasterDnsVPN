//go:build !(linux && !android && (amd64 || arm64))

package client

import (
	"errors"
	"net"
	"net/netip"
)

const (
	clientUDPReadBatchSize  = 16
	clientUDPWriteBatchSize = 16
)

var errBatchUnsupported = errors.New("udp batch syscalls unsupported")

type udpBatchItem struct {
	packet []byte
	addr   netip.AddrPort
}

type udpBatchReadSlot struct {
	buf  *[]byte
	n    int
	addr netip.AddrPort
}

type udpBatchReader struct{}

func (r *udpBatchReader) readBatch(_ func() *[]byte, _ func(*[]byte), _ *net.UDPConn, _ []udpBatchReadSlot) (int, error) {
	return 0, errBatchUnsupported
}

func (r *udpBatchReader) release(_ func(*[]byte)) {}

type udpBatchWriter struct{}

func (w *udpBatchWriter) writeBatch(_ *net.UDPConn, _ []udpBatchItem) (int, error) {
	return 0, errBatchUnsupported
}
