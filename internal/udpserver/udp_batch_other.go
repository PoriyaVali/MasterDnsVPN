//go:build !(linux && !android && (amd64 || arm64))

package udpserver

import (
	"context"
	"errors"
	"net"
	"net/netip"
)

const serverUDPWriteBatchSize = 16

var errBatchUnsupported = errors.New("udp batch syscalls unsupported")

type udpBatchItem struct {
	packet []byte
	addr   netip.AddrPort
}

type udpBatchWriter struct{}

func (w *udpBatchWriter) writeBatch(_ *net.UDPConn, _ []udpBatchItem) (int, error) {
	return 0, errBatchUnsupported
}

func (s *Server) readLoopBatch(_ context.Context, _ *net.UDPConn, _ chan<- *request, _ int) (bool, error) {
	return false, nil
}
