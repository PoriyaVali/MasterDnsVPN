//go:build linux && !android && (amd64 || arm64)

package udpserver

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	serverUDPReadBatchSize  = 32
	serverUDPWriteBatchSize = 16
)

var errBatchUnsupported = errors.New("udp batch syscalls unsupported")

// mmsghdr matches Linux's 64-bit struct mmsghdr layout (amd64 and arm64).
type mmsghdr struct {
	hdr unix.Msghdr
	len uint32
	_   uint32
}

type udpBatchItem struct {
	packet []byte
	addr   netip.AddrPort
}

func ntohs(v uint16) uint16 {
	return (v >> 8) | (v << 8)
}

func htons(v uint16) uint16 {
	return (v >> 8) | (v << 8)
}

func sockaddrToAddrPort(buf []byte, namelen uint32) netip.AddrPort {
	if namelen < 2 || len(buf) < 2 {
		return netip.AddrPort{}
	}
	family := *(*uint16)(unsafe.Pointer(&buf[0]))
	switch family {
	case unix.AF_INET:
		if namelen < unix.SizeofSockaddrInet4 || len(buf) < unix.SizeofSockaddrInet4 {
			return netip.AddrPort{}
		}
		sa := (*unix.RawSockaddrInet4)(unsafe.Pointer(&buf[0]))
		return netip.AddrPortFrom(netip.AddrFrom4(sa.Addr), ntohs(sa.Port))
	case unix.AF_INET6:
		if namelen < unix.SizeofSockaddrInet6 || len(buf) < unix.SizeofSockaddrInet6 {
			return netip.AddrPort{}
		}
		sa := (*unix.RawSockaddrInet6)(unsafe.Pointer(&buf[0]))
		return netip.AddrPortFrom(netip.AddrFrom16(sa.Addr).Unmap(), ntohs(sa.Port))
	default:
		return netip.AddrPort{}
	}
}

func addrPortToSockaddr(buf *[unix.SizeofSockaddrAny]byte, addr netip.AddrPort, socketIPv6 bool) (uint32, bool) {
	if !addr.IsValid() {
		return 0, false
	}
	ip := addr.Addr()
	if ip.Zone() != "" {
		return 0, false
	}
	if socketIPv6 {
		sa := (*unix.RawSockaddrInet6)(unsafe.Pointer(&buf[0]))
		*sa = unix.RawSockaddrInet6{
			Family: unix.AF_INET6,
			Port:   htons(addr.Port()),
			Addr:   ip.As16(),
		}
		return unix.SizeofSockaddrInet6, true
	}
	if !ip.Is4() && !ip.Is4In6() {
		return 0, false
	}
	sa := (*unix.RawSockaddrInet4)(unsafe.Pointer(&buf[0]))
	*sa = unix.RawSockaddrInet4{
		Family: unix.AF_INET,
		Port:   htons(addr.Port()),
		Addr:   ip.As4(),
	}
	return unix.SizeofSockaddrInet4, true
}

func detectSocketIPv6(rawConn syscall.RawConn) (bool, error) {
	var isV6 bool
	var sockErr error
	err := rawConn.Control(func(fd uintptr) {
		sa, err := unix.Getsockname(int(fd))
		if err != nil {
			sockErr = err
			return
		}
		_, isV6 = sa.(*unix.SockaddrInet6)
	})
	if err != nil {
		return false, err
	}
	if sockErr != nil {
		return false, sockErr
	}
	return isV6, nil
}

type udpBatchReader struct {
	conn     *net.UDPConn
	rawConn  syscall.RawConn
	disabled bool
	reqs     [serverUDPReadBatchSize]*request
	msgs     [serverUDPReadBatchSize]mmsghdr
	iovs     [serverUDPReadBatchSize]unix.Iovec
	addrs    [serverUDPReadBatchSize][unix.SizeofSockaddrAny]byte
}

func (r *udpBatchReader) bind(conn *net.UDPConn) error {
	if r.conn == conn && r.rawConn != nil {
		return nil
	}
	if conn == nil {
		return errBatchUnsupported
	}
	rc, err := conn.SyscallConn()
	if err != nil {
		r.disabled = true
		return errBatchUnsupported
	}
	r.conn = conn
	r.rawConn = rc
	return nil
}

func (r *udpBatchReader) readBatch(s *Server, conn *net.UDPConn, out []*request) (int, error) {
	if r.disabled {
		return 0, errBatchUnsupported
	}
	if err := r.bind(conn); err != nil {
		return 0, err
	}
	limit := min(len(out), serverUDPReadBatchSize)
	if limit <= 0 {
		return 0, nil
	}

	for i := range limit {
		if r.reqs[i] == nil {
			r.reqs[i] = s.getRequest()
		}
		buf := r.reqs[i].buf
		r.iovs[i].Base = &buf[0]
		r.iovs[i].Len = uint64(len(buf))
		r.msgs[i] = mmsghdr{
			hdr: unix.Msghdr{
				Name:    &r.addrs[i][0],
				Namelen: unix.SizeofSockaddrAny,
				Iov:     &r.iovs[i],
				Iovlen:  1,
			},
		}
	}

	var recvd int
	var sysErr syscall.Errno
	err := r.rawConn.Read(func(fd uintptr) bool {
		for {
			n, _, errno := unix.Syscall6(
				unix.SYS_RECVMMSG,
				fd,
				uintptr(unsafe.Pointer(&r.msgs[0])),
				uintptr(limit),
				unix.MSG_DONTWAIT,
				0,
				0,
			)
			if errno == unix.EINTR {
				continue
			}
			if errno == unix.EAGAIN || errno == unix.EWOULDBLOCK {
				return false
			}
			if errno != 0 {
				sysErr = errno
				return true
			}
			recvd = int(n)
			return true
		}
	})
	runtime.KeepAlive(r)
	if err != nil {
		return 0, err
	}
	if sysErr == unix.ENOSYS || sysErr == unix.EPERM {
		r.disabled = true
		return 0, errBatchUnsupported
	}
	if sysErr != 0 {
		return 0, sysErr
	}

	count := 0
	for i := range recvd {
		req := r.reqs[i]
		r.reqs[i] = nil
		r.iovs[i].Base = nil
		r.iovs[i].Len = 0
		if req == nil {
			continue
		}
		addr := sockaddrToAddrPort(r.addrs[i][:], r.msgs[i].hdr.Namelen)
		if !addr.IsValid() {
			s.putRequest(req)
			continue
		}
		req.size = int(r.msgs[i].len)
		req.addr = addr
		req.conn = conn
		out[count] = req
		count++
	}
	return count, nil
}

func (r *udpBatchReader) release(s *Server) {
	for i := range r.reqs {
		if r.reqs[i] != nil {
			s.putRequest(r.reqs[i])
			r.reqs[i] = nil
		}
		r.iovs[i].Base = nil
		r.iovs[i].Len = 0
	}
}

type udpBatchWriter struct {
	conn     *net.UDPConn
	rawConn  syscall.RawConn
	isIPv6   bool
	disabled bool
	msgs     [serverUDPWriteBatchSize]mmsghdr
	iovs     [serverUDPWriteBatchSize]unix.Iovec
	addrs    [serverUDPWriteBatchSize][unix.SizeofSockaddrAny]byte
}

func (w *udpBatchWriter) bind(conn *net.UDPConn) error {
	if w.conn == conn && w.rawConn != nil {
		return nil
	}
	if conn == nil {
		return errBatchUnsupported
	}
	rc, err := conn.SyscallConn()
	if err != nil {
		w.disabled = true
		return errBatchUnsupported
	}
	isV6, err := detectSocketIPv6(rc)
	if err != nil {
		w.disabled = true
		return errBatchUnsupported
	}
	w.conn = conn
	w.rawConn = rc
	w.isIPv6 = isV6
	return nil
}

func (w *udpBatchWriter) writeBatch(conn *net.UDPConn, items []udpBatchItem) (int, error) {
	if w.disabled || len(items) == 0 {
		return 0, errBatchUnsupported
	}
	if err := w.bind(conn); err != nil {
		return 0, err
	}

	sentTotal := 0
	for sentTotal < len(items) {
		remaining := items[sentTotal:]
		chunkLen := min(len(remaining), serverUDPWriteBatchSize)
		prepared := 0
		for i := range chunkLen {
			item := remaining[i]
			if len(item.packet) == 0 || !item.addr.IsValid() {
				break
			}
			namelen, ok := addrPortToSockaddr(&w.addrs[i], item.addr, w.isIPv6)
			if !ok {
				break
			}
			w.iovs[i].Base = &item.packet[0]
			w.iovs[i].Len = uint64(len(item.packet))
			w.msgs[i] = mmsghdr{
				hdr: unix.Msghdr{
					Name:    &w.addrs[i][0],
					Namelen: namelen,
					Iov:     &w.iovs[i],
					Iovlen:  1,
				},
			}
			prepared++
		}
		if prepared == 0 {
			return sentTotal, errBatchUnsupported
		}

		offset := 0
		var sysErr syscall.Errno
		err := w.rawConn.Write(func(fd uintptr) bool {
			for offset < prepared {
				n, _, errno := unix.Syscall6(
					unix.SYS_SENDMMSG,
					fd,
					uintptr(unsafe.Pointer(&w.msgs[offset])),
					uintptr(prepared-offset),
					unix.MSG_DONTWAIT,
					0,
					0,
				)
				if errno == unix.EINTR {
					continue
				}
				if errno == unix.EAGAIN || errno == unix.EWOULDBLOCK {
					return false
				}
				if errno != 0 {
					sysErr = errno
					return true
				}
				if n == 0 {
					return true
				}
				offset += int(n)
			}
			return true
		})
		for i := range prepared {
			w.iovs[i].Base = nil
			w.iovs[i].Len = 0
		}
		runtime.KeepAlive(items)
		sentTotal += offset
		if err != nil {
			return sentTotal, err
		}
		if sysErr == unix.ENOSYS || sysErr == unix.EPERM {
			w.disabled = true
			return sentTotal, errBatchUnsupported
		}
		if sysErr != 0 {
			return sentTotal, sysErr
		}
		if offset < prepared || prepared < chunkLen {
			return sentTotal, errBatchUnsupported
		}
	}
	return sentTotal, nil
}

func (s *Server) readLoopBatch(ctx context.Context, conn *net.UDPConn, reqCh chan<- *request, readerID int) (bool, error) {
	var reader udpBatchReader
	defer reader.release(s)
	var batch [serverUDPReadBatchSize]*request

	for {
		n, err := reader.readBatch(s, conn, batch[:])
		if err != nil {
			if errors.Is(err, errBatchUnsupported) {
				return false, nil
			}
			return true, s.readLoopError(ctx, readerID, err)
		}
		for i := range n {
			req := batch[i]
			batch[i] = nil
			select {
			case reqCh <- req:
			default:
				addr := req.addr
				s.putRequest(req)
				s.onDrop(addr, len(reqCh), cap(reqCh))
			}
		}
	}
}
