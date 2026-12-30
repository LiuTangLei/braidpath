//go:build darwin

package udp

import (
	"io"
	"math/bits"
	"net"
	"strconv"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

// Darwin's private msghdr_x extends msghdr with a byte count.
type messageX struct {
	unix.Msghdr
	length uint64
}

type appleSocket struct {
	*ipv4.PacketConn
	raw   syscall.RawConn
	users atomic.Int32
	v6    bool
	// Like oobConn's messages, the vectors belong to the sole reader.
	headers [batchSize]messageX
	vec     [batchSize]unix.Iovec
	peers   [batchSize]unix.RawSockaddrInet6
}

// Preserve custom PacketConns, including any caller-provided batch reader.
func newAppleSocket(c OOBCapablePacketConn, raw syscall.RawConn) batchConn {
	ordinary := ipv4.NewPacketConn(c)
	if _, ok := c.(*net.UDPConn); !ok {
		return ordinary
	}
	return &appleSocket{PacketConn: ordinary, raw: raw, v6: c.LocalAddr().(*net.UDPAddr).IP.To4() == nil}
}

func StartBatch(c Conn) func() {
	u, ok := c.(*oobConn)
	if !ok {
		return nil
	}
	s, ok := u.batchConn.(*appleSocket)
	if !ok {
		return nil
	}
	s.users.Add(1)
	return func() { s.users.Add(-1) }
}

func scope(zone string) (uint32, error) {
	if zone == "" {
		return 0, nil
	}
	if i, e := strconv.ParseUint(zone, 10, 32); e == nil {
		return uint32(i), nil
	}
	iface, err := net.InterfaceByName(zone)
	if err != nil {
		return 0, err
	}
	return uint32(iface.Index), nil
}

func (s *appleSocket) send(b, oob []byte, addr *net.UDPAddr, segment int) (int, error) {
	peer := addr.AddrPort()
	if !peer.IsValid() {
		return 0, syscall.EINVAL
	}
	port := bits.ReverseBytes16(peer.Port())
	var name *byte
	if s.v6 {
		index, err := scope(addr.Zone)
		if err != nil {
			return 0, err
		}
		host := unix.RawSockaddrInet6{Len: unix.SizeofSockaddrInet6, Family: unix.AF_INET6, Port: port, Addr: peer.Addr().As16(), Scope_id: index}
		name = &host.Len
	} else {
		ip := peer.Addr().Unmap()
		if !ip.Is4() {
			return 0, syscall.EAFNOSUPPORT
		}
		host := unix.RawSockaddrInet4{Len: unix.SizeofSockaddrInet4, Family: unix.AF_INET, Port: port, Addr: ip.As4()}
		name = &host.Len
	}
	sent := 0
	var cause error
	err := s.raw.Write(func(fd uintptr) bool {
		var hdrs [batchSize]messageX
		var vec [batchSize]unix.Iovec
		for sent < len(b) {
			n := 0
			for at := sent; at < len(b) && n < len(hdrs); at += segment {
				size := min(segment, len(b)-at)
				vec[n] = unix.Iovec{Base: &b[at], Len: uint64(size)}
				hdrs[n] = messageX{unix.Msghdr{
					Name: name, Namelen: uint32(*name),
					Iov: &vec[n], Iovlen: 1,
					Control: unsafe.SliceData(oob), Controllen: uint32(len(oob)),
				}, uint64(size)}
				n++
			}
			done, _, e := syscall.Syscall6(unix.SYS_SENDMSG_X, fd, uintptr(unsafe.Pointer(&hdrs[0])), uintptr(n), 0, 0, 0)
			switch e {
			case syscall.EAGAIN:
				return false
			case syscall.EINTR:
				continue
			case 0:
				if done == 0 || done > uintptr(n) {
					cause = io.ErrShortWrite
					return true
				}
				sent += min(len(b)-sent, int(done)*segment)
			default:
				cause = e
				return true
			}
		}
		return true
	})
	if err != nil {
		return sent, err
	}
	return sent, cause
}

// The read side of a listener runs on one goroutine. Reuse the original
// quic-go packet and ancillary buffers directly, even for mixed peers.
func (s *appleSocket) ReadBatch(m []ipv4.Message, flags int) (int, error) {
	if s.users.Load() == 0 {
		return s.PacketConn.ReadBatch(m[:1], flags)
	}
	hdrs, vec, peers := &s.headers, &s.vec, &s.peers
	n := min(len(m), len(hdrs))
	for i := range n {
		msg := &m[i]
		clear(msg.OOB)
		buf := msg.Buffers[0]
		vec[i] = unix.Iovec{Base: &buf[0], Len: uint64(len(buf))}
		hdrs[i] = messageX{Msghdr: unix.Msghdr{
			Name: &peers[i].Len, Namelen: unix.SizeofSockaddrInet6,
			Iov: &vec[i], Iovlen: 1,
			Control: unsafe.SliceData(msg.OOB), Controllen: uint32(len(msg.OOB)),
		}}
	}
	var got uintptr
	var e syscall.Errno
	err := s.raw.Read(func(fd uintptr) bool {
		for {
			got, _, e = syscall.Syscall6(unix.SYS_RECVMSG_X, fd, uintptr(unsafe.Pointer(&hdrs[0])), uintptr(n), uintptr(flags), 0, 0)
			if e != syscall.EINTR {
				return e != syscall.EAGAIN
			}
		}
	})
	if err != nil {
		return 0, err
	}
	if e != 0 {
		return 0, e
	}
	if got == 0 || got > uintptr(n) {
		return 0, io.ErrUnexpectedEOF
	}
	var last *net.UDPAddr
	for i := range int(got) {
		peer := &peers[i]
		var ip net.IP
		zone := ""
		switch peer.Family {
		case unix.AF_INET:
			ip = (*unix.RawSockaddrInet4)(unsafe.Pointer(peer)).Addr[:]
		case unix.AF_INET6:
			ip = peer.Addr[:]
			if peer.Scope_id != 0 {
				if iface, e := net.InterfaceByIndex(int(peer.Scope_id)); e == nil {
					zone = iface.Name
				} else {
					zone = strconv.Itoa(int(peer.Scope_id))
				}
			}
		default:
			return 0, syscall.EAFNOSUPPORT
		}
		port := int(bits.ReverseBytes16(peer.Port))
		if last == nil || last.Port != port || !last.IP.Equal(ip) || last.Zone != zone {
			last = &net.UDPAddr{IP: append(net.IP(nil), ip...), Port: port, Zone: zone}
		}
		msg, h := &m[i], &hdrs[i]
		msg.Addr = last
		msg.N = min(len(msg.Buffers[0]), int(h.length))
		msg.NN = min(len(msg.OOB), int(h.Controllen))
		msg.Flags = int(h.Flags)
	}
	return int(got), nil
}
