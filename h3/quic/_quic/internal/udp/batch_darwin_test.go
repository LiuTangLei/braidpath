//go:build darwin

package udp

import (
	"bytes"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/protocol"
	"golang.org/x/net/ipv4"
)

type wrappedSocket struct {
	*net.UDPConn
	slots int
}

func (w *wrappedSocket) ReadBatch(m []ipv4.Message, flags int) (int, error) {
	first := w.slots == 0
	w.slots = len(m)
	if first {
		return 0, os.ErrDeadlineExceeded
	}
	return 0, net.ErrClosed
}

func TestWrappedSocket(t *testing.T) {
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	w := &wrappedSocket{UDPConn: sock}
	conn, err := Wrap(w)
	if err != nil {
		t.Fatal(err)
	}
	if StartBatch(conn) != nil {
		t.Fatal("custom packet connection was bypassed")
	}
	if _, err := conn.ReadPacket(); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("first read: %v", err)
	}
	if _, err := conn.ReadPacket(); !errors.Is(err, net.ErrClosed) || w.slots != 1 {
		t.Fatalf("custom reader received %d slots, error %v", w.slots, err)
	}
}

// WebTransport and unrelated HTTP/3 connections can share a listener.
// Reusing a receive vector must not retarget an already delivered packet.
func TestMixedPeers(t *testing.T) {
	listen := func() *net.UDPConn {
		sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { sock.Close() })
		if err := sock.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		return sock
	}
	sock := listen()
	conn, err := Wrap(sock)
	if err != nil {
		t.Fatal(err)
	}
	defer StartBatch(conn)()
	dst := sock.LocalAddr().(*net.UDPAddr)
	peers := []*net.UDPConn{listen(), listen()}
	var seen [2][]net.Addr
	for round := range 2 {
		for i := range 6 {
			id := (round + i) % 2
			if _, err := peers[id].WriteToUDP([]byte{byte(id)}, dst); err != nil {
				t.Fatal(err)
			}
		}
		for range 6 {
			p, err := conn.ReadPacket()
			if err != nil {
				t.Fatal(err)
			}
			if len(p.Data) != 1 || int(p.Data[0]) >= len(seen) {
				t.Fatalf("unexpected payload %x", p.Data)
			}
			id := p.Data[0]
			seen[id] = append(seen[id], p.RemoteAddr)
			p.Buffer.Release()
		}
	}
	for id, addrs := range seen {
		if len(addrs) != 6 {
			t.Fatalf("got %d packets from peer %d", len(addrs), id)
		}
		for _, addr := range addrs {
			if want := peers[id].LocalAddr().String(); addr.String() != want {
				t.Fatalf("source changed to %s, want %s", addr, want)
			}
		}
	}
}

func TestBatchPackets(t *testing.T) {
	for _, tt := range []struct{ label, network, bind, destination string }{
		{"v4", "udp4", "127.0.0.1", "127.0.0.1"},
		{"v6", "udp6", "::1", "::1"},
		{"any4", "udp4", "0.0.0.0", "127.0.0.1"},
		{"any6", "udp6", "::", "::1"},
		{"dual4", "udp", "::", "127.0.0.1"},
		{"dual6", "udp", "::", "::1"},
	} {
		t.Run(tt.label, func(t *testing.T) {
			sock, err := net.ListenUDP(tt.network, &net.UDPAddr{IP: net.ParseIP(tt.bind)})
			if err != nil {
				t.Fatal(err)
			}
			defer sock.Close()
			if err := sock.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			dst := &net.UDPAddr{IP: net.ParseIP(tt.destination), Port: sock.LocalAddr().(*net.UDPAddr).Port}
			conn, err := Wrap(sock)
			if err != nil {
				t.Fatal(err)
			}
			raw := conn.(*oobConn)
			apple := raw.batchConn.(*appleSocket)
			if apple.users.Load() != 0 || raw.cap.GSO {
				t.Fatal("enabled on listener")
			}
			finish := StartBatch(raw)
			also := StartBatch(raw)
			also()
			if apple.users.Load() != 1 {
				t.Fatal("bad references")
			}
			var info PacketInfo
			unspecified := net.ParseIP(tt.bind).IsUnspecified()
			if unspecified {
				info.Addr = dst.AddrPort().Addr().Unmap()
			}
			const size = 530
			body := make([]byte, 19*size+71)
			for i := range body {
				body[i] = byte(i * 17)
			}
			ecn := protocol.ECNUnsupported
			if raw.cap.ECN {
				ecn = protocol.ECT0
			}
			n, err := conn.WritePacket(body, dst, info.OOB(), size, ecn)
			if err != nil || n != len(body) {
				t.Fatalf("send %d/%d: %v", n, len(body), err)
			}
			max := 0
			for off := 0; off < len(body); off += size {
				p, err := conn.ReadPacket()
				if err != nil {
					t.Fatal(err)
				}
				if max < len(raw.messages) {
					max = len(raw.messages)
				}
				from := p.RemoteAddr.(*net.UDPAddr)
				if !from.IP.Equal(dst.IP) || from.Port != dst.Port {
					t.Errorf("peer %v vs %v", from, dst)
				}
				if unspecified && p.Info.Addr.Unmap() != info.Addr {
					t.Errorf("packet info %v vs %v", p.Info.Addr, info.Addr)
				}
				if p.ECN != ecn {
					t.Errorf("ecn: %s vs %s", p.ECN, ecn)
				}
				if !bytes.Equal(p.Data, body[off:min(off+size, len(body))]) {
					t.Fatalf("packet at %d", off)
				}
				p.Buffer.Release()
			}
			if max <= 1 {
				t.Fatal("no batched receive")
			}
			finish()
			if apple.users.Load() != 0 {
				t.Fatal("not released")
			}
			if _, err := conn.WritePacket(body[:3], dst, info.OOB(), 0, protocol.ECNUnsupported); err != nil {
				t.Fatal(err)
			}
			p, err := conn.ReadPacket()
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(p.Data, body[:3]) || len(raw.messages) != 1 {
				t.Fatal("ordinary packet")
			}
			p.Buffer.Release()
		})
	}
}
