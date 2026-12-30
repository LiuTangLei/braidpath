package quic

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/quic-go/quic-go/internal/ackhandler"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/wire"
)

func TestBraidPathParsedDatagramOwnership(t *testing.T) {
	parser := wire.NewFrameParser(true, false, false)
	q := newDatagramQueue(func() {}, nil, nil)
	for _, typ := range []wire.FrameType{0x30, 0x31} {
		packet := []byte{1, 2, 3}
		if typ == 0x31 {
			packet = append([]byte{3}, packet...)
		}
		f, n, err := parser.ParseDatagramFrame(typ, packet, protocol.Version1)
		if err != nil || n != len(packet) {
			t.Fatalf("type %#x parsed %d bytes, err %v", typ, n, err)
		}
		if &packet[len(packet)-3] != &f.Data[0] || cap(f.Data) != len(f.Data) {
			t.Fatal("parser must borrow only the declared payload")
		}
		q.HandleDatagramFrame(f)
		clear(packet) // the packet reader can recycle its buffer after parsing
		data, err := q.Receive(context.Background())
		if err != nil || !bytes.Equal(data, []byte{1, 2, 3}) {
			t.Fatalf("type %#x received %x, err %v", typ, data, err)
		}

	}
}

func TestBraidPathDatagramPrefixAndLifetime(t *testing.T) {
	q := newDatagramQueue(func() {}, nil, nil)
	c := &Conn{datagramQueue: q, version: protocol.Version1}
	c.peerParams.Store(&wire.TransportParameters{MaxDatagramFrameSize: 64})
	c.maxPayloadSizeEstimate.Store(4)
	prefix, payload := []byte{0x40, 0x40}, []byte{1, 2}
	if err := c.SendDatagramWithPrefix(prefix, payload); err != nil {
		t.Fatal(err)
	}
	clear(prefix)
	clear(payload)
	if f := q.Peek(); f == nil || !bytes.Equal(f.Data, []byte{0x40, 0x40, 1, 2}) {
		t.Fatalf("queued prefixed datagram %v", f)
	}
	q.Pop()
	p := []byte{1, 2, 3, 4}
	if err := c.SendDatagram(p); err != nil {
		t.Fatal(err)
	}
	clear(p)
	if f := q.Peek(); f == nil || !bytes.Equal(f.Data, []byte{1, 2, 3, 4}) {
		t.Fatalf("queued plain datagram %v", f)
	}
	q.Pop()
	for _, p := range [][]byte{{1}, {1, 2, 3, 4, 5}} {
		var size *DatagramTooLargeError
		if err := c.SendDatagramWithPrefix(p, make([]byte, max(0, 5-len(p)))); !errors.As(err, &size) || size.MaxDatagramPayloadSize != 4 {
			t.Fatalf("invalid size error %v", err)
		}
	}
	c.peerParams.Store(&wire.TransportParameters{})
	if err := c.SendDatagramWithPrefix(prefix, payload); err == nil || q.Peek() != nil {
		t.Fatal("queued datagram despite rejection")
	}
}

func TestBraidPathPackedDatagrams(t *testing.T) {
	var packet []byte
	frames := []ackhandler.Frame{{Frame: &wire.PingFrame{}}}
	for _, n := range []int{50, 1024, protocol.MaxPacketBufferSize} {
		f := &wire.DatagramFrame{Data: takeDatagramBuffer(n), DataLenPresent: true}
		for i := range f.Data {
			f.Data[i] = byte(i)
		}
		var err error
		packet, err = f.Append(packet, protocol.Version1)
		if err != nil {
			t.Fatal(err)
		}
		frames = append(frames, ackhandler.Frame{Frame: f})
	}
	want := bytes.Clone(packet)
	recycleSentDatagrams(frames)
	for _, frame := range frames[1:] {
		f := frame.Frame.(*wire.DatagramFrame)
		if f.Data != nil || !ackhandler.IsFrameAckEliciting(f) {
			t.Fatal("ACK history retained payload or lost ACK-eliciting status")
		}
	}
	clear(takeDatagramBuffer(protocol.MaxPacketBufferSize))
	if !bytes.Equal(packet, want) {
		t.Fatal("buffer reuse changed the packet")
	}
}

func TestBraidPathDatagramReceiverLifecycle(t *testing.T) {
	q := newDatagramQueue(func() {}, nil, nil)
	c := &Conn{datagramQueue: q}
	f := &wire.DatagramFrame{Data: []byte{1, 2, 3}}
	called := 0
	drop := c.RegisterBraidPathInput(func(b []byte) bool {
		if &f.Data[0] != &b[0] {
			t.Fatal("input received a copy")
		}
		called++
		return called == 1
	})
	other := c.RegisterBraidPathInput(func([]byte) bool { t.Fatal("replaced active receiver"); return true })
	other()
	q.HandleDatagramFrame(f)
	if called != 1 || len(q.rcvQueue) != 0 {
		t.Fatal("accepted packet also queued")
	}
	q.HandleDatagramFrame(f)
	if called != 2 || len(q.rcvQueue) != 1 {
		t.Fatal("declined input lost")
	}
	drop()
	done := c.RegisterBraidPathInput(func([]byte) bool { called++; return true })
	drop()
	q.HandleDatagramFrame(f)
	done()
	q.HandleDatagramFrame(f)
	if called != 3 || len(q.rcvQueue) != 2 {
		t.Fatal("release affected the wrong receiver")
	}
}

func TestBraidPathDatagramLimit(t *testing.T) {
	c := &Conn{version: protocol.Version1}
	c.peerParams.Store(&wire.TransportParameters{MaxDatagramFrameSize: wire.MaxDatagramSize})
	for _, mtu := range []protocol.ByteCount{1200, 1452, 1200} {
		c.maxPayloadSizeEstimate.Store(uint32(estimateMaxPayloadSize(mtu)))
		if n := c.braidPathDatagramLimit(); n != uint64(mtu-52) {
			t.Fatalf("MTU %d reported %d", mtu, n)
		}
	}
	c.peerParams.Store(&wire.TransportParameters{MaxDatagramFrameSize: 512})
	if n := c.braidPathDatagramLimit(); n != 501 {
		t.Fatalf("ignored peer limit: %d", n)
	}
	c.peerParams.Store(&wire.TransportParameters{})
	if c.braidPathDatagramLimit() != 0 {
		t.Fatal("reported capacity without datagrams")
	}
}
