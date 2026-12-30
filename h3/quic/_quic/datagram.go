package quic

import (
	"sync"

	"github.com/quic-go/quic-go/internal/ackhandler"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/wire"
)

type datagramBuffer [protocol.MaxPacketBufferSize]byte

var datagramBuffers = sync.Pool{New: func() any { return new(datagramBuffer) }}

func takeDatagramBuffer(n int) []byte {
	// Do not reserve a packet-sized buffer for a small control message.
	if n < 512 || n > protocol.MaxPacketBufferSize {
		return make([]byte, n)
	}
	return datagramBuffers.Get().(*datagramBuffer)[:n]
}

// The packer puts DATAGRAMs at the end of the control frames. At this
// point packet assembly and logging have consumed their payloads. ACK
// tracking needs the frame types, but DATAGRAMs are never retransmitted.
func recycleSentDatagrams(frames []ackhandler.Frame) {
	for i := len(frames) - 1; i >= 0; i-- {
		f, ok := frames[i].Frame.(*wire.DatagramFrame)
		if !ok {
			break
		}
		b := f.Data
		f.Data = nil
		if cap(b) == protocol.MaxPacketBufferSize {
			datagramBuffers.Put((*datagramBuffer)(b[:cap(b)]))
		}
	}
}

// RegisterBraidPathInput installs one authenticated receiver. It must not
// block, retain the packet, or perform network I/O. A false result leaves
// the datagram for normal HTTP/3 processing.
func (c *Conn) RegisterBraidPathInput(receive func([]byte) bool) func() {
	q := c.datagramQueue
	if q == nil || !q.bp.CompareAndSwap(nil, &receive) {
		return func() {}
	}
	return func() { q.bp.CompareAndSwap(&receive, nil) }
}

// The packet estimate already excludes the short header, connection ID and
// authentication tag. Reserve four packet number bytes, the frame type and
// length, and up to eight bytes for the HTTP/3 quarter stream ID.
func (c *Conn) braidPathDatagramLimit() uint64 {
	p := c.peerParams.Load()
	if p == nil || p.MaxDatagramFrameSize <= 0 {
		return 0
	}
	f := wire.DatagramFrame{DataLenPresent: true}
	limit := min(protocol.ByteCount(c.maxPayloadSizeEstimate.Load())-7, f.MaxDataLen(p.MaxDatagramFrameSize, c.version))
	return uint64(max(0, limit-8))
}
