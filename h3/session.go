package braidpath

import (
	"bytes"
	"context"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/webtransport-go"
)

const (
	maxFrame      = 128 << 10
	maxConcurrent = 128
)

type site struct {
	host, listen string
	token        [32]byte
	Services
}

var gateways = caddy.NewUsagePool()

type path struct {
	nativePath
	s           *webtransport.Session
	ctx         context.Context
	stop        context.CancelFunc
	out         chan frame
	beginRecord func(id quic.StreamID, bulk, shortRecord, ordered bool) func()
	pending     sync.Map // uint32 -> chan bool
	next        atomic.Uint32
}

func (g *gateway) serve(s *webtransport.Session, admission []byte, w wtWriter) {
	ctx, stop := context.WithCancel(s.Context())
	p := &path{s: s, ctx: ctx, stop: stop, out: make(chan frame, 128)}
	if !g.attach(p, []byte(s.RemoteAddr().String()), admission) {
		stop()
		return
	}
	defer p.detach()
	// Apply the transport settings only while this HTTP/3 connection
	// carries at least one authenticated BraidPath session.
	var newLoss func() bool
	var sample func()
	var lastSample time.Time
	if socket, ok := w.(interface {
		BeginBraidPath(func(sent, lost, cwnd, rttUS, datagramLimit uint64) uint64, func([]byte) bool) (func(), func() bool, func(quic.StreamID, bool, bool, bool) func(), func())
	}); ok {
		var release func()
		release, newLoss, p.beginRecord, sample = socket.BeginBraidPath(p.packetStats, p.borrowDatagram)
		defer release()
		// Seed the scheduler before it assigns the first response. A quiet
		// entrance may have no outgoing frames until that response arrives.
		sample()
		lastSample = time.Now()
	}
	go p.receiveDatagrams()
	go p.receiveStreams(false)
	go p.receiveStreams(true)
	slots := make(chan struct{}, maxConcurrent)
	for {
		select {
		case <-ctx.Done():
			return
		case f := <-p.out:
			// Exchange actual packet counters and the latest receipt timing
			// only on active connections. No extra per-path timer or wire probe.
			if sample != nil && time.Since(lastSample) >= 50*time.Millisecond {
				lastSample = time.Now()
				sample()
			}
			if f.kind == datagram {
				// The pinned quic-go HTTP/3 implementation consumes this view
				// synchronously when constructing its HTTP datagram.
				_ = s.SendDatagram(f.data)
				f.release()
				continue
			}
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				f.release()
				return
			}
			// One local counter read per bulk stream. Piggyback the
			// result on the existing write completion, never on the wire.
			if newLoss != nil && f.isBulk() {
				f.loss = newLoss()
			}
			// Non-incremental streams are served by stream ID. Reserve
			// available IDs in dispatch order, before the writers race.
			// Never wait for peer credit in the datagram loop.
			var stream sendStream
			if f.kind == uni {
				s, err := p.s.OpenUniStream()
				switch err.(type) {
				case nil:
					stream = s
				case *webtransport.StreamLimitReachedError, *quic.StreamLimitReachedError:
				default:
					<-slots
					p.complete(&f, false)
					continue
				}
			}
			go p.writeFrame(f, stream, slots)
		}
	}
}

func (p *path) writeFrame(f frame, stream sendStream, slots <-chan struct{}) {
	defer func() { <-slots }()
	p.complete(&f, p.sendStream(&f, stream))
}

// The packet reader reuses its buffer on return. Only the small-input
// path copies synchronously in Rust and uses a nonblocking queue.
func (p *path) borrowDatagram(data []byte) bool {
	return len(data) <= copyLimit && p.ctx.Err() == nil && p.input(datagram, 0, data, nil)
}

func (p *path) receiveDatagrams() {
	defer p.stop()
	for {
		data, err := p.s.ReceiveDatagram(p.ctx)
		if err != nil || !p.input(datagram, 0, data, nil) {
			return
		}
	}
}

type receiveStream interface {
	io.Reader
	CancelRead(webtransport.StreamErrorCode)
	SetReadDeadline(time.Time) error
}

func (p *path) receiveStreams(twoWay bool) {
	defer p.stop()
	slots := make(chan struct{}, maxConcurrent)
	for {
		var stream receiveStream
		var err error
		if twoWay {
			stream, err = p.s.AcceptStream(p.ctx)
		} else {
			stream, err = p.s.AcceptUniStream(p.ctx)
		}
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
		case <-p.ctx.Done():
			return
		}
		go func() {
			defer func() { <-slots }()
			p.receive(stream)
		}()
	}
}

// Reset the input after each read so a pooled or pinned buffer can never
// keep the stream or its connection alive.
type frameBuffer struct {
	bytes.Buffer
	source io.LimitedReader
}

func (b *frameBuffer) readFrame(r io.Reader) (int64, error) {
	b.source = io.LimitedReader{R: r, N: maxFrame + 1}
	n, err := b.ReadFrom(&b.source)
	b.source.R = nil
	return n, err
}

// Small frames use the pool immediately. Shared inputs return on final drop.
var buffers = sync.Pool{New: func() any {
	// Leave room for a short control frame and ReadFrom's next read.
	// With a power-of-two buffer even a full 64 KiB block plus its
	// header can otherwise force one last doubling before EOF.
	return &frameBuffer{Buffer: *bytes.NewBuffer(make([]byte, 0, bytes.MinRead+64))}
}}

func takeBuffer() *frameBuffer {
	buf := buffers.Get().(*frameBuffer)
	buf.Reset()
	return buf
}

func (p *path) receive(r receiveStream) {
	_ = r.SetReadDeadline(time.Now().Add(45 * time.Second))
	buf := takeBuffer()
	n, err := buf.readFrame(r)
	stream, twoWay := r.(*webtransport.Stream)
	if err != nil || n == 0 || n > maxFrame {
		buffers.Put(buf)
		r.CancelRead(0)
		if twoWay {
			stream.CancelWrite(0)
		}
		return
	}
	if !twoWay {
		if !p.input(uni, 0, buf.Bytes(), buf) {
			p.stop()
		}
		return
	}
	// An OPEN/RESET receipt is a Rust application decision. Never synthesize
	// success when merely accepting a QUIC stream.
	id := p.next.Add(1)
	done := make(chan bool, 1)
	p.pending.Store(id, done)
	defer p.pending.Delete(id)
	if p.input(bidi, id, buf.Bytes(), buf) {
		select {
		case ok := <-done:
			if ok {
				_ = stream.SetWriteDeadline(time.Now().Add(5 * time.Second))
				if _, err = stream.Write([]byte{1}); err == nil {
					_ = stream.Close()
					return
				}
			}
		case <-p.ctx.Done():
		case <-time.After(15 * time.Second):
		}
	}
	stream.CancelWrite(0)
}

type sendStream interface {
	io.WriteCloser
	StreamID() quic.StreamID
	SetWriteDeadline(time.Time) error
	CancelWrite(webtransport.StreamErrorCode)
}

func (p *path) openStream(kind byte, deadline time.Time) (sendStream, error) {
	ctx, cancel := context.WithDeadline(p.ctx, deadline)
	defer cancel()
	if kind == bidi {
		return p.s.OpenStreamSync(ctx)
	}
	return p.s.OpenUniStreamSync(ctx)
}

func (f *frame) isBulk() bool {
	return f.kind == uni && len(f.data) >= 8<<10
}

func (p *path) sendStream(f *frame, s sendStream) bool {
	deadline := time.Now().Add(45 * time.Second)
	if s == nil {
		var err error
		s, err = p.openStream(f.kind, deadline)
		if err != nil {
			return false
		}
	}
	if bulk := f.isBulk(); p.beginRecord != nil && (bulk || f.ordered) {
		if done := p.beginRecord(s.StreamID(), bulk, f.shortRecord, f.ordered); done != nil {
			defer done()
		}
	}
	_ = s.SetWriteDeadline(deadline)
	// webtransport-go writes the stream header first. A short initial
	// write lets quic-go append bytes to that pending frame before the
	// bulk write. Both slices still belong to f until sendStream returns.
	first, rest := f.data, []byte(nil)
	if len(first) > copyLimit {
		const prefix = 1152 // leave room for framing in a 1200-byte packet
		first, rest = first[:prefix], first[prefix:]
	}
	for _, part := range [3][]byte{f.header(), first, rest} {
		if len(part) == 0 {
			continue
		}
		if n, err := s.Write(part); err != nil || n != len(part) {
			s.CancelWrite(0)
			return false
		}
	}
	if s.Close() != nil {
		return false
	}
	if stream, ok := s.(*webtransport.Stream); ok {
		_ = stream.SetReadDeadline(deadline)
		reply, err := io.ReadAll(io.LimitReader(stream, 2))
		if err != nil || len(reply) != 1 || reply[0] != 1 {
			stream.CancelRead(0)
			return false
		}
	}
	return true
}
