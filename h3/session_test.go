package braidpath

import (
	"bytes"
	"io"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/webtransport-go"
)

func TestFrameBufferGrowth(t *testing.T) {
	// A new buffer must fit a control frame and a final ReadFrom call.
	// Reuse that same allocation chain for a complete CHUNK record.
	buf := buffers.New().(*frameBuffer)
	for _, size := range []int{25, (64 << 10) + 21} {
		buf.Reset()
		before := buf.Cap()
		n, err := buf.readFrame(bytes.NewReader(make([]byte, size)))
		if err != nil || n != int64(size) {
			t.Fatalf("read %d of %d bytes: %v", n, size, err)
		}
		if size <= copyLimit && buf.Cap() != before {
			t.Errorf("control record grew from %d to %d bytes", before, buf.Cap())
		}
		if size > copyLimit && buf.Cap() >= 128<<10 {
			t.Errorf("a %d byte record retains %d bytes", size, buf.Cap())
		}
	}
}

type failedRead struct{}

func (failedRead) Read(p []byte) (int, error) {
	return copy(p, "abc"), io.ErrUnexpectedEOF
}

func TestFrameBufferReadBoundAndRelease(t *testing.T) {
	buf := takeBuffer()
	defer buffers.Put(buf)
	long := bytes.NewReader(make([]byte, maxFrame+2))
	if n, err := buf.readFrame(long); err != nil || n != maxFrame+1 || long.Len() != 1 || buf.source.R != nil {
		t.Fatalf("overlong frame read %d bytes, remaining %d, err %v", n, long.Len(), err)
	}
	buf.Reset()
	if n, err := buf.readFrame(failedRead{}); n != 3 || err != io.ErrUnexpectedEOF || buf.source.R != nil {
		t.Fatalf("interrupted frame read %d bytes, err %v", n, err)
	}
	buf.Reset()
	if n, err := buf.readFrame(bytes.NewBufferString("new")); err != nil || n != 3 || buf.String() != "new" || buf.source.R != nil {
		t.Fatalf("reused buffer read %d bytes, err %v", n, err)
	}
}

type interruptedWrite struct {
	canceled bool
}

func (*interruptedWrite) StreamID() quic.StreamID                    { return 3 }
func (*interruptedWrite) SetWriteDeadline(time.Time) error           { return nil }
func (*interruptedWrite) Write([]byte) (int, error)                  { return 0, io.ErrClosedPipe }
func (w *interruptedWrite) CancelWrite(webtransport.StreamErrorCode) { w.canceled = true }
func (*interruptedWrite) Close() error                               { return nil }

func TestInterruptedBulkWriteEndsPacing(t *testing.T) {
	w := &interruptedWrite{}
	started, finished := 0, 0
	p := path{beginRecord: func(id quic.StreamID, bulk, short, ordered bool) func() {
		if id != w.StreamID() || !bulk || !short || ordered {
			t.Fatal("wrong record scheduled")
		}
		started++
		return func() { finished++ }
	}}
	f := frame{kind: uni, shortRecord: true, data: make([]byte, 8<<10)}
	if p.sendStream(&f, w) || !w.canceled || started != 1 || finished != 1 {
		t.Fatal("failed write did not cancel and release the bulk writer exactly once")
	}
}

func TestOrderedWriteDoesNotImplyBulk(t *testing.T) {
	for _, n := range []int{1202, 8 << 10} {
		w := &interruptedWrite{}
		started, finished := false, false
		p := path{beginRecord: func(id quic.StreamID, bulk, short, ordered bool) func() {
			if id != w.StreamID() || bulk != (n >= 8<<10) || short || !ordered {
				t.Fatal("wrong ordered record scheduled")
			}
			started = true
			if bulk {
				return func() { finished = true }
			}
			return nil
		}}
		f := frame{kind: uni, ordered: true, data: make([]byte, n)}
		if p.sendStream(&f, w) || !w.canceled || !started || finished != f.isBulk() {
			t.Fatalf("incorrect writer lifetime for %d bytes", n)
		}
	}
}
