package http3

import (
	"bytes"
	"io"
	"testing"

	"github.com/quic-go/quic-go/quicvarint"
)

func TestBraidPathDatagramRouting(t *testing.T) {
	s := &stateTrackingStream{}
	calls := 0
	payload := []byte{8, 9}
	b := append(quicvarint.Append(nil, 71), payload...)
	accept := s.braidPathInput(71, func(p []byte) bool {
		calls++
		if !bytes.Equal(p, payload) || &p[0] != &b[2] {
			t.Fatal("invalid HTTP datagram view")
		}
		return true
	})
	if !accept(b) {
		t.Fatal("rejected valid datagram")
	}
	if accept([]byte{0, 8, 9}) || accept([]byte{0x80}) || accept(nil) {
		t.Fatal("intercepted another stream or malformed ID")
	}
	s.mx.Lock()
	got := accept(b)
	s.mx.Unlock()
	if got {
		t.Fatal("intercepted busy stream")
	}
	s.queue = [][]byte{{1}}
	if accept(b) {
		t.Fatal("skipped queued datagrams")
	}
	s.queue = nil
	s.datagramsRejected = true
	if accept(b) {
		t.Fatal("intercepted rejected datagram")
	}
	s.datagramsRejected = false
	s.recvErr = io.EOF
	if accept(b) || calls != 1 {
		t.Fatal("intercepted closed stream")
	}
}
