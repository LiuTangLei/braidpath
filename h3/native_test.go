package braidpath

import (
	"context"
	"runtime"
	"sync"
	"testing"
	"time"
	"weak"
)

// This path is waiting for a qualification receipt, so its UDP queue cannot
// be read. Only the pin can keep this non-tiny backing array alive across GC.
func queuePacket(t *testing.T, p *path, size int) weak.Pointer[byte] {
	data := make([]byte, size)
	ref := weak.Make(&data[0])
	if !p.input(datagram, 0, data, nil) {
		t.Fatal("datagram rejected")
	}
	return ref
}

func TestPayloadLifetimeAcrossDetach(t *testing.T) {
	g, err := newGateway(Services{Proxy: true})
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	p := &path{ctx: ctx, stop: stop, out: make(chan frame, 1)}
	if !g.attach(p, []byte("127.0.0.1:1234"), []byte(`"QualifyGame"`)) {
		stop()
		g.Destruct()
		t.Fatal("could not attach")
	}
	var f frame
	select {
	case f = <-p.out:
	case <-time.After(3 * time.Second):
		p.detach()
		g.Destruct()
		t.Fatal("missing outbound frame")
	}
	ref := queuePacket(t, p, copyLimit+1)
	if p.borrowDatagram(make([]byte, copyLimit+1)) {
		t.Fatal("packet reader lent memory beyond the synchronous copy limit")
	}
	borrowed := make([]byte, copyLimit)
	copied := weak.Make(&borrowed[0])
	if !p.borrowDatagram(borrowed) {
		t.Fatal("packet reader rejected small input")
	}
	// Fill the native datagram queue while the first item remains pinned.
	// Congestion discards excess datagrams without stopping the path.
	for range 254 {
		queuePacket(t, p, 128)
	}
	dropped := queuePacket(t, p, copyLimit+1)
	runtime.GC()
	if ref.Value() == nil {
		t.Error("Rust did not retain the original Go array")
	}
	if copied.Value() != nil {
		t.Error("small queued datagram kept its Go input pinned")
	}
	if dropped.Value() != nil {
		t.Error("a dropped packet remained pinned")
	}
	p.detach()
	g.Destruct()
	runtime.GC()
	if ref.Value() != nil {
		t.Error("queued input still pinned after shutdown")
	}
	// The small reply was copied before dispatch returned.
	if f.buf == nil || f.owner != nil || string(f.data) != `"Qualified"` {
		t.Error("outbound payload invalidated during shutdown")
	}
	p.complete(&f, false)
}

func TestNativePathLifetime(t *testing.T) {
	g, err := newGateway(Services{Proxy: true})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Destruct()
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	p := &path{ctx: ctx, stop: stop, out: make(chan frame, 4)}
	peer := []byte("127.0.0.1:1234")
	if g.attach(p, peer, []byte(`"Health"`)) {
		p.detach()
		t.Fatal("gateway accepted a mesh-only request")
	}
	if !g.attach(p, peer, []byte(`"QualifyGame"`)) {
		t.Fatal("could not attach")
	}
	select {
	case response := <-p.out:
		if response.kind != uni || len(response.header()) != 0 || string(response.data) != `"Qualified"` {
			response.release()
			t.Fatal("unexpected qualification reply")
		}
		p.complete(&response, true)
	case <-time.After(3 * time.Second):
		t.Fatal("no native response")
	}
	if p.input(uni, 0, make([]byte, maxFrame+1), nil) || p.input(uni, 0, nil, nil) {
		t.Fatal("accepted malformed data")
	}
	// Network goroutines can still return while the HTTP handler detaches.
	var wg sync.WaitGroup
	started := make(chan struct{}, 4)
	for i := range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			data := []byte("packet")
			if i%2 == 0 {
				data = make([]byte, copyLimit+1)
			}
			p.input(datagram, 0, data, nil)
			started <- struct{}{}
			for range 256 {
				if i%2 != 0 {
					if !p.borrowDatagram(data) {
						break
					}
				} else if !p.input(datagram, 0, data, nil) {
					break
				}
			}
		}()
	}
	for range 4 {
		<-started
	}
	p.detach()
	wg.Wait()
	if p.borrowDatagram([]byte{1}) || p.input(datagram, 0, []byte{1}, nil) {
		t.Error("accepted late input")
	}
	if _, ok := routes.Load(p.key); ok {
		t.Error("route leaked")
	}
}
