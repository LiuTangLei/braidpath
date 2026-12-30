package braidpath

/*
#cgo LDFLAGS: -lbraidpath_caddy
#cgo linux LDFLAGS: -ldl -lm -lpthread
#cgo darwin LDFLAGS: -framework Security -framework CoreFoundation -liconv
#include "native.h"
*/
import "C"

import (
	"encoding/json"
	"errors"
	"runtime"
	"runtime/cgo"
	"sync"
	"sync/atomic"
	"unsafe"
)

const (
	datagram = C.BP_DATAGRAM
	uni      = C.BP_UNI
	bidi     = C.BP_BIDI
	accepted = C.BP_ACCEPTED
	rejected = C.BP_REJECTED
)

// Use the same whole-frame cutoff as the Rust sender, read once at startup.
var copyLimit = int(C.bp_copy_limit())

// Caddy's UsagePool owns one reference per live session, including when the
// configuration is reloaded. Only public egress options cross into Rust.
type gateway struct{ ptr *C.bp_site }

func newGateway(options Services) (*gateway, error) {
	config, err := json.Marshal(options)
	if err != nil {
		return nil, err
	}
	ptr := C.bp_site_new(bytesPtr(config), C.size_t(len(config)))
	if ptr == nil {
		return nil, errors.New("cannot initialize embedded BraidPath")
	}
	return &gateway{ptr}, nil
}

func (g *gateway) Destruct() error {
	C.bp_site_free(g.ptr)
	return nil
}

func bytesPtr(b []byte) *C.uint8_t {
	return (*C.uint8_t)(unsafe.Pointer(unsafe.SliceData(b)))
}

// Paths are referenced only by number. Payloads have independent owners.
var routes sync.Map // uint64 -> *path
var nextKey atomic.Uint64

type nativePath struct {
	mu  sync.RWMutex
	key uint64
	ptr *C.bp_path
}

// Only the dispatch loop calls packetStats, before its deferred detach.
func (p *nativePath) packetStats(sent, lost, cwnd, rttUS, datagramLimit uint64) uint64 {
	return uint64(C.bp_path_stats(p.ptr, C.uint64_t(sent), C.uint64_t(lost), C.uint64_t(cwnd), C.uint64_t(rttUS), C.uint64_t(datagramLimit)))
}

func (g *gateway) attach(p *path, peer, request []byte) bool {
	p.key = nextKey.Add(1)
	routes.Store(p.key, p)
	p.ptr = C.bp_path_new(g.ptr, C.uint64_t(p.key),
		bytesPtr(peer), C.size_t(len(peer)), bytesPtr(request), C.size_t(len(request)),
		(C.bp_dispatch)(C.bp_deliver))
	if p.ptr == nil {
		routes.Delete(p.key)
		return false
	}
	return true
}

func (p *path) detach() {
	p.stop()
	routes.Delete(p.key)
	// Synchronize with callbacks which found the route before deletion.
	// After the lock is released, late callbacks see the canceled context.
	p.mu.Lock()
	ptr := p.ptr
	p.ptr = nil
	p.mu.Unlock()
	C.bp_path_free(ptr)
	close(p.out)
	for f := range p.out {
		f.release()
	}
}

// Only the byte array crosses the boundary. The handle roots the Pinner and
// any pooled stream buffer independently of the lifetime of the path.
type pinnedInput struct {
	pin runtime.Pinner
	buf *frameBuffer
	key cgo.Handle
}

// Cache a bounded number of empty handles, never a pin or its backing array.
// Deleting the excess handles keeps the cache independent of peak traffic.
var idleInputs = make(chan *pinnedInput, maxConcurrent)

// Small inputs return their buffer as soon as Rust has its own copy.
// Large inputs transfer ownership even on rejection, until Rust unpins them.
func (p *nativePath) input(kind byte, id uint32, data []byte, buf *frameBuffer) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.ptr == nil || len(data) == 0 || len(data) > maxFrame {
		if buf != nil {
			buffers.Put(buf)
		}
		return p.ptr != nil && kind == datagram && len(data) == 0
	}
	if len(data) <= copyLimit {
		ok := C.bp_path_input(p.ptr, C.uint8_t(kind), C.uint32_t(id), bytesPtr(data),
			C.size_t(len(data)), C.size_t(len(data)), 0, (C.bp_release)(C.bp_unpin)) != 0
		if buf != nil {
			buffers.Put(buf)
		}
		return ok
	}
	var owner *pinnedInput
	select {
	case owner = <-idleInputs:
	default:
		owner = new(pinnedInput)
		owner.key = cgo.NewHandle(owner)
	}
	owner.buf = buf
	owner.pin.Pin(unsafe.SliceData(data))
	return C.bp_path_input(p.ptr, C.uint8_t(kind), C.uint32_t(id), bytesPtr(data),
		C.size_t(len(data)), C.size_t(cap(data)), C.uintptr_t(owner.key), (C.bp_release)(C.bp_unpin)) != 0
}

// Rust drops the final reference, possibly after the path has closed.
//
//export bp_unpin
func bp_unpin(key C.uintptr_t) {
	owner := cgo.Handle(key).Value().(*pinnedInput)
	owner.pin.Unpin()
	if owner.buf != nil {
		buffers.Put(owner.buf)
		owner.buf = nil
	}
	select {
	case idleInputs <- owner:
	default:
		owner.key.Delete()
	}
}

// A queued frame owns either a small Go copy or a large Rust allocation.
// Only the consumer releases it, even on shutdown.
type frame struct {
	kind        byte
	shortRecord bool
	ordered     bool
	loss        bool
	id          uint32
	owner       *C.bp_frame
	buf         *frameBuffer
	head        *byte
	headLen     uint32
	data        []byte
}

// Only split frames have a separate header. Its length is checked at
// dispatch and its backing storage lives as long as the Rust frame.
func (f frame) header() []byte {
	return unsafe.Slice(f.head, int(f.headLen))
}

func (f frame) release() {
	if f.buf != nil {
		buffers.Put(f.buf)
		return
	}
	C.bp_frame_done(f.owner, nil, 0, false, false)
}

func (p *nativePath) complete(f *frame, ok bool) {
	if f.buf != nil {
		buffers.Put(f.buf)
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	C.bp_frame_done(f.owner, p.ptr, C.uint32_t(f.id), C.bool(ok), C.bool(f.loss))
}

// Rust retains ownership on rejection. Never do network I/O on Tokio threads.
//
//export bp_deliver
func bp_deliver(key C.uint64_t, kind C.uint8_t, id C.uint32_t, owner *C.bp_frame, header unsafe.Pointer, k C.size_t, data unsafe.Pointer, n C.size_t) C.int {
	v, ok := routes.Load(uint64(key))
	if !ok || k > maxFrame || n > maxFrame-k {
		return 0
	}
	p := v.(*path)
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.ctx.Err() != nil {
		return 0
	}
	switch kind {
	case C.BP_CLOSE:
		p.stop()
	case accepted, rejected:
		if wait, ok := p.pending.LoadAndDelete(uint32(id)); ok {
			wait.(chan bool) <- kind == accepted
		}
	case uni, bidi, C.BP_SHORT_UNI, C.BP_ORDERED_UNI, datagram:
		short := kind == C.BP_SHORT_UNI
		ordered := kind == C.BP_ORDERED_UNI
		if short || ordered {
			kind = uni
		}
		f := frame{
			shortRecord: short, ordered: ordered,
			kind: byte(kind), id: uint32(id), owner: owner,
			head: (*byte)(header), headLen: uint32(k),
			data: unsafe.Slice((*byte)(data), int(n)),
		}
		if owner == nil {
			// Rust lends these views only until dispatch returns.
			f.buf = takeBuffer()
			f.buf.Grow(int(k + n))
			f.buf.Write(f.header())
			f.buf.Write(f.data)
			f.head, f.headLen, f.data = nil, 0, f.buf.Bytes()
		}
		select {
		case p.out <- f:
		default:
			if f.buf != nil {
				buffers.Put(f.buf)
			}
			return 0
		}
	default:
		return 0
	}
	return 1
}
