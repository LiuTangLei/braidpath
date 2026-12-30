//! The entire unsafe boundary between cgo and the safe BraidPath library.
//! Go keeps an opaque site handle while its Caddy UsagePool entry is live.
//! Each path is read under a Go read lock, then destroyed under the write
//! lock. Payloads have their own lifetime, independent of path and site.
#![deny(unsafe_op_in_unsafe_fn)]

use braidpath::{Event, Gateway, Ingress, StreamKind};
use bytes::Bytes;
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    ptr, slice, str,
};

// See h3/native.h. A path key is an integer, never a Go pointer.
const CLOSE: u8 = 0;
const DATAGRAM: u8 = 1;
const UNI: u8 = 2;
const BIDI: u8 = 3;
const ACCEPTED: u8 = 4;
const REJECTED: u8 = 5;
const SHORT_UNI: u8 = 6;
const ORDERED_UNI: u8 = 7;

// Below this size copying the entire frame costs less than keeping its
// foreign owner live across the asynchronous handoff.
const COPY_LIMIT: usize = 4096;

#[unsafe(no_mangle)]
extern "C" fn bp_copy_limit() -> usize {
    COPY_LIMIT
}

type Dispatch = extern "C" fn(u64, u8, u32, *mut Frame, *const u8, usize, *const u8, usize) -> i32;
type Release = extern "C" fn(usize);

// Go pins only the backing array, never a slice header or an object containing
// Go pointers. The integer handle keeps its Pinner alive through our last clone.
struct Pinned {
    data: *const u8,
    len: usize,
    handle: usize,
    release: Release,
}

// SAFETY: the Go producer relinquishes all writes until release. The pin is
// independent of the goroutine that created it and can be released from Tokio.
unsafe impl Send for Pinned {}

impl AsRef<[u8]> for Pinned {
    fn as_ref(&self) -> &[u8] {
        // SAFETY: bp_path_input checks the non-empty, pinned array's bounds.
        // The slice borrows its owner and release happens only on final drop.
        unsafe { slice::from_raw_parts(self.data, self.len) }
    }
}

impl Drop for Pinned {
    fn drop(&mut self) {
        (self.release)(self.handle);
    }
}

// Small frames are borrowed only during dispatch. On successful enqueue Go
// owns a large frame's box even if the originating Tokio future is canceled.
struct Frame {
    header: Bytes,
    data: Bytes,
}

fn deliver(dispatch: Dispatch, key: u64, event: Event) -> bool {
    let (kind, id, frame) = match event {
        Event::Close => (CLOSE, 0, None),
        Event::Datagram(data) => (
            DATAGRAM,
            0,
            Some(Frame {
                header: Bytes::new(),
                data,
            }),
        ),
        Event::Stream {
            id,
            kind,
            header,
            data,
        } => (
            match kind {
                StreamKind::Bidi => BIDI,
                StreamKind::Uni => UNI,
                StreamKind::ShortUni => SHORT_UNI,
                StreamKind::OrderedUni => ORDERED_UNI,
            },
            id,
            Some(Frame { header, data }),
        ),
        Event::Receipt { id, accepted } => (if accepted { ACCEPTED } else { REJECTED }, id, None),
    };
    let Some(frame) = frame else {
        return dispatch(
            key,
            kind,
            id,
            ptr::null_mut(),
            ptr::null(),
            0,
            ptr::null(),
            0,
        ) != 0;
    };
    let header = data_ptr(&frame.header);
    let data = data_ptr(&frame.data);
    let (k, n) = (frame.header.len(), frame.data.len());
    if k + n <= COPY_LIMIT {
        return dispatch(key, kind, id, ptr::null_mut(), header, k, data, n) != 0;
    }
    // Transfer ownership before the callback. A fast consumer can finish
    // on another thread before dispatch itself returns.
    let owner = Box::into_raw(Box::new(frame));
    if dispatch(key, kind, id, owner, header, k, data, n) == 0 {
        // SAFETY: a rejected callback did not enqueue or retain the frame.
        drop(unsafe { Box::from_raw(owner) });
        return false;
    }
    true
}

fn data_ptr(bytes: &[u8]) -> *const u8 {
    if bytes.is_empty() {
        ptr::null()
    } else {
        bytes.as_ptr()
    }
}

// A Rust panic must never unwind through Caddy's stack.
fn boundary<T: Default>(call: impl FnOnce() -> T) -> T {
    catch_unwind(AssertUnwindSafe(call)).unwrap_or_default()
}

#[unsafe(no_mangle)]
unsafe extern "C" fn bp_site_new(config: *const u8, len: usize) -> *mut Gateway {
    boundary(|| {
        if config.is_null() || len == 0 {
            return ptr::null_mut();
        }
        // SAFETY: cgo pins the serialized services for this call.
        let config = unsafe { slice::from_raw_parts(config, len) };
        Gateway::new(config).map_or(ptr::null_mut(), |g| Box::into_raw(Box::new(g)))
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn bp_site_free(site: *mut Gateway) {
    if !site.is_null() {
        // SAFETY: called once at the last UsagePool release.
        boundary(|| drop(unsafe { Box::from_raw(site) }));
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn bp_path_new(
    site: *const Gateway,
    key: u64,
    peer: *const u8,
    peer_len: usize,
    request: *const u8,
    request_len: usize,
    dispatch: Dispatch,
) -> *mut Ingress {
    boundary(|| {
        if site.is_null() || peer.is_null() || request.is_null() || request_len > 4096 {
            return ptr::null_mut();
        }
        // SAFETY: the caller holds its site reference and both byte slices
        // throughout open(). The callback captures only a number and code.
        let (site, peer, request) = unsafe {
            (
                &*site,
                slice::from_raw_parts(peer, peer_len),
                slice::from_raw_parts(request, request_len),
            )
        };
        let Ok(peer) = str::from_utf8(peer) else {
            return ptr::null_mut();
        };
        let path = site.open(peer, request, move |event| deliver(dispatch, key, event));
        path.map_or(ptr::null_mut(), |p| Box::into_raw(Box::new(p)))
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn bp_path_stats(
    path: *const Ingress,
    sent: u64,
    lost: u64,
    cwnd: u64,
    rtt_us: u64,
    datagram_limit: u64,
) -> u64 {
    boundary(|| {
        // SAFETY: the dispatch loop owns the path until it detaches.
        unsafe { path.as_ref() }.map_or(0, |path| {
            path.packet_stats(sent, lost, cwnd, rtt_us, datagram_limit)
        })
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn bp_path_input(
    path: *const Ingress,
    kind: u8,
    id: u32,
    data: *const u8,
    len: usize,
    capacity: usize,
    handle: usize,
    release: Release,
) -> i32 {
    boundary(|| {
        // An input with a handle must return the pin even on rejection.
        let owner = (handle != 0).then(|| Pinned {
            data,
            len,
            handle,
            release,
        });
        if path.is_null() || data.is_null() || len == 0 || len > 128 * 1024 || len > capacity {
            return false;
        }
        // SAFETY: the caller holds the path read lock until we return. The
        // payload pin belongs to owner and can outlive that lock and the path.
        let path = unsafe { &*path };
        let (bytes, capacity) = if let Some(owner) = owner {
            (Bytes::from_owner(owner), capacity)
        } else {
            if len > COPY_LIMIT {
                return false;
            }
            // SAFETY: cgo keeps this array valid until the call returns.
            // Only the exact copy will occupy receive credit in the queue.
            let input = unsafe { slice::from_raw_parts(data, len) };
            (Bytes::copy_from_slice(input), len)
        };
        match kind {
            DATAGRAM => path.datagram(bytes),
            UNI | BIDI => path.stream((kind == BIDI).then_some(id), bytes, capacity),
            _ => false,
        }
    })
    .into()
}

#[unsafe(no_mangle)]
unsafe extern "C" fn bp_frame_done(
    owner: *mut Frame,
    path: *const Ingress,
    id: u32,
    ok: bool,
    loss: bool,
) {
    boundary(|| {
        if !owner.is_null() {
            // SAFETY: exactly one consumer returns the large frame, possibly
            // after cancellation. Copied frames never transfer a Rust box.
            drop(unsafe { Box::from_raw(owner) });
        }
        if !path.is_null() {
            // SAFETY: a stream writer holds its path read lock for this call.
            unsafe { &*path }.complete(id, ok, loss);
        }
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn bp_path_free(path: *mut Ingress) {
    if !path.is_null() {
        // SAFETY: the Go write lock excludes concurrent input and invalidates
        // the handle before releasing the lock.
        boundary(|| drop(unsafe { Box::from_raw(path) }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    static DATA: &[u8] = &[3; COPY_LIMIT + 1];

    thread_local! {
        static RELEASED: Cell<usize> = const { Cell::new(0) };
        static QUEUED: Cell<*mut Frame> = const { Cell::new(ptr::null_mut()) };
    }

    extern "C" fn release(_: usize) {
        RELEASED.set(RELEASED.get() + 1);
    }

    extern "C" fn enqueue(
        _: u64,
        kind: u8,
        _: u32,
        owner: *mut Frame,
        head: *const u8,
        k: usize,
        data: *const u8,
        n: usize,
    ) -> i32 {
        if head != DATA.as_ptr() || k != 4 || data != DATA[4..].as_ptr() {
            return 0;
        }
        if k + n == COPY_LIMIT {
            return owner.is_null().into();
        }
        if kind != SHORT_UNI || k + n != COPY_LIMIT + 1 || owner.is_null() {
            return 0;
        }
        QUEUED.set(owner);
        1
    }

    #[test]
    fn shared_views_live_through_queued_write_and_rejection() {
        let bytes = || {
            Bytes::from_owner(Pinned {
                data: DATA.as_ptr(),
                len: DATA.len(),
                handle: 1,
                release,
            })
        };
        let mut data = bytes();
        let header = data.split_to(4);
        // Accept only if both pointers still refer to the original input.
        assert!(deliver(
            enqueue,
            1,
            Event::Stream {
                id: 3,
                kind: StreamKind::ShortUni,
                header,
                data
            }
        ));
        assert_eq!(RELEASED.get(), 0);
        let owner = QUEUED.replace(ptr::null_mut());
        assert!(!owner.is_null());
        // SAFETY: take back the single frame queued above, after detachment.
        unsafe { bp_frame_done(owner, ptr::null(), 3, false, false) };
        assert_eq!(RELEASED.get(), 1);
        // A datagram has no header so this callback rejects it immediately.
        assert!(!deliver(enqueue, 1, Event::Datagram(bytes())));
        assert_eq!(RELEASED.get(), 2);
        // The cutoff includes both parts. No box or pin survives dispatch.
        let mut data = bytes().slice(..COPY_LIMIT);
        let header = data.split_to(4);
        assert!(deliver(
            enqueue,
            1,
            Event::Stream {
                id: 4,
                kind: StreamKind::Uni,
                header,
                data
            }
        ));
        assert_eq!(RELEASED.get(), 3);
    }
}
