//! Reuse only the common bulk TCP allocations. Each worker keeps at most
//! eight empty buffers of each size and never waits for another worker.
use super::{stream, wire};
use bytes::Bytes;
use std::cell::RefCell;

pub(super) const READ_CHUNK: usize = 64 * 1024;
const BODY: usize = stream::RELIABLE_SEGMENT;
const FRAMED: usize = stream::RELIABLE_PAYLOAD + wire::NATIVE_HEADER;
const PER_SIZE: usize = 8;

thread_local! {
    static FREE: RefCell<[Vec<Vec<u8>>; 3]> = const { RefCell::new([const { Vec::new() }; 3]) };
}

fn slot(size: usize) -> Option<usize> {
    match size {
        READ_CHUNK => Some(0),
        BODY => Some(1),
        FRAMED => Some(2),
        _ => None,
    }
}

pub(super) fn take(size: usize) -> Vec<u8> {
    if let Some(i) = slot(size)
        && let Some(bytes) = FREE.with(|pool| pool.borrow_mut()[i].pop())
    {
        return bytes;
    }
    Vec::with_capacity(size)
}

pub(super) fn recycle(mut bytes: Vec<u8>) {
    if let Some(i) = slot(bytes.capacity()) {
        bytes.clear();
        // The last QUIC slice can also be dropped during thread teardown.
        let _ = FREE.try_with(|pool| {
            let mut pool = pool.borrow_mut();
            if pool[i].len() < PER_SIZE {
                pool[i].push(bytes);
            }
        });
    }
}

// QUIC can retain slices for retransmission after the H3 write returns.
// Reclaim the allocation only when the final reference goes away.
struct Framed(Vec<u8>);

impl AsRef<[u8]> for Framed {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for Framed {
    fn drop(&mut self) {
        recycle(std::mem::take(&mut self.0));
    }
}

pub(super) fn into_native(bytes: Vec<u8>) -> Bytes {
    if bytes.capacity() == FRAMED {
        Bytes::from_owner(Framed(bytes))
    } else {
        bytes.into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_last_slice_releases_the_frame() {
        let frame = into_native(vec![42; FRAMED]);
        let address = frame.as_ptr();
        let tail = frame.slice(FRAMED - 1..);
        drop(frame);
        let other = take(FRAMED);
        assert_ne!(other.as_ptr(), address);
        assert_eq!(&tail[..], &[42]);
        drop(tail);
        let reused = take(FRAMED);
        assert_eq!(reused.as_ptr(), address);
        assert!(reused.is_empty());
    }

    #[test]
    fn only_exact_bulk_sizes_are_cached_and_each_has_a_limit() {
        for size in [BODY, READ_CHUNK, FRAMED, BODY - 1] {
            for _ in 0..PER_SIZE + 3 {
                recycle(vec![1; size]);
            }
        }
        FREE.with(|pool| {
            for buffers in pool.borrow().iter() {
                assert_eq!(buffers.len(), PER_SIZE);
            }
        });
        for size in [BODY, READ_CHUNK, FRAMED] {
            let bytes = take(size);
            assert!(bytes.is_empty());
            assert_eq!(bytes.capacity(), size);
        }
    }
}
