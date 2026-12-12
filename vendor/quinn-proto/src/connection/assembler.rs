use std::{
    cmp::{max, Ordering},
    collections::{BinaryHeap, VecDeque},
    mem,
};

use bytes::{Buf, Bytes, BytesMut};

use crate::range_set::RangeSet;

/// Most STREAM frames arrive in offset order. Keep those runs in a FIFO,
/// sharing its allocation with the heap used for reordering and overlaps.
#[derive(Debug)]
enum Chunks {
    Sorted(VecDeque<Buffer>),
    Reordered(BinaryHeap<Buffer>),
}

impl Default for Chunks {
    fn default() -> Self {
        Self::Sorted(VecDeque::new())
    }
}

impl Chunks {
    fn len(&self) -> usize {
        match self {
            Self::Sorted(q) => q.len(),
            Self::Reordered(heap) => heap.len(),
        }
    }

    fn clear(&mut self) {
        match self {
            Self::Sorted(q) => q.clear(),
            Self::Reordered(heap) => {
                heap.clear();
                *self = Self::Sorted(mem::take(heap).into_vec().into());
            }
        }
    }

    fn push(&mut self, chunk: Buffer) {
        if let Self::Sorted(q) = self {
            if q.back()
                .is_none_or(|last| last.offset + last.bytes.len() as u64 <= chunk.offset)
            {
                q.push_back(chunk);
                return;
            }
            let buffers: Vec<_> = mem::take(q).into();
            *self = Self::Reordered(BinaryHeap::from(buffers));
        }
        if let Self::Reordered(heap) = self {
            heap.push(chunk);
        }
    }

    fn peek(&self) -> Option<&Buffer> {
        match self {
            Self::Sorted(q) => q.front(),
            Self::Reordered(heap) => heap.peek(),
        }
    }

    fn pop(&mut self) -> Option<Buffer> {
        match self {
            Self::Sorted(q) => q.pop_front(),
            Self::Reordered(heap) => {
                let first = heap.pop();
                if heap.is_empty() {
                    *self = Self::Sorted(mem::take(heap).into_vec().into());
                }
                first
            }
        }
    }

    fn into_ordered(self) -> Vec<Buffer> {
        match self {
            Self::Sorted(q) => q.into(),
            Self::Reordered(heap) => {
                let mut chunks = heap.into_sorted_vec();
                chunks.reverse();
                chunks
            }
        }
    }
}

/// Helper to assemble unordered stream frames into an ordered stream
#[derive(Debug, Default)]
pub(super) struct Assembler {
    state: State,
    data: Chunks,
    /// Total number of buffered bytes, including duplicates in ordered mode.
    buffered: usize,
    /// Estimated number of allocated bytes, will never be less than `buffered`.
    allocated: usize,
    /// Number of bytes read by the application. When only ordered reads have been used, this is the
    /// length of the contiguous prefix of the stream which has been consumed by the application,
    /// aka the stream offset.
    bytes_read: u64,
    end: u64,
}

impl Assembler {
    pub(super) fn new() -> Self {
        Self::default()
    }

    /// Reset to the initial state
    pub(super) fn reinit(&mut self) {
        let old_data = mem::take(&mut self.data);
        *self = Self::default();
        self.data = old_data;
        self.data.clear();
    }

    pub(super) fn ensure_ordering(&mut self, ordered: bool) -> Result<(), IllegalOrderedRead> {
        if ordered && !self.state.is_ordered() {
            return Err(IllegalOrderedRead);
        } else if !ordered && self.state.is_ordered() {
            // Enter unordered mode
            if self.data.len() != 0 {
                // Get rid of possible duplicates
                self.defragment();
            }
            let mut recvd = RangeSet::new();
            recvd.insert(0..self.bytes_read);
            let (first, second) = match &self.data {
                Chunks::Sorted(q) => q.as_slices(),
                Chunks::Reordered(heap) => (heap.as_slice(), &[][..]),
            };
            for chunk in first.iter().chain(second) {
                recvd.insert(chunk.offset..chunk.offset + chunk.bytes.len() as u64);
            }
            self.state = State::Unordered { recvd };
        }
        Ok(())
    }

    /// Get the next chunk
    pub(super) fn read(&mut self, max_length: usize, ordered: bool) -> Option<Chunk> {
        loop {
            if ordered && self.data.peek()?.offset > self.bytes_read {
                return None;
            }
            let mut chunk = self.data.pop()?;
            if ordered {
                if chunk.offset + chunk.bytes.len() as u64 <= self.bytes_read {
                    // Next chunk is useless as the read index is beyond its end
                    self.buffered -= chunk.bytes.len();
                    self.allocated -= chunk.allocation_size;
                    continue;
                }

                // Determine `start` and `len` of the slice of useful data in chunk
                let start = (self.bytes_read - chunk.offset) as usize;
                if start > 0 {
                    chunk.bytes.advance(start);
                    chunk.offset += start as u64;
                    self.buffered -= start;
                }
            }

            return Some(if max_length < chunk.bytes.len() {
                self.bytes_read += max_length as u64;
                let offset = chunk.offset;
                chunk.offset += max_length as u64;
                self.buffered -= max_length;
                let bytes = chunk.bytes.split_to(max_length);
                match &mut self.data {
                    Chunks::Sorted(q) => q.push_front(chunk),
                    Chunks::Reordered(heap) => heap.push(chunk),
                }
                Chunk::new(offset, bytes)
            } else {
                self.bytes_read += chunk.bytes.len() as u64;
                self.buffered -= chunk.bytes.len();
                self.allocated -= chunk.allocation_size;
                Chunk::new(chunk.offset, chunk.bytes)
            });
        }
    }

    /// Copy fragmented chunk data to new chunks backed by a single buffer
    ///
    /// This makes sure we're not unnecessarily holding on to many larger allocations.
    /// We merge contiguous chunks in the process of doing so.
    fn defragment(&mut self) {
        self.defragment_retaining_large_chunks(true);
    }

    /// Span bound for the current unread extent
    ///
    /// Flow control limits `end - bytes_read` to the receive window, so this
    /// scales with the window rather than with anything a peer sends for free.
    /// In unordered mode `bytes_read` counts bytes, so the extent is an upper
    /// bound that is still limited by the window.
    fn max_chunks(&self) -> usize {
        let extent = self.end.saturating_sub(self.bytes_read);
        MAX_CHUNKS.max(usize::try_from(extent / BYTES_PER_EXTRA_CHUNK).unwrap_or(usize::MAX))
    }

    fn defragment_retaining_large_chunks(&mut self, retain_large: bool) {
        // Chunks smaller than min_chunk_size are merged regardless of fragmentation
        let min_chunk_size = max(
            self.buffered.div_ceil(self.max_chunks()),
            MIN_RETAINED_CHUNK_SIZE,
        );
        let new = Chunks::Sorted(VecDeque::with_capacity(self.data.len()));
        let mut buffers = mem::replace(&mut self.data, new).into_ordered();
        self.buffered = 0;
        let mut fragmented_buffered = 0;
        // Ordered reads may leave overlapping retransmissions behind the read
        // cursor. Clip that consumed prefix before switching to unordered reads.
        // In unordered mode bytes_read is a count, not a contiguous cursor.
        let mut offset = if self.state.is_ordered() {
            self.bytes_read
        } else {
            0
        };
        for chunk in &mut buffers {
            chunk.try_mark_defragment(offset);
            let size = chunk.bytes.len();
            offset = chunk.offset + size as u64;
            self.buffered += size;
            if !retain_large || !chunk.defragmented || size < min_chunk_size {
                fragmented_buffered += size;
            }
        }
        self.allocated = self.buffered;
        let mut buffer = BytesMut::with_capacity(fragmented_buffered);
        let mut offset = 0;
        for chunk in buffers {
            // bytes might be empty after try_mark_defragment
            if chunk.bytes.is_empty() {
                continue;
            }
            // Flush copied bytes before retaining a larger chunk so that
            // compaction also restores FIFO order after reordering.
            let keep = retain_large && chunk.defragmented && chunk.bytes.len() >= min_chunk_size;
            if keep || chunk.offset != offset + buffer.len() as u64 {
                if !buffer.is_empty() {
                    self.data
                        .push(Buffer::new_defragmented(offset, buffer.split().freeze()));
                }
                offset = chunk.offset;
            }
            if keep {
                self.data.push(chunk);
            } else {
                buffer.extend_from_slice(&chunk.bytes);
            }
        }
        if !buffer.is_empty() {
            self.data
                .push(Buffer::new_defragmented(offset, buffer.split().freeze()));
        }
    }

    // Note: If a packet contains many frames from the same stream, the estimated over-allocation
    // will be much higher because we are counting the same allocation multiple times.
    pub(super) fn insert(
        &mut self,
        mut offset: u64,
        mut bytes: Bytes,
        allocation_size: usize,
    ) -> Result<(), TooManyChunks> {
        debug_assert!(
            bytes.len() <= allocation_size,
            "allocation_size less than bytes.len(): {:?} < {:?}",
            allocation_size,
            bytes.len()
        );
        self.end = self.end.max(offset + bytes.len() as u64);
        if let State::Unordered { ref mut recvd } = self.state {
            // Discard duplicate data
            for duplicate in recvd.replace(offset..offset + bytes.len() as u64) {
                if duplicate.start > offset {
                    let buffer = Buffer::new(
                        offset,
                        bytes.split_to((duplicate.start - offset) as usize),
                        allocation_size,
                    );
                    self.buffered += buffer.bytes.len();
                    self.allocated += buffer.allocation_size;
                    self.data.push(buffer);
                    offset = duplicate.start;
                }
                bytes.advance((duplicate.end - offset) as usize);
                offset = duplicate.end;
            }
        } else if offset < self.bytes_read {
            if (offset + bytes.len() as u64) <= self.bytes_read {
                return Ok(());
            } else {
                let diff = self.bytes_read - offset;
                offset += diff;
                bytes.advance(diff as usize);
            }
        }

        // No early return when empty: the dedup loop above may already have pushed chunks.
        if !bytes.is_empty() {
            let buffer = Buffer::new(offset, bytes, allocation_size);
            self.buffered += buffer.bytes.len();
            self.allocated += buffer.allocation_size;
            self.data.push(buffer);
        }
        // `self.buffered` also counts duplicate bytes, therefore we use
        // `self.end - self.bytes_read` as an upper bound of buffered unique
        // bytes. This will cause a defragmentation if the amount of duplicate
        // bytes exceedes a proportion of the receive window size.
        let buffered = self.buffered.min((self.end - self.bytes_read) as usize);
        let over_allocation = self.allocated - buffered;
        // Rationale: on the one hand, we want to defragment rarely, ideally never
        // in non-pathological scenarios. However, a pathological or malicious
        // peer could send us one-byte frames, and since we use reference-counted
        // buffers in order to prevent copying, this could result in keeping a lot
        // of memory allocated. This limits over-allocation in proportion to the
        // buffered data. The constants are chosen somewhat arbitrarily and try to
        // balance between defragmentation overhead and over-allocation.
        let threshold = 32768.max(buffered * 3 / 2);
        // Small gapped frames hold over-allocation below the threshold, so bound the count too.
        let max_chunks = self.max_chunks();
        if over_allocation > threshold || self.data.len() > 2 * max_chunks {
            self.defragment();
            if self.data.len() > max_chunks {
                // Retained large chunks can split contiguous data into many
                // buffers. Only reject after coalescing to actual byte spans;
                // mixed frame sizes and TCP backpressure are not stream gaps.
                self.defragment_retaining_large_chunks(false);
                if self.data.len() > max_chunks {
                    tracing::warn!(
                        target: "braidpath::quinn",
                        spans = self.data.len(),
                        max_chunks,
                        unread_extent = self.end.saturating_sub(self.bytes_read),
                        buffered = self.buffered,
                        "rejecting stream data with too many disjoint spans"
                    );
                    return Err(TooManyChunks);
                }
            }
        }

        Ok(())
    }

    /// Number of bytes consumed by the application
    pub(super) fn bytes_read(&self) -> u64 {
        self.bytes_read
    }

    /// Discard all buffered data
    pub(super) fn clear(&mut self) {
        self.data.clear();
        self.buffered = 0;
        self.allocated = 0;
    }
}

/// A chunk of data from the receive stream
#[derive(Debug, PartialEq, Eq)]
pub struct Chunk {
    /// The offset in the stream
    pub offset: u64,
    /// The contents of the chunk
    pub bytes: Bytes,
}

impl Chunk {
    fn new(offset: u64, bytes: Bytes) -> Self {
        Self { offset, bytes }
    }
}

#[derive(Debug, Eq)]
struct Buffer {
    offset: u64,
    bytes: Bytes,
    /// Size of the allocation behind `bytes`, if `defragmented == false`.
    /// Otherwise this will be set to `bytes.len()` by `try_mark_defragment`.
    /// Will never be less than `bytes.len()`.
    allocation_size: usize,
    defragmented: bool,
}

impl Buffer {
    /// Constructs a new fragmented Buffer
    fn new(offset: u64, bytes: Bytes, allocation_size: usize) -> Self {
        Self {
            offset,
            bytes,
            allocation_size,
            defragmented: false,
        }
    }

    /// Constructs a new defragmented Buffer
    fn new_defragmented(offset: u64, bytes: Bytes) -> Self {
        let allocation_size = bytes.len();
        Self {
            offset,
            bytes,
            allocation_size,
            defragmented: true,
        }
    }

    /// Discards data before `offset` and flags `self` as defragmented if it has good utilization
    fn try_mark_defragment(&mut self, offset: u64) {
        let duplicate = offset.saturating_sub(self.offset) as usize;
        self.offset = self.offset.max(offset);
        if duplicate >= self.bytes.len() {
            // All bytes are duplicate
            self.bytes = Bytes::new();
            self.defragmented = true;
            self.allocation_size = 0;
            return;
        }
        self.bytes.advance(duplicate);
        // Make sure that fragmented buffers with high utilization become defragmented and
        // defragmented buffers remain defragmented
        self.defragmented = self.defragmented || self.bytes.len() * 6 / 5 >= self.allocation_size;
        if self.defragmented {
            // Make sure that defragmented buffers do not contribute to over-allocation
            self.allocation_size = self.bytes.len();
        }
    }
}

impl Ord for Buffer {
    // Invert ordering based on offset (max-heap, min offset first),
    // prioritize longer chunks at the same offset.
    fn cmp(&self, other: &Self) -> Ordering {
        self.offset
            .cmp(&other.offset)
            .reverse()
            .then(self.bytes.len().cmp(&other.bytes.len()))
    }
}

impl PartialOrd for Buffer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Buffer {
    fn eq(&self, other: &Self) -> bool {
        (self.offset, self.bytes.len()) == (other.offset, other.bytes.len())
    }
}

#[derive(Debug, Default)]
enum State {
    #[default]
    Ordered,
    Unordered {
        /// The set of offsets that have been received from the peer, including portions not yet
        /// read by the application.
        recvd: RangeSet,
    },
}

impl State {
    fn is_ordered(&self) -> bool {
        matches!(self, Self::Ordered)
    }
}

/// Error indicating that an ordered read was performed on a stream after an unordered read
#[derive(Debug)]
pub struct IllegalOrderedRead;

/// Error indicating that too many chunks are buffered due to maliciously small/gapped frames
#[derive(Debug)]
pub(crate) struct TooManyChunks;

/// Minimum bound on the number of distinct spans kept for a stream
///
/// Independent of how much memory those spans over-allocate. A frame is rejected only
/// if compaction cannot get the count back down to the larger of this and
/// [`BYTES_PER_EXTRA_CHUNK`]-scaled unread extent.
const MAX_CHUNKS: usize = 1024;

/// Unread stream bytes that earn one span beyond [`MAX_CHUNKS`]
///
/// Alternating lost and received 1200-byte stream frames leave about one span per
/// 2.4 KB of flight. This illustrative loss pattern can exceed a fixed bound in
/// a large receive window; it is not a bound on all legitimate frame patterns.
/// Allowing one span per KiB covers this regression while bounding span metadata
/// in proportion to flow-control credit, including for high-offset sparse frames.
const BYTES_PER_EXTRA_CHUNK: u64 = 1024;

/// Minimum size of a defragmented chunk that is retained without coalescing.
///
/// Chunks below this size will be copied on every compaction. 128 bytes balances
/// being cheap to copy while reducing the overhead of many small buffer nodes.
const MIN_RETAINED_CHUNK_SIZE: usize = 128;

#[cfg(test)]
mod test {
    use super::*;
    use assert_matches::assert_matches;

    /// Compaction trigger at the minimum span bound; `insert` compacts past twice
    /// the current bound so mergeable floods cannot force one defragment per frame.
    const COMPACT_THRESHOLD: usize = 2 * MAX_CHUNKS;

    #[test]
    fn assemble_ordered() {
        let mut x = Assembler::new();
        assert_matches!(next(&mut x, 32), None);
        x.insert(0, Bytes::from_static(b"123"), 3).unwrap();
        assert_matches!(next(&mut x, 1), Some(ref y) if &y[..] == b"1");
        assert_matches!(next(&mut x, 3), Some(ref y) if &y[..] == b"23");
        x.insert(3, Bytes::from_static(b"456"), 3).unwrap();
        assert_matches!(next(&mut x, 32), Some(ref y) if &y[..] == b"456");
        x.insert(6, Bytes::from_static(b"789"), 3).unwrap();
        x.insert(9, Bytes::from_static(b"10"), 2).unwrap();
        assert_matches!(next(&mut x, 32), Some(ref y) if &y[..] == b"789");
        assert_matches!(next(&mut x, 32), Some(ref y) if &y[..] == b"10");
        assert_matches!(next(&mut x, 32), None);
    }

    #[test]
    fn assemble_unordered() {
        let mut x = Assembler::new();
        x.ensure_ordering(false).unwrap();
        x.insert(3, Bytes::from_static(b"456"), 3).unwrap();
        assert_matches!(next(&mut x, 32), None);
        x.insert(0, Bytes::from_static(b"123"), 3).unwrap();
        assert_matches!(next(&mut x, 32), Some(ref y) if &y[..] == b"123");
        assert_matches!(next(&mut x, 32), Some(ref y) if &y[..] == b"456");
        assert_matches!(next(&mut x, 32), None);
    }

    #[test]
    fn assemble_duplicate() {
        let mut x = Assembler::new();
        x.insert(0, Bytes::from_static(b"123"), 3).unwrap();
        x.insert(0, Bytes::from_static(b"123"), 3).unwrap();
        assert_matches!(next(&mut x, 32), Some(ref y) if &y[..] == b"123");
        assert_matches!(next(&mut x, 32), None);
    }

    #[test]
    fn assemble_duplicate_compact() {
        let mut x = Assembler::new();
        x.insert(0, Bytes::from_static(b"123"), 3).unwrap();
        x.insert(0, Bytes::from_static(b"123"), 3).unwrap();
        x.defragment();
        assert_matches!(next(&mut x, 32), Some(ref y) if &y[..] == b"123");
        assert_matches!(next(&mut x, 32), None);
    }

    #[test]
    fn assemble_contained() {
        let mut x = Assembler::new();
        x.insert(0, Bytes::from_static(b"12345"), 5).unwrap();
        x.insert(1, Bytes::from_static(b"234"), 3).unwrap();
        assert_matches!(next(&mut x, 32), Some(ref y) if &y[..] == b"12345");
        assert_matches!(next(&mut x, 32), None);
    }

    #[test]
    fn assemble_contained_compact() {
        let mut x = Assembler::new();
        x.insert(0, Bytes::from_static(b"12345"), 5).unwrap();
        x.insert(1, Bytes::from_static(b"234"), 3).unwrap();
        x.defragment();
        assert_matches!(next(&mut x, 32), Some(ref y) if &y[..] == b"12345");
        assert_matches!(next(&mut x, 32), None);
    }

    #[test]
    fn assemble_contains() {
        let mut x = Assembler::new();
        x.insert(1, Bytes::from_static(b"234"), 3).unwrap();
        x.insert(0, Bytes::from_static(b"12345"), 5).unwrap();
        assert_matches!(next(&mut x, 32), Some(ref y) if &y[..] == b"12345");
        assert_matches!(next(&mut x, 32), None);
    }

    #[test]
    fn assemble_contains_compact() {
        let mut x = Assembler::new();
        x.insert(1, Bytes::from_static(b"234"), 3).unwrap();
        x.insert(0, Bytes::from_static(b"12345"), 5).unwrap();
        x.defragment();
        assert_matches!(next(&mut x, 32), Some(ref y) if &y[..] == b"12345");
        assert_matches!(next(&mut x, 32), None);
    }

    #[test]
    fn assemble_overlapping() {
        let mut x = Assembler::new();
        x.insert(0, Bytes::from_static(b"123"), 3).unwrap();
        x.insert(1, Bytes::from_static(b"234"), 3).unwrap();
        assert_matches!(next(&mut x, 32), Some(ref y) if &y[..] == b"123");
        assert_matches!(next(&mut x, 32), Some(ref y) if &y[..] == b"4");
        assert_matches!(next(&mut x, 32), None);
    }

    #[test]
    fn assemble_overlapping_compact() {
        let mut x = Assembler::new();
        x.insert(0, Bytes::from_static(b"123"), 4).unwrap();
        x.insert(1, Bytes::from_static(b"234"), 4).unwrap();
        x.defragment();
        assert_matches!(next(&mut x, 32), Some(ref y) if &y[..] == b"1234");
        assert_matches!(next(&mut x, 32), None);
    }

    #[test]
    fn assemble_complex() {
        let mut x = Assembler::new();
        x.insert(0, Bytes::from_static(b"1"), 1).unwrap();
        x.insert(2, Bytes::from_static(b"3"), 1).unwrap();
        x.insert(4, Bytes::from_static(b"5"), 1).unwrap();
        x.insert(0, Bytes::from_static(b"123456"), 6).unwrap();
        assert_matches!(next(&mut x, 32), Some(ref y) if &y[..] == b"123456");
        assert_matches!(next(&mut x, 32), None);
    }

    #[test]
    fn assemble_complex_compact() {
        let mut x = Assembler::new();
        x.insert(0, Bytes::from_static(b"1"), 1).unwrap();
        x.insert(2, Bytes::from_static(b"3"), 1).unwrap();
        x.insert(4, Bytes::from_static(b"5"), 1).unwrap();
        x.insert(0, Bytes::from_static(b"123456"), 6).unwrap();
        x.defragment();
        assert_matches!(next(&mut x, 32), Some(ref y) if &y[..] == b"123456");
        assert_matches!(next(&mut x, 32), None);
    }

    #[test]
    fn assemble_old() {
        let mut x = Assembler::new();
        x.insert(0, Bytes::from_static(b"1234"), 4).unwrap();
        assert_matches!(next(&mut x, 32), Some(ref y) if &y[..] == b"1234");
        x.insert(0, Bytes::from_static(b"1234"), 4).unwrap();
        assert_matches!(next(&mut x, 32), None);
    }

    #[test]
    fn compact() {
        let mut x = Assembler::new();
        x.insert(0, Bytes::from_static(b"abc"), 4).unwrap();
        x.insert(3, Bytes::from_static(b"def"), 4).unwrap();
        x.insert(9, Bytes::from_static(b"jkl"), 4).unwrap();
        x.insert(12, Bytes::from_static(b"mno"), 4).unwrap();
        x.defragment();
        assert_eq!(
            next_unordered(&mut x),
            Chunk::new(0, Bytes::from_static(b"abcdef"))
        );
        assert_eq!(
            next_unordered(&mut x),
            Chunk::new(9, Bytes::from_static(b"jklmno"))
        );
    }

    #[test]
    fn defrag_with_missing_prefix() {
        let mut x = Assembler::new();
        x.insert(3, Bytes::from_static(b"def"), 3).unwrap();
        x.defragment();
        assert_eq!(
            next_unordered(&mut x),
            Chunk::new(3, Bytes::from_static(b"def"))
        );
    }

    #[test]
    fn defrag_read_chunk() {
        let mut x = Assembler::new();
        x.insert(3, Bytes::from_static(b"def"), 4).unwrap();
        x.insert(0, Bytes::from_static(b"abc"), 4).unwrap();
        x.insert(7, Bytes::from_static(b"hij"), 4).unwrap();
        x.insert(11, Bytes::from_static(b"lmn"), 4).unwrap();
        x.defragment();
        assert_matches!(x.read(usize::MAX, true), Some(ref y) if &y.bytes[..] == b"abcdef");
        x.insert(5, Bytes::from_static(b"fghijklmn"), 9).unwrap();
        assert_matches!(x.read(usize::MAX, true), Some(ref y) if &y.bytes[..] == b"ghijklmn");
        x.insert(13, Bytes::from_static(b"nopq"), 4).unwrap();
        assert_matches!(x.read(usize::MAX, true), Some(ref y) if &y.bytes[..] == b"opq");
        x.insert(15, Bytes::from_static(b"pqrs"), 4).unwrap();
        assert_matches!(x.read(usize::MAX, true), Some(ref y) if &y.bytes[..] == b"rs");
        assert_matches!(x.read(usize::MAX, true), None);
    }

    #[test]
    fn unordered_happy_path() {
        let mut x = Assembler::new();
        x.ensure_ordering(false).unwrap();
        x.insert(0, Bytes::from_static(b"abc"), 3).unwrap();
        assert_eq!(
            next_unordered(&mut x),
            Chunk::new(0, Bytes::from_static(b"abc"))
        );
        assert_eq!(x.read(usize::MAX, false), None);
        x.insert(3, Bytes::from_static(b"def"), 3).unwrap();
        assert_eq!(
            next_unordered(&mut x),
            Chunk::new(3, Bytes::from_static(b"def"))
        );
        assert_eq!(x.read(usize::MAX, false), None);
    }

    #[test]
    fn unordered_dedup() {
        let mut x = Assembler::new();
        x.ensure_ordering(false).unwrap();
        x.insert(3, Bytes::from_static(b"def"), 3).unwrap();
        assert_eq!(
            next_unordered(&mut x),
            Chunk::new(3, Bytes::from_static(b"def"))
        );
        assert_eq!(x.read(usize::MAX, false), None);
        x.insert(0, Bytes::from_static(b"a"), 1).unwrap();
        x.insert(0, Bytes::from_static(b"abcdefghi"), 9).unwrap();
        x.insert(0, Bytes::from_static(b"abcd"), 4).unwrap();
        assert_eq!(
            next_unordered(&mut x),
            Chunk::new(0, Bytes::from_static(b"a"))
        );
        assert_eq!(
            next_unordered(&mut x),
            Chunk::new(1, Bytes::from_static(b"bc"))
        );
        assert_eq!(
            next_unordered(&mut x),
            Chunk::new(6, Bytes::from_static(b"ghi"))
        );
        assert_eq!(x.read(usize::MAX, false), None);
        x.insert(8, Bytes::from_static(b"ijkl"), 4).unwrap();
        assert_eq!(
            next_unordered(&mut x),
            Chunk::new(9, Bytes::from_static(b"jkl"))
        );
        assert_eq!(x.read(usize::MAX, false), None);
        x.insert(12, Bytes::from_static(b"mno"), 3).unwrap();
        assert_eq!(
            next_unordered(&mut x),
            Chunk::new(12, Bytes::from_static(b"mno"))
        );
        assert_eq!(x.read(usize::MAX, false), None);
        x.insert(2, Bytes::from_static(b"cde"), 3).unwrap();
        assert_eq!(x.read(usize::MAX, false), None);
    }

    #[test]
    fn chunks_dedup() {
        let mut x = Assembler::new();
        x.insert(3, Bytes::from_static(b"def"), 3).unwrap();
        assert_eq!(x.read(usize::MAX, true), None);
        x.insert(0, Bytes::from_static(b"a"), 1).unwrap();
        x.insert(1, Bytes::from_static(b"bcdefghi"), 9).unwrap();
        x.insert(0, Bytes::from_static(b"abcd"), 4).unwrap();
        assert_eq!(
            x.read(usize::MAX, true),
            Some(Chunk::new(0, Bytes::from_static(b"abcd")))
        );
        assert_eq!(
            x.read(usize::MAX, true),
            Some(Chunk::new(4, Bytes::from_static(b"efghi")))
        );
        assert_eq!(x.read(usize::MAX, true), None);
        x.insert(8, Bytes::from_static(b"ijkl"), 4).unwrap();
        assert_eq!(
            x.read(usize::MAX, true),
            Some(Chunk::new(9, Bytes::from_static(b"jkl")))
        );
        assert_eq!(x.read(usize::MAX, true), None);
        x.insert(12, Bytes::from_static(b"mno"), 3).unwrap();
        assert_eq!(
            x.read(usize::MAX, true),
            Some(Chunk::new(12, Bytes::from_static(b"mno")))
        );
        assert_eq!(x.read(usize::MAX, true), None);
        x.insert(2, Bytes::from_static(b"cde"), 3).unwrap();
        assert_eq!(x.read(usize::MAX, true), None);
    }

    #[test]
    fn unordered_switch_after_mixed_size_reordering_keeps_all_ranges() {
        let mut x = Assembler::new();
        x.insert(4, Bytes::from(vec![42; 512]), 512).unwrap();
        x.insert(0, Bytes::from_static(b"abcd"), 4).unwrap();
        x.ensure_ordering(false).unwrap();
        assert!(matches!(x.data, Chunks::Sorted(_)));
        x.insert(2, Bytes::from(vec![42; 514]), 514).unwrap();
        assert_eq!(x.read(1024, false).unwrap().bytes, &b"abcd"[..]);
        assert_eq!(x.read(1024, false).unwrap().bytes.len(), 512);
        assert!(x.read(1024, false).is_none());
        assert_eq!((x.buffered, x.allocated), (0, 0));
    }

    #[test]
    fn sorted_run_handles_partial_reads_gaps_and_reordering() {
        let mut x = Assembler::new();
        for (offset, bytes) in [(0, b"abc"), (3, b"def"), (9, b"jkl")] {
            x.insert(offset, Bytes::from_static(bytes), 8).unwrap();
        }
        assert!(matches!(x.data, Chunks::Sorted(_)));
        assert_eq!(x.read(2, true).unwrap().bytes, &b"ab"[..]);
        assert_eq!(x.read(8, true).unwrap().bytes, &b"c"[..]);
        assert_eq!(x.read(8, true).unwrap().bytes, &b"def"[..]);
        assert!(x.read(8, true).is_none());
        x.insert(6, Bytes::from_static(b"ghi"), 8).unwrap();
        x.insert(6, Bytes::from_static(b"ghij"), 8).unwrap();
        assert!(matches!(x.data, Chunks::Reordered(_)));
        assert_eq!(x.read(1, true).unwrap().bytes, &b"g"[..]);
        let mut rest = Vec::new();
        while let Some(chunk) = x.read(8, true) {
            rest.extend_from_slice(&chunk.bytes);
        }
        assert_eq!(&rest, b"hijkl");
        assert_eq!((x.buffered, x.allocated, x.bytes_read()), (0, 0, 12));
        assert!(matches!(x.data, Chunks::Sorted(_)));
    }

    #[test]
    fn ordered_eager_discard() {
        let mut x = Assembler::new();
        x.insert(0, Bytes::from_static(b"abc"), 3).unwrap();
        assert_eq!(x.data.len(), 1);
        assert_eq!(
            x.read(usize::MAX, true),
            Some(Chunk::new(0, Bytes::from_static(b"abc")))
        );
        x.insert(0, Bytes::from_static(b"ab"), 2).unwrap();
        assert_eq!(x.data.len(), 0);
        x.insert(2, Bytes::from_static(b"cd"), 2).unwrap();
        assert_eq!(
            x.data.peek(),
            Some(&Buffer::new(3, Bytes::from_static(b"d"), 2))
        );
    }

    #[test]
    fn ordered_insert_unordered_read() {
        let mut x = Assembler::new();
        x.insert(0, Bytes::from_static(b"abc"), 3).unwrap();
        x.insert(0, Bytes::from_static(b"abc"), 3).unwrap();
        x.ensure_ordering(false).unwrap();
        assert_eq!(
            x.read(3, false),
            Some(Chunk::new(0, Bytes::from_static(b"abc")))
        );
        assert_eq!(x.read(3, false), None);
    }

    #[test]
    fn ordered_prefix_is_not_replayed_when_switching_to_unordered_after_retransmission() {
        for tail in [false, true] {
            let mut x = Assembler::new();
            x.insert(0, Bytes::from_static(b"abcdefgh"), 8).unwrap();
            let replay = if tail {
                Bytes::from_static(b"efghijkl")
            } else {
                Bytes::from_static(b"efgh")
            };
            x.insert(4, replay.clone(), replay.len()).unwrap();
            assert_eq!(x.read(8, true).unwrap().bytes.as_ref(), b"abcdefgh");
            x.ensure_ordering(false).unwrap();
            if tail {
                let unread = x.read(usize::MAX, false).unwrap();
                assert_eq!(unread.offset, 8);
                assert_eq!(unread.bytes.as_ref(), b"ijkl");
            }
            assert!(
                x.read(usize::MAX, false).is_none(),
                "already consumed retransmission reached the EOF check"
            );
            assert_eq!(x.buffered, 0);
            assert_eq!(x.allocated, 0);
            assert_eq!(x.bytes_read, if tail { 12 } else { 8 });
        }
    }

    #[test]
    fn ordered_lossless_stream_is_not_rejected() {
        const FRAME_LEN: usize = 32;

        let mut x = Assembler::new();
        let data = Bytes::from(vec![0; FRAME_LEN]);
        let mut offset = 0u64;
        while offset < (2 * COMPACT_THRESHOLD * FRAME_LEN) as u64 {
            x.insert(offset, data.clone(), FRAME_LEN)
                .expect("contiguous lossless data must not be rejected");
            offset += FRAME_LEN as u64;
        }
    }

    #[test]
    fn defrag_respects_max_chunks_at_rounding_boundary() {
        let mut x = Assembler::new();
        let data = Bytes::from(vec![0; MIN_RETAINED_CHUNK_SIZE]);
        let mut offset = 0;
        // Fill with minimium sized chunks.
        for _ in 0..MAX_CHUNKS {
            x.insert(offset, data.clone(), data.len()).unwrap();
            offset += data.len() as u64;
        }
        // Add 1 extra chunk, defragment must coalesce the previous
        // chunks to stay within MAX_CHUNKS
        x.insert(offset, Bytes::from_static(b"x"), 1).unwrap();
        x.defragment();
        assert!(x.data.len() <= MAX_CHUNKS);
    }

    #[test]
    fn mixed_size_contiguous_backlog_is_not_a_gap_flood() {
        for missing_prefix in [false, true] {
            let mut assembler = Assembler::new();
            let mut expected = Vec::new();
            let mut offset = u64::from(missing_prefix);
            for i in 0..=COMPACT_THRESHOLD {
                // The large chunks survive normal compaction. Interleaved
                // small chunks used to push retained buffers over MAX_CHUNKS
                // even though the entire backlog covers one contiguous span.
                let size = if i < 1200 && i % 2 == 0 { 8192 } else { 128 };
                let bytes = vec![i as u8; size];
                expected.extend_from_slice(&bytes);
                assembler.insert(offset, bytes.into(), size).unwrap();
                offset += size as u64;
            }
            assert!(assembler.data.len() <= 2 * assembler.max_chunks());
            if missing_prefix {
                assert!(assembler.read(usize::MAX, true).is_none());
                assembler.insert(0, Bytes::from_static(b"x"), 1).unwrap();
                assert_eq!(assembler.read(1, true).unwrap().bytes, b"x"[..]);
            }
            let mut read = 0;
            while let Some(chunk) = assembler.read(usize::MAX, true) {
                assert_eq!(chunk.offset, read as u64 + u64::from(missing_prefix));
                let end = read + chunk.bytes.len();
                assert!(chunk.bytes == expected[read..end]);
                read = end;
            }
            assert_eq!(read, expected.len());
            assert_eq!(assembler.buffered, 0);
            assert_eq!(assembler.allocated, 0);
        }
    }

    #[test]
    fn lossy_long_flight_is_not_a_gap_flood() {
        // A 16 MiB window of 1200-byte frames with every other frame lost leaves
        // about 7,000 real holes, as dense loss on a long upload flight does.
        const FRAME_LEN: usize = 1200;
        const WINDOW: usize = 16 * 1024 * 1024;
        let frames = WINDOW / FRAME_LEN;
        let frame = |i: usize| Bytes::from(vec![(i % 251) as u8; FRAME_LEN]);
        let mut x = Assembler::new();
        for i in (1..frames).step_by(2) {
            x.insert((i * FRAME_LEN) as u64, frame(i), FRAME_LEN)
                .expect("holes left by packet loss within the window are not a flood");
        }
        x.defragment();
        assert!(x.data.len() > 4 * MAX_CHUNKS);
        // Retransmissions arrive and the stream drains in order.
        for i in (0..frames).step_by(2) {
            x.insert((i * FRAME_LEN) as u64, frame(i), FRAME_LEN)
                .unwrap();
        }
        let mut read = 0;
        while let Some(chunk) = x.read(usize::MAX, true) {
            assert_eq!(chunk.offset, read as u64);
            for (j, byte) in chunk.bytes.iter().enumerate() {
                assert_eq!(*byte, (((read + j) / FRAME_LEN) % 251) as u8);
            }
            read += chunk.bytes.len();
        }
        assert_eq!(read, frames * FRAME_LEN);
        assert_eq!((x.buffered, x.allocated), (0, 0));
    }

    #[test]
    fn gap_flood_is_bounded_across_a_large_window() {
        const WINDOW: u64 = 16 * 1024 * 1024;
        for ordered in [true, false] {
            let mut x = Assembler::new();
            x.ensure_ordering(ordered).unwrap();
            // Advertise the full extent first. Otherwise an ascending flood
            // is rejected near the 1,024-span floor without testing the larger
            // allowance an attacker can obtain with one high-offset frame.
            x.insert(WINDOW - 1, Bytes::from_static(b"x"), 1).unwrap();
            assert_eq!(x.max_chunks(), 16_384);
            let mut result = Ok(());
            let mut max_len = 0;
            for offset in (1..WINDOW - 1).step_by(512) {
                result = x.insert(offset, Bytes::from_static(b"gap"), 3);
                max_len = max_len.max(x.data.len());
                if result.is_err() {
                    break;
                }
            }
            assert_matches!(result, Err(TooManyChunks));
            let bound = x.max_chunks();
            assert_eq!(bound, 16_384);
            assert!(
                max_len <= 2 * bound + 1,
                "chunk count {max_len} exceeded {bound}"
            );
            assert!(
                max_len > bound,
                "did not exercise the scaled span allowance"
            );
        }
    }

    #[test]
    fn bounded_chunks_under_low_over_allocation() {
        // Gapped frames whose `allocation_size` equals their length hold
        // `over_allocation` at zero, so that trigger never fires.
        let mut x = Assembler::new();
        // Withhold offset 0 so an ordered reader can never drain anything.
        let mut offset = 1u64;
        let mut result = Ok(());
        for _ in 0..(MAX_CHUNKS * 8) {
            result = x.insert(offset, Bytes::from_static(b"gap"), 3);
            if result.is_err() {
                break;
            }
            offset += 3 + 1; // 3 data bytes, 1 byte gap
        }
        assert_matches!(result, Err(TooManyChunks));
        assert!(
            x.data.len() <= COMPACT_THRESHOLD + 1,
            "chunk count {} exceeded the bound",
            x.data.len()
        );
    }

    #[test]
    fn bounded_chunks_unordered_overlap_flood() {
        // Overlapping frames whose tail is already received: the dedup loop pushes
        // the fresh head byte and leaves `bytes` empty, and `end` never rises, so
        // the flood costs the peer no flow control.
        let mut x = Assembler::new();
        x.ensure_ordering(false).unwrap();
        let top = 1_000_000u64;
        x.insert(top, Bytes::from_static(b"ab"), 2).unwrap();
        for k in 0..(4 * MAX_CHUNKS as u64) {
            x.insert(top - k - 1, Bytes::from_static(b"ab"), 2).unwrap();
            assert!(
                x.data.len() <= COMPACT_THRESHOLD + 1,
                "chunk count {} exceeded the bound at k={k}",
                x.data.len()
            );
        }
    }

    #[test]
    fn bounded_chunks_duplicate_flood() {
        // Duplicates against a stream already at the cap. Ordered mode does not dedup,
        // so each one pushes a chunk; they must not be rejected, or compact every frame.
        let mut x = Assembler::new();
        // Withhold offset 0 so nothing can be drained.
        for i in 0..MAX_CHUNKS as u64 {
            x.insert(1 + i * 4, Bytes::from_static(b"abc"), 3).unwrap();
        }
        let mut max_len = x.data.len();
        for _ in 0..(3 * MAX_CHUNKS) {
            x.insert(1, Bytes::from_static(b"abc"), 3)
                .expect("duplicate flood must not be rejected");
            max_len = max_len.max(x.data.len());
            assert!(
                x.data.len() <= COMPACT_THRESHOLD + 1,
                "chunk count {} exceeded the bound",
                x.data.len()
            );
        }
        // Compacting on every frame would pin the count at `MAX_CHUNKS`.
        assert!(
            max_len > MAX_CHUNKS,
            "buffer compacted on every frame (max observed len {max_len})"
        );
    }

    fn next_unordered(x: &mut Assembler) -> Chunk {
        x.read(usize::MAX, false).unwrap()
    }

    fn next(x: &mut Assembler, size: usize) -> Option<Bytes> {
        x.read(size, true).map(|chunk| chunk.bytes)
    }
}
