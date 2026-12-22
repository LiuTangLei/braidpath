//! Check rows share the data stream. A paused, lossy transfer
//! can protect its tail with four data rows. On a striped transfer,
//! use one or two packet-sized rows for a whole block. Recovery
//! works per column even when packet boundaries do not align to rows.
use crate::{
    Result, ensure, fec, net,
    path::protection::{Header, PRIOR},
    wire,
    wire::BLOCK,
};
use bytes::Bytes;

pub const HEADER: usize = 1 + size_of::<Header>();
pub const COMPLETE: u32 = 1;
pub const MIN: usize = 8192;

pub fn prefix(kind: u8) -> usize {
    HEADER + if kind == wire::PATH_REPAIR { PRIOR } else { 0 }
}

#[derive(Clone, Copy)]
pub struct Layout {
    pub len: usize,
    prefix: usize,
    rows: usize,
    width: usize,
}
impl Layout {
    pub fn decode(kind: u8, len: usize) -> Result<Self> {
        ensure!(
            (MIN..=BLOCK).contains(&len),
            "invalid protected stripe size"
        );
        let rows = match kind {
            wire::TAIL_REPAIR => 4,
            wire::PATH_REPAIR => len / net::MAX_PROBE as usize,
            _ => anyhow::bail!("invalid repair format"),
        };
        // One bit per row, with space for both check rows.
        ensure!((4..=62).contains(&rows), "invalid repair width");
        Ok(Self {
            len,
            prefix: prefix(kind),
            rows,
            width: len.div_ceil(rows),
        })
    }
    fn overhead(self) -> usize {
        self.width * (self.rows + 2) - self.len
    }
    pub fn scratch(self) -> usize {
        self.len + self.overhead() + self.width * size_of::<u64>()
    }
    pub fn cost(self, double: bool) -> usize {
        self.overhead() - if double { 0 } else { self.width }
    }
    pub fn parity(self, data: &[u8], double: bool) -> Bytes {
        debug_assert_eq!(self.len, data.len());
        let mut extra = vec![0; self.cost(double)];
        let pad = self.width * self.rows - self.len;
        let (p, q) = extra[pad..].split_at_mut(self.width);
        for (i, row) in data.chunks(self.width).enumerate() {
            for (out, &byte) in p.iter_mut().zip(row) {
                *out ^= byte;
            }
            for (out, &byte) in q.iter_mut().zip(row) {
                *out ^= fec::mul(byte, i as u8 + 1);
            }
        }
        extra.into()
    }
}

pub struct Stripe {
    layout: Layout,
    body: Vec<u8>,
    mask: Vec<u64>,
    pending: usize,
    contiguous: usize,
}

impl Stripe {
    pub fn new(layout: Layout) -> Self {
        Self {
            layout,
            body: vec![0; layout.len],
            mask: Vec::new(),
            pending: layout.width,
            contiguous: 0,
        }
    }

    // A header supplied by the following stream does not consume any
    // bytes on this one. Check any overlapping native header bytes
    // and strip both headers before mapping offsets into the code.
    pub fn receive(
        &mut self,
        offset: usize,
        bytes: &[u8],
        copied: Option<&Header>,
    ) -> Result<bool> {
        if offset < HEADER
            && let Some(meta) = copied
        {
            let mut header = [wire::PATH_REPAIR; HEADER];
            header[1..].copy_from_slice(meta);
            let n = (HEADER - offset).min(bytes.len());
            ensure!(
                header[offset..offset + n] == bytes[..n],
                "inconsistent protection header"
            );
        }
        let skip = self.layout.prefix.saturating_sub(offset);
        if skip >= bytes.len() {
            return Ok(false);
        }
        self.push(offset + skip - self.layout.prefix, &bytes[skip..])
    }

    fn push(&mut self, start: usize, bytes: &[u8]) -> Result<bool> {
        let capacity = self.layout.len + self.layout.overhead();
        ensure!(
            start <= capacity && bytes.len() <= capacity - start,
            "stripe overrun"
        );
        if self.pending == 0 {
            return Ok(true);
        }
        if self.mask.is_empty() {
            // Most stripes arrive in order. Do not allocate a column
            // bitmap or even walk the bytes unless a hole appears.
            if start == self.contiguous {
                let n = bytes.len().min(self.layout.len - start);
                self.body[start..start + n].copy_from_slice(&bytes[..n]);
                self.contiguous += n;
                if self.contiguous == self.layout.len {
                    self.pending = 0;
                }
                return Ok(self.pending == 0);
            }
            let Layout {
                len, rows, width, ..
            } = self.layout;
            self.body.reserve_exact(capacity - len);
            self.body.resize(capacity, 0);
            self.mask = vec![0; width];
            self.mask[len - (rows - 1) * width..].fill(1u64 << (rows - 1));
            self.mark(0, self.contiguous);
        }
        self.body[start..start + bytes.len()].copy_from_slice(bytes);
        self.mark(start, bytes.len());
        Ok(self.pending == 0)
    }

    fn mark(&mut self, start: usize, len: usize) {
        let width = self.layout.width;
        let mut i = start;
        while i < start + len {
            let pos = i % width;
            let n = (start + len - i).min(width - pos);
            let bit = 1 << (i / width);
            for seen in &mut self.mask[pos..pos + n] {
                if *seen & bit == 0 {
                    *seen |= bit;
                    if seen.count_ones() == self.layout.rows as u32 {
                        self.pending -= 1;
                    }
                }
            }
            i += n;
        }
    }

    pub fn recover(mut self) -> Result<(Bytes, u64)> {
        ensure!(self.pending == 0, "incomplete protected stripe");
        if self.mask.is_empty() {
            return Ok((self.body.into(), 0));
        }
        let width = self.mask.len();
        let mut repaired = 0;
        let rows = self.layout.rows;
        let mut inv = [0; 64];
        for (i, slot) in inv.iter_mut().enumerate().skip(1) {
            *slot = fec::inverse(i as u8);
        }
        for (col, seen) in self.mask.into_iter().enumerate() {
            let missing = ((1u64 << rows) - 1) & !seen;
            if missing == 0 {
                continue;
            }
            let mut p = self.body[rows * width + col];
            let mut q = self.body[(rows + 1) * width + col];
            for row in 0..rows {
                if seen & (1 << row) != 0 {
                    let x = self.body[row * width + col];
                    p ^= x;
                    q ^= fec::mul(x, row as u8 + 1);
                }
            }
            let first = missing.trailing_zeros() as usize;
            let i = first * width + col;
            if missing.count_ones() == 1 {
                self.body[i] = if seen & (1u64 << rows) != 0 {
                    p
                } else {
                    fec::mul(q, inv[first + 1])
                };
            } else {
                let second = 63 - missing.leading_zeros() as usize;
                let j = second * width + col;
                let x = fec::mul(
                    q ^ fec::mul(p, second as u8 + 1),
                    inv[(first + 1) ^ (second + 1)],
                );
                self.body[i] = x;
                self.body[j] = p ^ x;
                repaired += u64::from(j < self.layout.len);
            }
            repaired += u64::from(i < self.layout.len);
        }
        Ok((
            Bytes::copy_from_slice(&self.body[..self.layout.len]),
            repaired,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tail(len: usize) -> Layout {
        Layout::decode(wire::TAIL_REPAIR, len).unwrap()
    }
    fn sample(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| ((i * 71 + i / 11 + i / 1023) & 255) as u8)
            .collect()
    }

    #[test]
    fn no_suffix_is_needed_for_intact_data_with_padding() {
        let data = sample(MIN + 1);
        let mut stripe = Stripe::new(tail(data.len()));
        assert!(stripe.push(0, &data).unwrap());
        assert_eq!(stripe.recover().unwrap(), (Bytes::from(data), 0));
    }

    #[test]
    fn any_two_rows_may_be_absent_including_the_short_tail() {
        for len in [MIN, 16_385, BLOCK] {
            let body = sample(len);
            let coded = [&body[..], &tail(body.len()).parity(&body, true)].concat();
            let width = len.div_ceil(4);
            for a in 0..6 {
                for b in a + 1..6 {
                    let mut stripe = Stripe::new(tail(len));
                    for i in (0..6).rev().filter(|&i| i != a && i != b) {
                        stripe
                            .push(i * width, &coded[i * width..(i + 1) * width])
                            .unwrap();
                    }
                    let (decoded, count) = stripe.recover().unwrap();
                    assert_eq!(decoded.as_ref(), body);
                    let expected = [a, b]
                        .iter()
                        .map(|&i| len.saturating_sub(i * width).min(width))
                        .sum::<usize>();
                    assert_eq!(count as usize, expected);
                }
            }
        }
    }
    #[test]
    fn crossing_a_row_boundary_and_a_late_native_retransmission() {
        let body = sample(32_767);
        let coded = [&body[..], &tail(body.len()).parity(&body, true)].concat();
        let mut stripe = Stripe::new(tail(body.len()));
        for (i, chunk) in coded.chunks(1360).enumerate().rev() {
            if ![6, 12, 18].contains(&i) {
                assert!(!stripe.push(i * 1360, chunk).unwrap());
            }
        }
        assert!(
            stripe
                .push(12 * 1360, &coded[12 * 1360..13 * 1360])
                .unwrap()
        );
        let (decoded, count) = stripe.recover().unwrap();
        assert_eq!(decoded.as_ref(), body);
        assert_eq!(count, 2720);
    }
    #[test]
    fn short_and_out_of_range_stripes_are_rejected() {
        assert!(Layout::decode(wire::TAIL_REPAIR, MIN - 1).is_err());
        assert!(Layout::decode(wire::TAIL_REPAIR, BLOCK + 1).is_err());
        let mut stripe = Stripe::new(tail(MIN));
        assert!(stripe.push(usize::MAX, &[1]).is_err());
        assert!(stripe.push(MIN + tail(MIN).overhead(), &[1]).is_err());
        assert!(stripe.recover().is_err());
    }

    #[test]
    fn two_losses_can_cross_rows_and_arrive_out_of_order() {
        for len in [MIN, MIN + 1209, 32768, 63537, BLOCK - 1, BLOCK] {
            let body = sample(len);
            let layout = Layout::decode(wire::PATH_REPAIR, len).unwrap();
            let mut coded = body.clone();
            coded.extend_from_slice(&layout.parity(&body, true));
            let mut s = Stripe::new(layout);
            let pos = 12957.min(len - 1724);
            assert!(!s.push(pos + 1724, &coded[pos + 1724..]).unwrap());
            assert!(!s.push(0, &coded[..1249]).unwrap());
            assert!(s.push(1249 + 1720, &coded[1249 + 1720..pos]).unwrap());
            let (fixed, n) = s.recover().unwrap();
            assert_eq!(n, 3444);
            assert_eq!(fixed, body);
        }
    }
    #[test]
    fn path_repair_bounds_row_size_and_rejects_other_kinds() {
        assert!(Layout::decode(wire::PATH_REPAIR, MIN - 1).is_err());
        assert!(Layout::decode(wire::CHUNK, BLOCK).is_err());
        let layout = Layout::decode(wire::PATH_REPAIR, BLOCK).unwrap();
        assert!(layout.width >= net::MAX_PROBE as usize);
        assert!(layout.overhead() < BLOCK / 16);
    }

    #[test]
    fn fast_path_and_a_first_packet_erasure_match() {
        for len in [MIN, 12918, BLOCK - 1, BLOCK] {
            let data = sample(len);
            let layout = Layout::decode(wire::PATH_REPAIR, len).unwrap();
            let mut raw = Stripe::new(layout);
            for (i, next) in data.chunks(1373).enumerate() {
                raw.push(1373 * i, next).unwrap();
                assert!(raw.mask.is_empty());
            }
            assert_eq!(raw.recover().unwrap().0, data);
            let mut coded = data.clone();
            coded.extend_from_slice(&layout.parity(&data, false));
            for pos in [0, len / 3, len - 1744] {
                let mut s = Stripe::new(layout);
                s.push(0, &coded[..pos]).unwrap();
                assert!(s.push(pos + 1744, &coded[pos + 1744..]).unwrap());
                let (fixed, n) = s.recover().unwrap();
                assert_eq!(n, 1744);
                assert_eq!(fixed, data);
            }
        }
    }

    #[tokio::test]
    async fn a_later_header_can_unlock_data_without_the_first_packet() {
        use crate::path::protection::Protection;
        use futures_util::FutureExt;
        let sender = Protection::default();
        let receiver = Protection::default();
        let layout = Layout::decode(wire::PATH_REPAIR, BLOCK).unwrap();
        let data = sample(BLOCK);
        let meta = [7; size_of::<Header>()];
        let mut bytes = vec![wire::PATH_REPAIR];
        bytes.extend_from_slice(&meta);
        bytes.extend_from_slice(&sender.previous(1, meta));
        assert_eq!(bytes.len(), layout.prefix);
        bytes.extend_from_slice(&data);
        bytes.extend_from_slice(&layout.parity(&data, false));
        let waiting = receiver.wait(1);
        tokio::pin!(waiting);
        assert!(waiting.as_mut().now_or_never().is_none());
        receiver.publish(3, sender.previous(3, [9; size_of::<Header>()]));
        let copy = waiting.now_or_never().unwrap();
        assert_eq!(copy, meta);
        let mut decoder = Stripe::new(layout);
        assert!(
            !decoder
                .receive(1472, &bytes[1472..layout.prefix + BLOCK], Some(&copy))
                .unwrap()
        );
        assert!(
            decoder
                .receive(
                    layout.prefix + BLOCK,
                    &bytes[layout.prefix + BLOCK..],
                    Some(&copy)
                )
                .unwrap()
        );
        let (restored, n) = decoder.recover().unwrap();
        assert_eq!(n, (1472 - layout.prefix) as u64);
        assert_eq!(restored, data);

        let mut late = Stripe::new(layout);
        assert!(!late.receive(0, &bytes[..9], Some(&copy)).unwrap());
        assert!(late.receive(9, &[42], Some(&copy)).is_err());
        assert!(
            late.receive(9, &bytes[9..layout.prefix + BLOCK], Some(&copy))
                .unwrap()
        );
        assert_eq!(late.recover().unwrap().1, 0);
    }
}
