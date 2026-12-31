//! Optional repair for a bandwidth-rich path with random loss. Append two
//! parity rows to four data rows on the *same* reliable stream. Native QUIC
//! retransmission stays in charge when a column has too many erasures.
use crate::{Result, ensure, fec, wire::BLOCK};
use bytes::Bytes;

pub const HEADER: usize = 21;
pub const COMPLETE: u32 = 1;
pub const WITHDRAWN: u32 = 2;
pub const MIN: usize = 8192;
const ROWS: usize = 4;

pub fn overhead(len: usize) -> usize {
    len.div_ceil(ROWS) * 6 - len
}

pub fn parity(data: &[u8]) -> Bytes {
    let width = data.len().div_ceil(ROWS);
    let mut extra = vec![0; overhead(data.len())];
    let pad = width * ROWS - data.len();
    let (p, q) = extra[pad..].split_at_mut(width);
    for (i, row) in data.chunks(width).enumerate() {
        for (j, &byte) in row.iter().enumerate() {
            p[j] ^= byte;
            q[j] ^= fec::mul(byte, i as u8 + 1);
        }
    }
    extra.into()
}

// Packet boundaries are unrelated to stream offsets. Track availability
// by column so a missing frame straddling rows only erases the affected
// interval in each row. Each original byte and its parity share a column.
pub struct Stripe {
    len: usize,
    body: Vec<u8>,
    mask: Vec<u8>,
    pending: usize,
}

impl Stripe {
    pub fn new(len: usize) -> Result<Self> {
        ensure!(
            (MIN..=BLOCK).contains(&len),
            "invalid protected stripe size"
        );
        let width = len.div_ceil(ROWS);
        let mut mask = vec![0; width];
        // A paused sender may never need to transmit the parity suffix.
        // The receiver already knows the final data row's padding.
        mask[len - 3 * width..].fill(8);
        Ok(Self {
            len,
            body: vec![0; 6 * width],
            mask,
            pending: width,
        })
    }

    pub fn push(&mut self, start: usize, bytes: &[u8]) -> Result<bool> {
        ensure!(
            start <= self.body.len() && bytes.len() <= self.body.len() - start,
            "stripe overrun"
        );
        self.body[start..start + bytes.len()].copy_from_slice(bytes);
        let width = self.mask.len();
        let mut i = start;
        while i < start + bytes.len() {
            let pos = i % width;
            let n = (start + bytes.len() - i).min(width - pos);
            let bit = 1 << (i / width);
            for seen in &mut self.mask[pos..pos + n] {
                if *seen & bit == 0 {
                    *seen |= bit;
                    if seen.count_ones() == ROWS as u32 {
                        self.pending -= 1;
                    }
                }
            }
            i += n;
        }
        Ok(self.pending == 0)
    }

    pub fn recover(mut self) -> Result<(Bytes, u64)> {
        ensure!(self.pending == 0, "incomplete protected stripe");
        let width = self.mask.len();
        let mut repaired = 0;
        let mut inv = [0; 8];
        for (i, slot) in inv.iter_mut().enumerate().skip(1) {
            *slot = fec::inverse(i as u8);
        }
        for (col, seen) in self.mask.into_iter().enumerate() {
            let missing = 15 & !seen;
            if missing == 0 {
                continue;
            }
            let mut p = self.body[4 * width + col];
            let mut q = self.body[5 * width + col];
            for row in 0..ROWS {
                if seen & (1 << row) != 0 {
                    let x = self.body[row * width + col];
                    p ^= x;
                    q ^= fec::mul(x, row as u8 + 1);
                }
            }
            let first = missing.trailing_zeros() as usize;
            let i = first * width + col;
            if missing.count_ones() == 1 {
                self.body[i] = if seen & 16 != 0 {
                    p
                } else {
                    fec::mul(q, inv[first + 1])
                };
            } else {
                let second = 7 - missing.leading_zeros() as usize;
                let j = second * width + col;
                let x = fec::mul(
                    q ^ fec::mul(p, second as u8 + 1),
                    inv[(first + 1) ^ (second + 1)],
                );
                self.body[i] = x;
                self.body[j] = p ^ x;
                repaired += u64::from(j < self.len);
            }
            repaired += u64::from(i < self.len);
        }
        Ok((Bytes::copy_from_slice(&self.body[..self.len]), repaired))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| ((i * 71 + i / 11 + i / 1023) & 255) as u8)
            .collect()
    }

    #[test]
    fn no_suffix_is_needed_for_intact_data_with_padding() {
        let data = sample(MIN + 1);
        let mut stripe = Stripe::new(data.len()).unwrap();
        assert!(stripe.push(0, &data).unwrap());
        assert_eq!(stripe.recover().unwrap(), (Bytes::from(data), 0));
    }

    #[test]
    fn any_two_rows_may_be_absent_including_the_short_tail() {
        for len in [MIN, 16_385, BLOCK] {
            let body = sample(len);
            let coded = [&body[..], &parity(&body)].concat();
            let width = len.div_ceil(4);
            for a in 0..6 {
                for b in a + 1..6 {
                    let mut stripe = Stripe::new(len).unwrap();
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
        let coded = [&body[..], &parity(&body)].concat();
        let mut stripe = Stripe::new(body.len()).unwrap();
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
        assert!(Stripe::new(MIN - 1).is_err());
        assert!(Stripe::new(BLOCK + 1).is_err());
        let mut stripe = Stripe::new(MIN).unwrap();
        assert!(stripe.push(usize::MAX, &[1]).is_err());
        assert!(stripe.push(MIN + overhead(MIN), &[1]).is_err());
        assert!(stripe.recover().is_err());
    }
}
