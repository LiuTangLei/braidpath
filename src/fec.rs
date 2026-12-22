//! Systematic short erasure blocks. Originals carry no block-size commitment
//! so a sender can close early on a timer. P is the XOR, Q uses distinct
//! coefficients over GF(256) with polynomial 0x11d.
use bytes::{BufMut, Bytes, BytesMut};
use std::collections::BTreeMap;

pub const PART: usize = 1080;
pub const HEADER: usize = 11;
const MAX: usize = 12;
const LIMIT: usize = PART + 20;
const WINDOW: u64 = 512;

pub(crate) fn mul(mut x: u8, mut y: u8) -> u8 {
    let mut out = 0;
    while y != 0 {
        if y & 1 != 0 {
            out ^= x;
        }
        x = (x << 1) ^ if x & 128 != 0 { 0x1d } else { 0 };
        y >>= 1;
    }
    out
}
pub(crate) fn inverse(x: u8) -> u8 {
    debug_assert_ne!(x, 0);
    let mut y = x;
    for _ in 0..6 {
        y = mul(mul(y, y), x);
    }
    mul(y, y)
}
fn combine(out: &mut Vec<u8>, bytes: &[u8], weight: u8) {
    if bytes.len() > out.len() {
        out.resize(bytes.len(), 0);
    }
    if weight == 1 {
        for (d, s) in out.iter_mut().zip(bytes) {
            *d ^= *s;
        }
    } else {
        for (d, s) in out.iter_mut().zip(bytes) {
            *d ^= mul(*s, weight);
        }
    }
}
pub fn header(group: u64, index: u8, count: u8, len: usize) -> BytesMut {
    let mut data = BytesMut::with_capacity(HEADER + len);
    data.put_u8(1);
    data.put_u64(group);
    data.put_u8(index);
    data.put_u8(count);
    data
}
#[derive(Default)]
pub struct Encoder {
    pub group: u64,
    pub used: u8,
    p: Vec<u8>,
    q: Vec<u8>,
}
impl Encoder {
    pub fn push(&mut self, body: &[u8], strength: u8) {
        if strength > 0 {
            combine(&mut self.p, body, 1);
        }
        if strength > 1 {
            combine(&mut self.q, body, self.used + 1);
        }
        self.used += 1;
    }
    pub fn close(&mut self, emit: impl FnMut(Bytes)) {
        if self.used == 0 {
            return;
        }
        [(&self.p, MAX), (&self.q, MAX + 1)]
            .into_iter()
            .filter_map(|(v, index)| {
                if v.is_empty() || (index > MAX && self.used == 1) {
                    return None;
                }
                let mut frame = header(self.group, index as u8, self.used, v.len());
                frame.extend_from_slice(v);
                Some(frame.freeze())
            })
            .for_each(emit);
        self.group += 1;
        self.used = 0;
        self.p.clear();
        self.q.clear();
    }
}

#[derive(Default)]
struct Block {
    seen: u16,
    count: usize,
    data: [Option<Bytes>; MAX],
    p: Option<Bytes>,
    q: Option<Bytes>,
}
impl Block {
    fn recover(&mut self, mut emit: impl FnMut(Bytes, bool)) {
        if self.count == 0 {
            return;
        }
        let mask = (1u16 << self.count) - 1;
        let missing = mask & !self.seen;
        let n = missing.count_ones() as usize;
        if n > usize::from(self.p.is_some()) + usize::from(self.q.is_some()) {
            return;
        }
        if n > 0 {
            let i = missing.trailing_zeros() as usize;
            let j = (15 - missing.leading_zeros()) as usize;
            let mut p = self.p.as_deref().unwrap_or_default().to_vec();
            let mut q = self.q.as_deref().unwrap_or_default().to_vec();
            for (k, data) in self.data[..self.count].iter().enumerate() {
                if let Some(data) = data {
                    if self.p.is_some() {
                        combine(&mut p, data, 1);
                    }
                    if self.q.is_some() {
                        combine(&mut q, data, k as u8 + 1);
                    }
                }
            }
            if n == 1 {
                if self.p.is_none() {
                    combine(&mut p, &q, inverse(i as u8 + 1));
                }
                emit(p.into(), true);
            } else {
                let (a, b) = (i as u8 + 1, j as u8 + 1);
                // p = x+y; q = a*x+b*y
                combine(&mut q, &p, b);
                let mut x = Vec::new();
                combine(&mut x, &q, inverse(a ^ b));
                combine(&mut p, &x, 1);
                emit(x.into(), true);
                emit(p.into(), true);
            }
        }
        self.seen = mask;
        self.data.fill(None);
        self.p = None;
        self.q = None;
    }
}

#[derive(Default)]
pub struct Decoder {
    high: u64,
    blocks: BTreeMap<u64, Block>,
}
impl Decoder {
    pub fn receive(&mut self, data: Bytes, mut emit: impl FnMut(Bytes, bool)) {
        if data.len() <= HEADER || data.len() > HEADER + LIMIT || data[0] != 1 {
            return;
        }
        let id = u64::from_be_bytes(data[1..9].try_into().unwrap());
        let index = data[9] as usize;
        let count = data[10] as usize;
        if id < self.high.saturating_sub(WINDOW - 1)
            || index > MAX + 1
            || count > MAX
            || (index < MAX) != (count == 0)
        {
            return;
        }
        if id > self.high {
            self.high = id;
            let low = id.saturating_sub(WINDOW - 1);
            while self
                .blocks
                .first_key_value()
                .is_some_and(|(&id, _)| id < low)
            {
                self.blocks.pop_first();
            }
        }
        let b = self.blocks.entry(id).or_default();
        let body = data.slice(HEADER..);
        if index < MAX {
            if b.seen & (1 << index) != 0 || (b.count != 0 && index >= b.count) {
                return;
            }
            b.seen |= 1 << index;
            b.data[index] = Some(body.clone());
            emit(body, false);
        } else {
            if (b.count != 0 && b.count != count) || b.seen >> count != 0 {
                return;
            }
            b.count = count;
            if index == MAX {
                b.p = Some(body);
            } else {
                b.q = Some(body);
            }
        }
        b.recover(emit);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn block(k: usize) -> Vec<Bytes> {
        let mut enc = Encoder::default();
        let mut frames = Vec::new();
        for i in 0..k {
            let mut f = header(0, i as u8, 0, i + 3);
            f.put_u8(i as u8);
            f.put_bytes((i + 3) as u8, i + 2);
            enc.push(&f[HEADER..], 2);
            frames.push(f.freeze());
        }
        enc.close(|r| frames.push(r));
        frames
    }

    #[test]
    fn all_pairs_including_parity_reorder_duplicate_short_tail() {
        for k in 2..=MAX {
            let frames = block(k);
            for x in 0..frames.len() {
                for y in 0..x {
                    let mut dec = Decoder::default();
                    let mut seen = vec![false; k];
                    for (index, f) in frames.iter().enumerate().rev() {
                        if index == x || index == y {
                            continue;
                        }
                        for _ in 0..2 {
                            dec.receive(f.clone(), |bytes, _| {
                                let i = bytes[0] as usize;
                                assert!(!seen[i]);
                                seen[i] = true;
                                assert_eq!(&bytes[..i + 3], &frames[i][HEADER..]);
                            });
                        }
                    }
                    assert!(seen.into_iter().all(|v| v));
                }
            }
        }
    }
    #[test]
    fn three_missing_do_not_invent_data_or_delay_survivors() {
        let frames = block(5);
        let mut dec = Decoder::default();
        let mut out = Vec::new();
        for f in &frames[3..] {
            dec.receive(f.clone(), |b, r| out.push((b[0], r)));
        }
        assert_eq!(out, vec![(3, false), (4, false)]);
    }
}
