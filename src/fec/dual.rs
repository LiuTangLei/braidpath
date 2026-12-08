//! Two independent parity equations over GF(256), polynomial 0x11d.
//! P is the legacy XOR equation; Q weights source i by the distinct nonzero
//! field element i+1. Any two erased symbols in a k+2 block are recoverable.
//! This is a private codec extension, not RFC 5510 wire interoperability.
use super::{Encoder, Error, Shard};
use std::time::{Duration, Instant};

// A row stays hot while encoding one source or eliminating one known symbol.
// Build the same polynomial arithmetic once at compile time, not for every byte.
const fn multiplication_table() -> [[u8; 256]; 256] {
    let mut table = [[0; 256]; 256];
    let mut a = 0;
    while a < 256 {
        let mut b = 1;
        while b < 256 {
            let half = table[a][b >> 1];
            let doubled = (half << 1) ^ if half & 0x80 != 0 { 0x1d } else { 0 };
            table[a][b] = doubled ^ if b & 1 != 0 { a as u8 } else { 0 };
            b += 1;
        }
        a += 1;
    }
    table
}

static MULTIPLICATION: [[u8; 256]; 256] = multiplication_table();

pub(super) fn mul(a: u8, b: u8) -> u8 {
    MULTIPLICATION[usize::from(a)][usize::from(b)]
}

pub(super) fn inverse(value: u8) -> u8 {
    assert_ne!(value, 0, "zero has no multiplicative inverse");
    let mut result = 1;
    let mut base = value;
    let mut power = 254u8;
    while power != 0 {
        if power & 1 != 0 {
            result = mul(result, base);
        }
        base = mul(base, base);
        power >>= 1;
    }
    result
}

pub(super) fn weighted_xor_payload(target: &mut Vec<u8>, payload: &[u8], weight: u8) {
    target.resize(target.len().max(payload.len() + 2), 0);
    let row = &MULTIPLICATION[usize::from(weight)];
    for (out, value) in target[..2]
        .iter_mut()
        .zip((payload.len() as u16).to_be_bytes())
    {
        *out ^= row[usize::from(value)];
    }
    for (out, value) in target[2..].iter_mut().zip(payload) {
        *out ^= row[usize::from(*value)];
    }
}

/// Independent of the unchanged single-repair Encoder API and byte output.
pub struct DualEncoder {
    encoder: Encoder,
    q: Vec<u8>,
}

impl DualEncoder {
    pub fn new(k: u8, max_age: Duration) -> Result<Self, Error> {
        Ok(Self {
            encoder: Encoder::new(k, max_age)?,
            q: Vec::new(),
        })
    }

    pub fn push(&mut self, payload: &[u8], now: Instant) -> Result<Vec<Shard>, Error> {
        match self.encoder.push(payload, now) {
            Ok(out) => Ok(self.with_q(out)),
            Err(error) => {
                // An expired final block is flushed before ID exhaustion is
                // reported. Release Q together with the inner encoder's P.
                if error == Error::BlockIdExhausted {
                    self.q = Vec::new();
                }
                Err(error)
            }
        }
    }

    pub fn flush_due(&mut self, now: Instant) -> Vec<Shard> {
        let repair = self.encoder.flush_due(now);
        self.with_repair(repair)
    }

    pub fn flush(&mut self) -> Vec<Shard> {
        let repair = self.encoder.flush();
        self.with_repair(repair)
    }

    fn with_repair(&mut self, repair: Option<Shard>) -> Vec<Shard> {
        let mut out = Vec::new();
        if let Some(repair) = repair {
            out.reserve_exact(2);
            out.push(repair);
        }
        self.with_q(out)
    }

    /// The single-parity encoder owns block timing, IDs and P. Add Q directly
    /// after each P, preserving the output order without a second output vector.
    fn with_q(&mut self, mut out: Vec<Shard>) -> Vec<Shard> {
        let mut i = 0;
        while i < out.len() {
            match &out[i] {
                Shard::Data { index, payload, .. } => {
                    weighted_xor_payload(&mut self.q, payload, index + 1);
                }
                Shard::Repair { block, count, .. } => {
                    let q = Shard::RepairQ {
                        block: *block,
                        count: *count,
                        coded: std::mem::take(&mut self.q),
                    };
                    i += 1;
                    out.insert(i, q);
                }
                Shard::RepairQ { .. } => unreachable!("single-parity encoder"),
            }
            i += 1;
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn reference_mul(mut a: u8, mut b: u8) -> u8 {
        let mut out = 0;
        while b != 0 {
            if b & 1 != 0 {
                out ^= a;
            }
            let high = a & 0x80 != 0;
            a <<= 1;
            if high {
                a ^= 0x1d;
            }
            b >>= 1;
        }
        out
    }

    #[test]
    fn lookup_matches_polynomial_for_every_field_pair() {
        for a in 0..=255 {
            for b in 0..=255 {
                assert_eq!(mul(a, b), reference_mul(a, b), "a={a} b={b}");
            }
        }
    }

    #[test]
    fn weighted_lookup_preserves_padding_and_existing_target_bytes() {
        let input: Vec<u8> = (0..=255).collect();
        for weight in 0..=255 {
            for len in [0, 17, 256, 279] {
                let mut expected = vec![0x5a; len];
                let symbol: Vec<_> = (input.len() as u16)
                    .to_be_bytes()
                    .into_iter()
                    .chain(input.iter().copied())
                    .collect();
                expected.resize(len.max(symbol.len()), 0);
                for (out, value) in expected.iter_mut().zip(&symbol) {
                    *out ^= reference_mul(*value, weight);
                }
                let mut actual = vec![0x5a; len];
                weighted_xor_payload(&mut actual, &input, weight);
                assert_eq!(actual, expected, "weight={weight} len={len}");
            }
        }
    }

    #[test]
    fn every_nonzero_field_element_has_a_valid_inverse() {
        for a in 1..=255 {
            assert_eq!(mul(a, inverse(a)), 1);
        }
        assert_eq!(mul(0x80, 2), 0x1d);
    }
    #[test]
    fn exhaustion_and_invalid_inputs_do_not_wrap_block_ids() {
        assert!(DualEncoder::new(0, Duration::from_millis(1)).is_err());
        assert!(DualEncoder::new(33, Duration::from_millis(1)).is_err());
        assert!(DualEncoder::new(16, Duration::ZERO).is_err());
        let mut encoder = DualEncoder::new(1, Duration::from_millis(1)).unwrap();
        encoder.encoder.block = u64::MAX - 1;
        assert_eq!(encoder.push(&[1], Instant::now()).unwrap().len(), 3);
        assert_eq!(
            encoder.push(&[2], Instant::now()),
            Err(Error::BlockIdExhausted)
        );
    }

    #[test]
    fn expired_last_block_releases_both_parities_before_reporting_exhaustion() {
        let now = Instant::now();
        let age = Duration::from_millis(1);
        let mut encoder = DualEncoder::new(2, age).unwrap();
        encoder.encoder.block = u64::MAX - 1;
        assert_eq!(encoder.push(&[7; 1000], now).unwrap().len(), 1);
        assert!(!encoder.q.is_empty());
        assert_eq!(encoder.push(&[9], now + age), Err(Error::BlockIdExhausted));
        assert_eq!(encoder.q.capacity(), 0);
        assert!(encoder.encoder.parity.is_empty());
        assert!(encoder.flush_due(now + age).is_empty());
        assert!(encoder.flush().is_empty());
    }
}
