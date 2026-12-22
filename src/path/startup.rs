//! A short authenticated packet train distinguishes serialization on a slow
//! access link from delay on the return link. This is a pacing hint only.
//! It cannot grant bytes, raise the congestion window or relax a rate cap.
use super::*;
use bytes::Bytes;
use std::sync::OnceLock;

const TRAIN: u8 = 5;
const RATE: u8 = 6;
const SIZE: usize = 1136;
const COUNT: usize = 6;
const MAX_RATE: u64 = 3_000_000;

#[derive(Default)]
pub(super) struct Startup {
    sent: OnceLock<Instant>,
    sample: OnceLock<u64>,
}

impl Startup {
    pub(super) fn rate(&self) -> u64 {
        self.sample.get().copied().unwrap_or(0)
    }
}

impl Path {
    pub fn calibrate(&self) {
        if self.startup.sent.set(Instant::now()).is_err() {
            return;
        }
        for i in 0..COUNT {
            let mut data = [0u8; SIZE];
            data[0] = TRAIN;
            data[1] = i as u8;
            if self
                .conn
                .send_datagram(Bytes::copy_from_slice(&data))
                .is_err()
            {
                break;
            }
        }
    }

    pub(super) fn cold_pace(&self) -> u64 {
        let Some(&rate) = self.startup.sample.get() else {
            return 0;
        };
        let rtt = self.conn.min_rtt();
        let bytes = (rate as f64 * rtt.as_secs_f64()) as u64;
        if self.acknowledged.load(Relaxed) < (3 * bytes).max(64 << 10)
            && self
                .startup
                .sent
                .get()
                .is_some_and(|t| t.elapsed() < Duration::from_secs(15))
        {
            rate
        } else {
            0
        }
    }
}

#[derive(Default)]
pub struct Arrival {
    last: Option<Instant>,
    next: usize,
    intervals: [u64; COUNT - 1],
}

impl Arrival {
    fn record(&mut self, index: usize, now: Instant) -> Option<u64> {
        if self.next >= COUNT {
            return None;
        }
        if index != self.next {
            self.next = COUNT;
            return None;
        }
        if let Some(old) = self.last.replace(now) {
            self.intervals[index - 1] = now.saturating_duration_since(old).as_micros() as u64;
        }
        self.next += 1;
        if self.next != COUNT {
            return None;
        }
        // A single scheduling delay or a coalesced receive is not evidence
        // of a slow path. Require at least three consistent intervals.
        self.intervals.sort_unstable();
        let t = self.intervals[2];
        if t == 0 || self.intervals[1] < t * 2 / 3 || self.intervals[3] > t * 3 / 2 {
            return None;
        }
        let rate = (SIZE as u64 + 48) * 1_000_000 / t;
        (1..=MAX_RATE).contains(&rate).then_some(rate)
    }

    pub fn on_frame(&mut self, p: &Path, data: &[u8], server: bool) {
        if data.len() == SIZE && data[0] == TRAIN {
            let now = Instant::now();
            if server && self.next == 0 {
                p.calibrate();
            }
            if let Some(rate) = self.record(data[1] as usize, now) {
                let mut message = [RATE; 5];
                message[1..].copy_from_slice(&(rate as u32).to_be_bytes());
                let _ = p.conn.send_datagram(Bytes::copy_from_slice(&message));
            }
        } else if data.len() == 5
            && data[0] == RATE
            && p.startup
                .sent
                .get()
                .is_some_and(|t| t.elapsed() < Duration::from_secs(2))
        {
            let rate = u32::from_be_bytes(data[1..].try_into().unwrap()) as u64;
            if (1..=MAX_RATE).contains(&rate) {
                let _ = p.startup.sample.set(rate);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample(times: [u64; COUNT]) -> Option<u64> {
        let start = Instant::now();
        let mut a = Arrival::default();
        times
            .into_iter()
            .enumerate()
            .find_map(|(index, t)| a.record(index, start + Duration::from_micros(t)))
    }
    #[test]
    fn packet_dispersion_requires_a_consistent_slow_train() {
        assert_eq!(sample([0, 1184, 2368, 3552, 4736, 5920]), Some(1_000_000));
        assert_eq!(sample([0, 0, 0, 0, 8500, 8500]), None);
        assert_eq!(sample([0, 21, 42, 63, 84, 105]), None);
        assert_eq!(sample([0, 20, 40, 3500, 6600, 10000]), None);
    }
}
