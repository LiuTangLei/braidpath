//! A short authenticated packet train distinguishes serialization on a slow
//! access link from delay on the return link. This is a pacing hint only.
//! It cannot grant bytes, raise the congestion window or relax a rate cap.
use super::*;
use bytes::Bytes;
use std::sync::OnceLock;

pub const DELIVERY: u8 = 10;
pub const RATE_TTL: Duration = Duration::from_millis(350);

#[derive(Default)]
pub struct PeerRate(Mutex<Option<(u64, Instant, u32)>>);
impl PeerRate {
    pub fn record(&self, seq: u64, now: Instant, rate: u32) {
        let mut last = self.0.lock();
        if rate as u64 <= MAX_RATE && last.is_none_or(|(n, _, _)| seq > n) {
            *last = Some((seq, now, rate));
        }
    }
    // A zero report ends pacing when the combined rate over two busy
    // intervals crosses the cutoff. Silence conveys no such evidence.
    pub fn recent(&self, now: Instant) -> Option<u64> {
        self.0
            .lock()
            .filter(|(_, at, _)| now.saturating_duration_since(*at) < RATE_TTL)
            .map(|(_, _, rate)| rate as u64)
    }
}

#[derive(Default)]
pub(super) struct Meter {
    first: Option<(u64, Duration)>,
    active: bool,
    seq: u64,
}
impl Meter {
    // Count the encrypted packets, including retransmissions, over
    // two consecutive busy intervals. Idle time is never capacity.
    pub(super) fn sample(&mut self, bytes: Option<u64>, span: Duration) -> Option<[u8; 13]> {
        let prior = self.first.take();
        let bytes = bytes?;
        if !(Duration::from_millis(25)..=Duration::from_millis(100)).contains(&span) {
            return None;
        }
        let Some((n, dt)) = prior else {
            self.first = Some((bytes, span));
            return None;
        };
        let mut rate = ((n + bytes) as f64 / (dt + span).as_secs_f64()) as u64;
        if rate > MAX_RATE {
            if !self.active {
                return None;
            }
            rate = 0;
        }
        self.active = rate > 0;
        self.seq += 1;
        let mut msg = [DELIVERY; 13];
        msg[1..9].copy_from_slice(&self.seq.to_be_bytes());
        msg[9..].copy_from_slice(&(rate as u32).to_be_bytes());
        Some(msg)
    }
}

const TRAIN: u8 = 5;
const RATE: u8 = 6;
const SIZE: usize = 1136;
const COUNT: usize = 6;
pub(super) const MAX_RATE: u64 = 3_000_000;

#[derive(Default)]
pub(super) struct Startup {
    sent: OnceLock<Instant>,
    sample: OnceLock<(u64, u64)>,
}

impl Startup {
    pub(super) fn rate(&self) -> u64 {
        self.sample.get().map_or(0, |&(rate, _)| rate)
    }
}

impl Path {
    pub(super) fn report(&self, meter: &mut Meter, rx: Option<u64>, span: Duration, paths: &Paths) {
        if self.startup.sent.get().is_some()
            && let Some(msg) = meter.sample(rx, span)
            && !paths.striped()
        {
            let _ = self.conn.send_datagram(Bytes::copy_from_slice(&msg));
        }
    }
    pub fn record_delivery(&self, data: &[u8]) {
        if self.startup.sent.get().is_some() && data.len() == 13 {
            self.peer_rate.record(
                u64::from_be_bytes(data[1..9].try_into().unwrap()),
                Instant::now(),
                u32::from_be_bytes(data[9..].try_into().unwrap()),
            );
        }
    }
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
        let Some(&(rate, until)) = self.startup.sample.get() else {
            return 0;
        };
        let progress = self.delivery_progress();
        if progress >= until {
            return 0;
        }
        // A browser may open a connection well before its first file.
        // A past train on the gateway can still space one initial flight.
        // Live delivery takes over as soon as receipts start coming in.
        if self
            .startup
            .sent
            .get()
            .is_some_and(|t| t.elapsed() < Duration::from_secs(15))
            || (matches!(self.conn, Link::Caddy(_)) && progress < until / 3)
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
        // A batched read moves delay from one gap to its neighbour.
        // A single stall cannot fill all four overlapping pairs.
        let mut pairs: [u64; COUNT - 2] =
            std::array::from_fn(|i| (self.intervals[i] + self.intervals[i + 1]) / 2);
        pairs.sort_unstable();
        let mid = (pairs[1] + pairs[2]) / 2;
        if mid > 0 && pairs[0] >= mid * 2 / 3 && pairs[3] <= mid * 3 / 2 {
            let rate = (SIZE as u64 + 48) * 1_000_000 / mid;
            return (1..=MAX_RATE).contains(&rate).then_some(rate);
        }
        // Without a stable pair estimate, require three consistent gaps.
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
            // Let the other endpoint drain the opening writes before
            // measuring the return direction. The last two frames can
            // both trigger the same once-only calibration.
            let index = data[1] as usize;
            if server
                && match &p.conn {
                    Link::Caddy(_) => (COUNT - 2..COUNT).contains(&index),
                    Link::Direct(_) => self.next == 0,
                }
            {
                p.calibrate();
            }
            if let Some(rate) = self.record(index, now) {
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
                // Fix the startup allowance at probe time. A later RTT
                // change must not re-arm the hint or lock QUIC per stripe.
                let bytes = (rate as f64 * p.conn.min_rtt().as_secs_f64()) as u64;
                if p.startup
                    .sample
                    .set((rate, (3 * bytes).max(64 << 10)))
                    .is_ok()
                    && let Some(conn) = p.conn.quinn()
                {
                    congestion::initial_delivery(conn, Instant::now(), rate);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_completed_opening_flight_releases_the_solo_download_clock() {
        let ingress =
            crate::server::caddy::Ingress::new("127.0.0.1:443".parse().unwrap(), |_| true, None);
        let channel = &ingress.channel;
        channel.min_us.store(100_000, Relaxed);
        let path = Path::new(channel.clone(), 0, "test".into(), 1, false, 256);
        let now = Instant::now();
        let speed = 1_600_000;
        let opening = 480_000;
        path.startup.sent.set(now).unwrap();
        path.startup.sample.set((speed, opening)).unwrap();
        path.peer_rate.record(1, now, speed as u32);
        let paths = Paths::default();
        path.estimate.write().rtt = Duration::from_millis(100);
        path.window.store(256 << 10, Relaxed);
        paths.0.write().push(path.clone());
        let capacity = tokio::sync::Notify::new();
        let short = paths
            .assign(wire::BLOCK, false, 0, false, &capacity)
            .unwrap();
        assert_eq!(short.len(), 8 << 10);
        assert!(short.short_record);
        drop(short);
        let mut sender = downlink::Downlink::default();
        sender.update(&path, &paths, channel, now, speed, false);
        assert!(channel.solo_rate.load(Relaxed) > 0);
        path.accepted.store(opening, Relaxed);
        sender.update(&path, &paths, channel, now, speed, false);
        assert_eq!(channel.solo_rate.load(Relaxed), 0);
        sender.update(&path, &paths, channel, now, speed, true);
        assert!(path.pace.load(Relaxed) > 0);
        sender.update(
            &path,
            &paths,
            channel,
            now + Duration::from_millis(100),
            speed,
            false,
        );
        assert!(channel.solo_rate.load(Relaxed) > 0);
        sender.update(
            &path,
            &paths,
            channel,
            now + Duration::from_millis(400),
            speed,
            false,
        );
        assert_eq!(channel.solo_rate.load(Relaxed), 0);
    }

    #[test]
    fn reports_require_continuous_bulk_and_expire() {
        let now = Instant::now();
        let dt = Duration::from_millis(50);
        let mut meter = Meter::default();
        for n in [Some(20000), None, Some(30000)] {
            assert!(meter.sample(n, dt).is_none());
        }
        let msg = meter.sample(Some(20000), dt).unwrap();
        let peer = PeerRate::default();
        peer.record(2, now, u32::from_be_bytes(msg[9..].try_into().unwrap()));
        peer.record(1, now, 1);
        assert_eq!(peer.recent(now + dt), Some(500000));
        assert_eq!(peer.recent(now + dt * 7), None);

        assert!(meter.sample(Some(200000), dt).is_none());
        let high = meter.sample(Some(200000), dt).unwrap();
        assert_eq!(high[9..], [0; 4]);
        peer.record(3, now, u32::from_be_bytes(high[9..].try_into().unwrap()));
        assert_eq!(peer.recent(now + dt), Some(0));
        assert_eq!(peer.recent(now + dt * 7), None);
        for _ in 0..2 {
            assert!(meter.sample(Some(200000), dt).is_none());
        }
    }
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
        assert_eq!(sample([0, 1580, 2368, 3948, 4736, 6316]), Some(1_000_000));
        assert_eq!(sample([0, 0, 2368, 2368, 4736, 4736]), Some(1_000_000));
        assert_eq!(sample([0, 0, 0, 0, 8500, 8500]), None);
        assert_eq!(sample([0, 21, 42, 63, 84, 105]), None);
        assert_eq!(sample([0, 20, 40, 3500, 6600, 10000]), None);
    }
}
