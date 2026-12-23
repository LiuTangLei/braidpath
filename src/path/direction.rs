//! Estimate excess *outbound* delay inside one session. All paths
//! share the same two monotonic clocks. Their unknown offset cancels when
//! comparing two peer-arrival minus local-send measurements.
use super::*;
use bytes::Bytes;

pub const PULSE: u8 = 7;
pub const REPLY: u8 = 8;
pub const MARK: u8 = 9;
const PERIOD: Duration = Duration::from_millis(500);
const UNKNOWN: u64 = u64::MAX;

#[derive(Default)]
struct Sample {
    sent: u64,
    inbound: Inbound,
    offset: Option<(Instant, i64)>,
    forward_floor: Option<(Instant, i64)>,
}

impl Sample {
    // This comparison is local to a path. An increase in the return
    // delay changes the reply time but not the timestamp inside it.
    fn outbound(&mut self, at: Instant, offset: i64) {
        let floor = self.forward_floor.get_or_insert((at, offset));
        if offset < floor.1 || at.saturating_duration_since(floor.0) > PERIOD * 8 {
            *floor = (at, offset);
        }
        self.offset = Some((at, offset));
    }

    fn forward_clear(&self, now: Instant) -> bool {
        self.offset
            .zip(self.forward_floor)
            .is_some_and(|((at, value), (_, floor))| {
                now.saturating_duration_since(at) <= PERIOD * 2
                    && value.saturating_sub(floor) <= 8_000
            })
    }
}

// Measure changes on the return leg separately from local send time.
// Only compare samples from this path and a short, continuous epoch.
#[derive(Default)]
struct Inbound {
    floor: Option<(Instant, i64)>,
    delayed: bool,
    recovered: bool,
}

impl Inbound {
    fn observe(&mut self, at: Instant, offset: i64, mark: bool, threshold: i64) -> bool {
        if self.recovered {
            return false;
        }
        let (start, floor) = self.floor.get_or_insert((at, offset));
        if at.saturating_duration_since(*start) > PERIOD * 4 {
            *start = at;
            *floor = offset;
            self.delayed = false;
        }
        *floor = (*floor).min(offset);
        let extra = offset.saturating_sub(*floor);
        if mark && extra >= threshold {
            self.delayed = true;
        }
        if mark && self.delayed && extra < threshold / 2 {
            self.recovered = true;
        }
        self.recovered
    }
}

// A receiver sends a bounded train of timestamps as real unidirectional
// streams arrive. Do not wait for a reply, or block delivery on a probe.
#[derive(Default)]
pub struct Marks {
    next_us: u64,
    count: u8,
}
impl Marks {
    pub fn send(&mut self, path: &Path, started: Instant) {
        if self.count >= 12 {
            return;
        }
        let now = started.elapsed().as_micros() as u64;
        if now < self.next_us || !path.udp_room(9, true) {
            return;
        }
        let mut data = [MARK; 9];
        data[1..].copy_from_slice(&now.to_be_bytes());
        let _ = path.conn.send_datagram(Bytes::copy_from_slice(&data));
        self.next_us = now + (path.estimate.read().rtt.as_micros() as u64 / 2).max(8000);
        self.count += 1;
    }
}

pub(super) struct Direction {
    pending: Mutex<Sample>,
    extra_us: AtomicU64,
}

impl Default for Direction {
    fn default() -> Self {
        Self {
            pending: Mutex::default(),
            extra_us: UNKNOWN.into(),
        }
    }
}

fn frame(tag: u8, sent: u64, received: u64) -> Bytes {
    let mut packet = [tag; 17];
    packet[1..9].copy_from_slice(&sent.to_be_bytes());
    packet[9..].copy_from_slice(&received.to_be_bytes());
    Bytes::copy_from_slice(&packet)
}

impl Path {
    pub fn sample_direction(&self, data: &[u8], now: u64, changed: &Notify) {
        let mark = data.first() == Some(&MARK);
        if data.len() != if mark { 9 } else { 17 } {
            return;
        }
        let sent = u64::from_be_bytes(data[1..9].try_into().unwrap());
        if (mark || data[0] == PULSE)
            && sent > 0
            && let Ok(remote) = i64::try_from(sent)
        {
            let threshold = (self.estimate.read().rtt.as_micros() as i64 / 14).clamp(3000, 7000);
            let drained = self.direction.pending.lock().inbound.observe(
                Instant::now(),
                now as i64 - remote,
                mark,
                threshold,
            );
            if drained {
                congestion::return_recovered(&self.conn);
            }
        }
        if data[0] == PULSE {
            if self.udp_room(17, true) {
                let _ = self.conn.send_datagram(frame(REPLY, sent, now));
            }
        } else if data[0] == REPLY && sent != 0 {
            let mut current = self.direction.pending.lock();
            if current.sent == sent {
                current.sent = 0;
                let peer = u64::from_be_bytes(data[9..].try_into().unwrap());
                if let Ok(us) = i64::try_from(peer) {
                    current.outbound(Instant::now(), us - sent as i64);
                }
                changed.notify_one();
            }
        }
    }

    // Never use this exception to raise congestion windows, admit a
    // bulk stripe or infer spare capacity on an unmeasured path.
    pub fn queued_outbound(&self, estimate: Estimate) -> bool {
        estimate.standing_queue(self.conn.min_rtt())
            && (self.extra_us().is_none()
                || !self.direction.pending.lock().forward_clear(Instant::now()))
    }

    pub fn extra_us(&self) -> Option<u64> {
        let value = self.direction.extra_us.load(Relaxed);
        (value != UNKNOWN).then_some(value)
    }

    pub fn close_in_direction(&self, first: &Path) -> bool {
        self.extra_us()
            .zip(first.extra_us())
            .is_some_and(|(other, best)| other <= best + 20_000)
    }

    pub(super) fn urgent_cost(&self, e: Estimate, flight: u64, bytes: usize) -> f64 {
        let cost = e.cost(flight, bytes, true);
        match self.extra_us() {
            Some(us) => cost - e.rtt.as_secs_f64() * 0.5 - e.queue + us as f64 * 1e-6,
            None => cost,
        }
    }
}

fn excess(offset: Option<i64>, best: Option<i64>) -> u64 {
    match offset.zip(best) {
        Some((sample, base)) => sample.saturating_sub(base).clamp(0, 2_000_000) as u64,
        None => UNKNOWN,
    }
}

impl Paths {
    pub async fn track_directions(&self, session: &crate::session::Session) {
        let mut next = tokio::time::Instant::now();
        let mut last = session.dgrams.serial();
        let mut busy_since_probe = false;
        loop {
            // A completed sample changes the ranking immediately. It does
            // not reset the next measurement or trigger another exchange.
            let probe = tokio::select! {
                _=tokio::time::sleep_until(next)=>true,
                _=session.measured.notified()=>false,
            };
            let paths = self.0.read();
            let mut offsets = [None; 8];
            let now = Instant::now();
            let serial = session.dgrams.serial();
            if probe {
                busy_since_probe = serial != last;
            }
            // Extra UDP sockets can take different routes in either
            // direction. Only sample them during sustained use, after
            // expansion, and never add probes to a constrained route.
            let active = paths.len() > 1
                && (session.game
                    || paths.iter().any(|p| p.route != paths[0].route)
                    || (busy_since_probe
                        && paths.len() > 2
                        && session.count.delivered.load(Relaxed) >= 32
                        && !session.budget.routes.narrow(&paths[0], now)));
            for (p, slot) in paths.iter().zip(&mut offsets) {
                if active
                    && !p.estimate.read().silent()
                    && p.conn.close_reason().is_none()
                    && let Some((t, observed)) = p.direction.pending.lock().offset
                    && now.saturating_duration_since(t) < PERIOD * 4
                {
                    *slot = Some(observed);
                }
            }
            let mut measured = offsets.iter().flatten().copied();
            let best = measured.next().zip(measured.min()).map(|(a, b)| a.min(b));
            for (p, offset) in paths.iter().zip(offsets) {
                p.direction.extra_us.store(excess(offset, best), Relaxed);
            }
            if probe {
                let mut interval = if active && busy_since_probe {
                    Duration::from_millis(100)
                } else {
                    PERIOD
                };
                last = serial;
                if active {
                    for p in paths.iter().filter(|p| p.udp_room(17, true)) {
                        let sent = (session.started.elapsed().as_micros() as u64).max(1);
                        p.direction.pending.lock().sent = sent;
                        let _ = p.conn.send_datagram(frame(PULSE, sent, 0));
                        interval = interval.max(p.estimate.read().rtt * 2);
                    }
                }
                next = tokio::time::Instant::now() + interval.min(PERIOD);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_late_reply_is_distinct_from_a_late_forward_arrival() {
        let now = Instant::now();
        for offset in [-5_000_000, 3_000_000] {
            let mut s = Sample::default();
            assert!(!s.forward_clear(now));
            s.outbound(now, offset);
            let late = now + Duration::from_millis(150);
            s.outbound(late, offset + 250);
            assert!(s.forward_clear(late));
            assert!(!s.forward_clear(late + 3 * PERIOD));
            s.outbound(late + PERIOD, offset + 13_000);
            assert!(!s.forward_clear(late + PERIOD));
            s.outbound(late + 2 * PERIOD, offset - 5_000);
            assert!(s.forward_clear(late + 2 * PERIOD));
        }
    }

    #[test]
    fn return_recovery_requires_a_rise_and_fall_in_the_same_epoch() {
        let t = Instant::now();
        for offset in [-3_000_000, 5_000_000] {
            let mut a = Inbound::default();
            assert!(!a.observe(t, offset, false, 4000));
            assert!(!a.observe(t, offset + 15000, true, 4000));
            assert!(!a.observe(t, offset, false, 4000));
            assert!(!a.observe(t, offset + 8000, true, 4000));
            assert!(a.observe(t, offset + 400, true, 4000));
            assert!(!a.observe(t, offset, true, 4000));
            let mut b = Inbound::default();
            assert!(!b.observe(t, offset, false, 4000));
            assert!(!b.observe(t, offset + 15000, true, 4000));
            assert!(!b.observe(t + PERIOD * 5, offset, true, 4000));
        }
    }

    #[test]
    fn link_ranking_does_not_require_synchronized_clocks() {
        for phase in [-9_000_000, 0, 5_000_000] {
            assert_eq!(excess(Some(phase + 25_000), Some(phase + 8_000)), 17_000);
            assert_eq!(excess(None, Some(phase + 8_000)), UNKNOWN);
        }
    }
}
