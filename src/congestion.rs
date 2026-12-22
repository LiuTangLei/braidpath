//! A delay-targeted congestion window, driven by QUIC's real ACK clock.
//! Startup is ACK-clocked, steady state uses path rounds. Idle traffic cannot ratchet up the
//! sending window. A standing queue, ECN, or persistent loss triggers drain.
use quinn::congestion::{Controller, ControllerFactory};
use quinn_proto::RttEstimator;
use std::{
    any::Any,
    sync::Arc,
    time::{Duration, Instant},
};

pub struct Adaptive;

pub fn snapshot(controller: Box<dyn Controller>) -> Option<serde_json::Value> {
    let w = controller.into_any().downcast::<Window>().ok()?;
    Some(serde_json::json!({
        "startup": w.startup,
        "baseline_us": (w.base != Duration::MAX).then_some(w.base.as_micros() as u64),
        "delivered_bps": (w.delivered_rate * 8.) as u64,
        "train_bps": (w.train.observations >= 3).then_some((w.train.rate * 8.) as u64),
        "loss": w.loss_fraction
    }))
}
impl ControllerFactory for Adaptive {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(Window::new(now, current_mtu))
    }
}

// QUIC transmits small packet trains on one pacing tick. When several
// separate ACKs for such a train arrive, their spacing gives an early
// indication of bottleneck service. No probe traffic is generated.
#[derive(Clone)]
struct Train {
    sent: Instant,
    first: Instant,
    last: Instant,
    bytes: u64,
    rate: f64,
    observations: u32,
}
impl Train {
    fn new(now: Instant) -> Self {
        Self {
            sent: now,
            first: now,
            last: now,
            bytes: 0,
            rate: 0.,
            observations: 0,
        }
    }
    fn ack(&mut self, sent: Instant, now: Instant, bytes: u64, mtu: u64) {
        if bytes < mtu / 2 || sent < self.sent {
            return;
        }
        if sent.duration_since(self.sent) > Duration::from_micros(100) {
            let dt = self.last.duration_since(self.first);
            if dt >= Duration::from_micros(400) && self.bytes >= 4 * mtu {
                let sample = self.bytes as f64 / dt.as_secs_f64();
                if self.observations == 0 {
                    self.rate = sample;
                } else {
                    // Bound the influence of a single compressed ACK.
                    self.rate += 0.25 * (sample.min(self.rate * 2.) - self.rate);
                }
                self.observations += 1;
            }
            self.sent = sent;
            self.first = now;
            self.bytes = 0;
        } else if now > self.first {
            self.bytes += bytes;
        }
        self.last = now;
    }
    fn near_capacity(&self, window: u64, base: Duration) -> bool {
        self.observations >= 3 && window as f64 >= self.rate * base.as_secs_f64() * 0.72
    }
    fn burst_delay(&self, mtu: u64) -> Duration {
        // At a low link rate the pacer's minimum burst can add several
        // milliseconds even without a persistent queue.
        let seconds = if self.observations < 3 {
            0.004
        } else {
            (8 * mtu) as f64 / self.rate
        };
        Duration::from_secs_f64(seconds.min(0.005))
    }
}

#[derive(Clone)]
struct Window {
    mtu: u64,
    cwnd: u64,
    start: Instant,
    last_ack: Instant,
    base: Duration,
    mean: Duration,
    acked: u64,
    lost: u64,
    loss_fraction: f64,
    loss_observed: u64,
    loss_missing: u64,
    peak: u64,
    startup: bool,
    last_cut: Instant,
    delivered_rate: f64,
    latest: Duration,
    batch: u64,
    ack_min: Duration,
    train: Train,
    rising_bytes: u64,
    clear_rounds: u8,
    period: Instant,
    previous_low: Duration,
    current_low: Duration,
}
impl Window {
    fn new(now: Instant, mtu: u16) -> Self {
        Self {
            mtu: mtu.into(),
            cwnd: 10 * mtu as u64,
            start: now,
            last_ack: now,
            base: Duration::MAX,
            mean: Duration::ZERO,
            acked: 0,
            lost: 0,
            loss_fraction: 0.,
            loss_observed: 0,
            loss_missing: 0,
            peak: 0,
            startup: true,
            last_cut: now,
            delivered_rate: 0.,
            latest: Duration::ZERO,
            batch: 0,
            ack_min: Duration::MAX,
            train: Train::new(now),
            rising_bytes: 0,
            clear_rounds: 0,
            period: now,
            previous_low: Duration::MAX,
            current_low: Duration::MAX,
        }
    }
    fn reset(&mut self, now: Instant) {
        self.start = now;
        self.mean = Duration::ZERO;
        self.acked = 0;
        self.lost = 0;
        self.peak = 0;
    }
    fn observe_delay(&mut self, now: Instant, sample: Duration) {
        // Minima of *smoothed* samples from two rolling epochs. A single
        // compressed ACK or a previous route cannot set the floor forever.
        let age = now.saturating_duration_since(self.period);
        if age >= Duration::from_secs(8) {
            self.previous_low = if age < Duration::from_secs(16) {
                self.current_low
            } else {
                Duration::MAX
            };
            self.current_low = Duration::MAX;
            self.period = now;
        }
        self.current_low = self.current_low.min(sample);
        self.base = self.previous_low.min(self.current_low);
        self.latest = sample;
    }
    fn startup_ack(&mut self, now: Instant, in_flight: u64) {
        let bytes = std::mem::take(&mut self.batch);
        let raw = std::mem::replace(&mut self.ack_min, Duration::MAX);
        if !self.startup || bytes == 0 || (in_flight + bytes) * 4 < self.cwnd * 3 {
            return;
        }
        let smoothed = self.latest.saturating_sub(self.base);
        // The shortest sample in an ACK batch is usually the newest packet.
        // Reserve the negotiated ACK delay. Only trust a rising raw sample
        // when the smoothed history also shows a developing queue.
        let queue = if raw != Duration::MAX && smoothed > Duration::from_micros(700) {
            smoothed.max(raw.saturating_sub(self.base + Duration::from_millis(2)))
        } else {
            smoothed
        };
        // RTT feedback lags a full flight. Drain immediately if the ACK train
        // already shows growing delay, including in the middle of a round.
        let threshold = (self.base / 14)
            .clamp(Duration::from_millis(3), Duration::from_millis(7))
            .max(self.train.burst_delay(self.mtu));
        if queue > threshold {
            self.rising_bytes += bytes;
        } else {
            self.rising_bytes = 0;
        }
        // A single delayed ACK cannot end discovery. Require a sustained
        // train, measured in bytes so ACK coalescing does not alter the rule.
        if self.rising_bytes >= 6 * self.mtu && self.cwnd >= 16 * self.mtu {
            self.startup = false;
            self.last_cut = now;
            self.cwnd = self.cwnd * 3 / 4;
            self.reset(now);
        } else {
            let gain = if queue > threshold / 2 || self.train.near_capacity(self.cwnd, self.base) {
                bytes / 6
            } else if self.cwnd < 32 * self.mtu {
                bytes
            } else {
                bytes * 3 / 4
            };
            self.cwnd = (self.cwnd + gain).min(32 << 20);
        }
    }
    // ACKs and loss declarations for the same flight can straddle several
    // rounds. Only *new* loss evidence can request a loss-only window cut.
    // The smoothed fraction is retained for the delay controller.
    fn loss_feedback(&mut self) -> bool {
        self.loss_observed += self.acked + self.lost;
        self.loss_missing += self.lost;
        if self.loss_observed < 48 * self.mtu {
            return false;
        }
        let fraction = self.loss_missing as f64 / self.loss_observed as f64;
        self.loss_observed = 0;
        self.loss_missing = 0;
        self.loss_fraction += 0.35 * (fraction - self.loss_fraction);
        fraction > 0.30 && self.loss_fraction > 0.25
    }
    fn finish_round(&mut self, now: Instant) {
        let rtt = self.mean.as_secs_f64();
        let base = self.base.as_secs_f64().min(rtt);
        let queue = rtt - base;
        // The QUIC pacer can release a train of ten packets at once. At
        // modest rates its serialization delay is visible even on an empty
        // link. Keep a short memory of recently *delivered* service.
        let elapsed = now
            .saturating_duration_since(self.start)
            .as_secs_f64()
            .max(base)
            .max(0.001);
        let active = self.peak * 4 >= self.cwnd * 3 || self.acked + self.lost >= self.cwnd * 3 / 4;
        let severe = self.loss_feedback();
        let w = self.cwnd as f64;
        let mtu = self.mtu as f64;
        let rate = self.acked as f64 / elapsed;

        self.delivered_rate = (self.delivered_rate * 0.98).max(rate);
        let goal = (base * 0.012 + 0.003).clamp(0.003, 0.005);
        if active && queue < goal * 0.75 && !severe {
            self.clear_rounds = self.clear_rounds.saturating_add(1);
        } else {
            self.clear_rounds = 0;
        }
        let floor = self.delivered_rate * (base + goal * 0.5);
        // A drained, loss-free flight gives fresh propagation evidence. If
        // the path got longer, release the old floor and resume discovery.
        if active
            && self.lost == 0
            && self.cwnd <= 10 * self.mtu
            && queue > goal
            && now.saturating_duration_since(self.last_cut) > Duration::from_secs(1)
        {
            self.current_low = self.mean;
            self.previous_low = Duration::MAX;
            self.startup = true;
            self.train = Train::new(now);
            self.rising_bytes = 0;
            self.last_cut = now;
            self.reset(now);
            return;
        }
        let next = if !active {
            w
        } else if severe || queue > goal * 1.75 || (queue > goal && self.loss_fraction > 0.18) {
            self.startup = false;
            let drain = ((base + goal * 0.6) / rtt.max(1e-6)).clamp(0.6, 0.96);
            if severe {
                w * drain.min(0.8)
            } else {
                (w * drain).max(floor.min(w * 0.99))
            }
        } else if self.startup {
            w
        } else if queue > goal * 1.12 {
            self.startup = false;
            (w * 0.96).max(floor.min(w))
        } else {
            self.startup = false;
            let margin = (1. - queue / (goal * 1.15)).clamp(0.06, 1.);
            if self.clear_rounds >= 2 && !self.train.near_capacity(self.cwnd, self.base) {
                // Re-probe after two busy rounds without a standing queue.
                w + (w * 0.35).max(mtu) * margin.max(0.65)
            } else {
                w + (w * 0.08).max(mtu) * margin
            }
        };
        self.cwnd = (next as u64).clamp(4 * self.mtu, 32 << 20);
        self.reset(now);
    }
}

impl Controller for Window {
    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        _limited: bool,
        rtt: &RttEstimator,
    ) {
        if now.saturating_duration_since(self.last_ack) > Duration::from_secs(1).max(rtt.get() * 4)
        {
            self.reset(now);
            self.clear_rounds = 0;
            self.loss_observed = 0;
            self.loss_missing = 0;
            self.train = Train::new(now);
        }
        self.last_ack = now;
        self.train.ack(sent, now, bytes, self.mtu);
        self.ack_min = self.ack_min.min(now.saturating_duration_since(sent));
        let sample = if rtt.get() == crate::net::INITIAL_RTT && rtt.min() == crate::net::INITIAL_RTT
        {
            now.saturating_duration_since(sent)
                .max(Duration::from_micros(100))
        } else {
            rtt.get()
        };
        self.observe_delay(now, sample);
        self.batch += bytes;
        let n = self.acked + bytes;
        if n > 0 {
            self.mean = Duration::from_secs_f64(
                (self.mean.as_secs_f64() * self.acked as f64 + sample.as_secs_f64() * bytes as f64)
                    / n as f64,
            );
        }
        self.acked = n;
    }
    fn on_end_acks(&mut self, now: Instant, in_flight: u64, _limited: bool, _largest: Option<u64>) {
        self.startup_ack(now, in_flight);
        self.peak = self.peak.max(in_flight);
        if self.acked > 0
            && now.saturating_duration_since(self.start) >= self.base.max(Duration::from_millis(1))
        {
            self.finish_round(now);
        }
    }
    fn on_congestion_event(&mut self, now: Instant, sent: Instant, persistent: bool, lost: u64) {
        if persistent {
            self.delivered_rate = 0.;
            self.loss_fraction = 0.;
            self.loss_observed = 0;
            self.loss_missing = 0;
            self.train = Train::new(now);
            self.cwnd = self.mtu * 4;
            self.startup = true;
            self.last_cut = now;
            self.reset(now);
        } else if lost == 0 && sent >= self.last_cut {
            // ECN is an explicit signal even if there were no missing packets.
            self.cwnd = (self.cwnd * 3 / 4).max(4 * self.mtu);
            self.startup = false;
            self.last_cut = now;
            self.reset(now);
        } else {
            self.lost += lost;
        }
    }
    fn on_mtu_update(&mut self, mtu: u16) {
        self.mtu = mtu.into();
        self.cwnd = self.cwnd.max(4 * self.mtu);
    }
    fn window(&self) -> u64 {
        self.cwnd
    }
    fn initial_window(&self) -> u64 {
        10 * self.mtu
    }
    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }
    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_loss_burst_cannot_keep_cutting_subsequent_clean_rounds() {
        let now = Instant::now();
        let mut w = Window::new(now, 1200);
        w.base = Duration::from_millis(52);
        w.cwnd = 24_000;
        w.startup = false;
        w.loss_fraction = 0.35;
        w.acked = 24 * w.mtu;
        w.lost = 24 * w.mtu;
        w.mean = w.base;
        w.finish_round(now + w.base);
        let cut = w.cwnd;
        assert!(cut < 24_000);
        for i in 2..=5 {
            w.acked = w.cwnd;
            w.mean = w.base + Duration::from_millis(1);
            w.finish_round(now + w.base * i);
            assert!(w.cwnd >= cut);
        }
        assert!(w.cwnd > 24_000);
        let recovered = w.cwnd;
        w.acked = 24 * w.mtu;
        w.lost = 48 * w.mtu;
        w.mean = w.base;
        w.finish_round(now + w.base * 6);
        assert!(w.cwnd < recovered);
    }
    #[test]
    fn several_spaced_trains_temper_growth_near_capacity() {
        let t = Instant::now();
        let mut train = Train::new(t);
        let base = Duration::from_millis(80);
        for i in 1..=4 {
            let sent = t + Duration::from_millis(i * 4);
            train.ack(sent, sent + base, 1200, 1200);
            for j in 1..=6 {
                train.ack(
                    sent,
                    sent + base + Duration::from_micros(120 * j),
                    1200,
                    1200,
                );
            }
        }
        assert!(!train.near_capacity(400_000, base));
        assert!(train.near_capacity(800_000, base));
        let mut compressed = Train::new(t);
        for i in 1..=10 {
            let sent = t + Duration::from_millis(i);
            for _ in 0..10 {
                compressed.ack(sent, sent + base, 1200, 1200);
            }
        }
        assert!(!compressed.near_capacity(800_000, base));
    }
    #[test]
    fn old_route_cannot_hold_window_at_minimum() {
        let now = Instant::now();
        let mut w = Window::new(now, 1200);
        w.observe_delay(now, Duration::from_millis(15));
        w.startup = false;
        w.cwnd = 4800;
        w.acked = 4800;
        w.mean = Duration::from_millis(23);
        w.finish_round(now + Duration::from_secs(2));
        w.observe_delay(now + Duration::from_secs(2), Duration::from_millis(22));
        assert!(w.startup);
        assert_eq!(w.base, Duration::from_millis(22));
        w.observe_delay(now + Duration::from_secs(30), Duration::from_millis(50));
        assert_eq!(w.base, Duration::from_millis(50));
    }
    #[test]
    fn delayed_ack_is_not_a_standing_queue() {
        let now = Instant::now();
        let mut w = Window::new(now, 1200);
        w.base = Duration::from_millis(80);
        w.cwnd = 48000;
        w.latest = Duration::from_millis(90);
        w.batch = 3600;
        w.startup_ack(now, 48000);
        assert!(w.startup);
        w.latest = w.base;
        w.batch = 2400;
        w.startup_ack(now, w.cwnd);
        assert_eq!(w.rising_bytes, 0);
        w.latest = w.base + Duration::from_millis(12);
        for _ in 0..4 {
            w.batch = 2400;
            w.startup_ack(now, w.cwnd);
        }
        assert!(!w.startup);
        assert!(w.cwnd < 48000);
    }
    #[test]
    fn light_demand_cannot_inflate_window_and_queue_drains() {
        let now = Instant::now();
        let mut w = Window::new(now, 1200);
        w.base = Duration::from_millis(20);
        for _ in 0..50 {
            w.acked = 1000;
            w.mean = w.base;
            w.finish_round(now);
        }
        assert_eq!(w.cwnd, w.initial_window());
        w.acked = 10000;
        w.lost = 1200;
        w.batch = 2400;
        w.latest = w.base;
        w.startup_ack(now, 10000);
        w.mean = w.base;
        w.finish_round(now);
        let growing = w.cwnd;
        assert!(growing > w.initial_window());
        w.acked = growing;
        w.mean = w.base * 2;
        w.finish_round(now);
        assert!(w.cwnd < growing);
        w.on_congestion_event(now, now, true, 9000);
        assert_eq!(w.cwnd, 4800);
    }
}
