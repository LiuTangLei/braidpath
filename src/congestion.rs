//! A delay-targeted congestion window, driven by QUIC's real ACK clock.
//! Startup is ACK-clocked, steady state uses path rounds. Idle traffic cannot ratchet up the
//! sending window. A standing queue, ECN, or persistent loss triggers drain.
use quinn::congestion::{Controller, ControllerFactory};
use quinn_proto::RttEstimator;
use std::{
    any::Any,
    collections::HashMap,
    net::IpAddr,
    sync::{
        Arc, OnceLock, Weak,
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};

pub struct Adaptive;

pub fn mark_datagrams(conn: &quinn::Connection) {
    if let Ok(w) = conn.congestion_state().into_any().downcast::<Window>() {
        w.datagrams.store(true, Relaxed);
    }
}

// TCP and datagrams have separate congestion windows. After authentication
// they can use a recent, measured rate on the same uplink and peer IP as
// evidence for the first busy flight. No state outlives its connections.
#[derive(Default)]
pub struct Routes(parking_lot::Mutex<HashMap<(usize, IpAddr), Weak<Service>>>);

impl Routes {
    pub fn join(&self, path: &crate::path::Path, signal: &Arc<tokio::sync::Notify>) {
        let conn = &path.conn;
        let Ok(w) = conn.congestion_state().into_any().downcast::<Window>() else {
            return;
        };
        let _ = w.feedback.set(Feedback {
            bytes: path.window.clone(),
            signal: signal.clone(),
        });
        w.publish();
        let key = (path.group, conn.remote_address().ip().to_canonical());
        let mut routes = self.0.lock();
        routes.retain(|_, v| v.strong_count() > 0);
        let slot = routes.entry(key).or_default();
        let service = slot.upgrade().unwrap_or_else(|| {
            let service = Arc::new(Service::default());
            *slot = Arc::downgrade(&service);
            service
        });
        // The controller snapshot and live controller share this one cell.
        let _ = w.service.set(service);
    }
}

#[derive(Default)]
struct Service(parking_lot::Mutex<Option<Sample>>);

struct Sample {
    at: Instant,
    base: Duration,
    rate: f64,
    confirmed: f64,
}
impl Sample {
    fn current(&self, now: Instant, base: Duration) -> bool {
        now.saturating_duration_since(self.at) < Duration::from_secs(30)
            && self.base.abs_diff(base) <= self.base / 4
    }
}
impl Service {
    fn record(&self, now: Instant, base: Duration, rate: f64) {
        let mut sample = self.0.lock();
        let confirmed = sample
            .as_ref()
            .filter(|s| s.current(now, base))
            .map_or(0., |s| s.rate.min(rate));
        *sample = Some(Sample {
            at: now,
            base,
            rate,
            confirmed,
        });
    }
    // None is reserved for a genuinely new route. Stale or invalidated
    // measurements must not turn into permission to probe a second time.
    fn credit(&self, now: Instant, base: Duration) -> Option<u64> {
        self.0.lock().as_ref().map(|s| {
            if s.current(now, base) {
                (s.confirmed * base.as_secs_f64() / 4.) as u64
            } else {
                0
            }
        })
    }
}

pub fn snapshot(controller: Box<dyn Controller>) -> Option<serde_json::Value> {
    let w = controller.into_any().downcast::<Window>().ok()?;
    Some(serde_json::json!({
        "startup": w.startup,
        "mtu": w.mtu,
        "warm_bytes": w.warm_bytes,
        "probe_bytes": w.probe_bytes,
        "baseline_us": (w.base != Duration::MAX).then_some(w.base.as_micros() as u64),
        "delivered_bps": (w.delivered_rate * 8.) as u64,
        "standing_us": w.standing.as_micros() as u64,
        "variation_us": w.variation.as_micros() as u64,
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
    sampled: Instant,
    hints: [f64; 2],
    bytes: u64,
    delivered: u64,
    rate: f64,
    observations: u32,
}
impl Train {
    fn new(now: Instant) -> Self {
        Self {
            sent: now,
            first: now,
            last: now,
            sampled: now,
            hints: [0.; 2],
            bytes: 0,
            delivered: 0,
            rate: 0.,
            observations: 0,
        }
    }
    fn ack(&mut self, sent: Instant, now: Instant, bytes: u64, mtu: u64, base: Duration) {
        if bytes < mtu / 2 || sent < self.sent {
            return;
        }
        // Kernel segmentation is optional. A single pacing opportunity
        // can span several writes on sockets without UDP segmentation.
        if sent.duration_since(self.sent) > Duration::from_micros(650) {
            let dt = self.last.duration_since(self.first);
            // High-rate trains are too short for the steady-state filter.
            // Only use their lower estimate to accelerate discovery.
            if dt >= Duration::from_micros(60) && self.bytes >= 3 * mtu {
                self.hints = [self.hints[1], self.bytes as f64 / dt.as_secs_f64()];
            } else if self.delivered >= 6 * mtu && base != Duration::MAX {
                self.hints = [self.hints[1], self.service(base)];
            }
            if dt >= Duration::from_micros(400) && self.bytes >= 3 * mtu {
                let sample = self.bytes as f64 / dt.as_secs_f64();
                if self.observations == 0 {
                    self.rate = sample;
                } else {
                    // Bound the influence of a single compressed ACK.
                    self.rate += 0.25 * (sample.min(self.rate * 2.) - self.rate);
                }
                self.observations += 1;
                self.sampled = now;
            }
            self.sent = sent;
            self.first = now;
            self.bytes = 0;
            self.delivered = 0;
        } else if now > self.first {
            self.bytes += bytes;
        }
        self.delivered += bytes;
        self.last = now;
    }
    fn service(&self, base: Duration) -> f64 {
        let elapsed =
            self.last.duration_since(self.sent).saturating_sub(base) + Duration::from_millis(1);
        self.delivered as f64 / elapsed.as_secs_f64()
    }
    fn initial_target(&self, base: Duration, mtu: u64) -> u64 {
        let pair = self.hints[0].min(self.hints[1]);
        // Coalesced ACKs have no measurable spacing. Even then, a full
        // train delivered close to the propagation floor gives a bounded
        // service estimate. Include a timing margin on every sample.
        let first = if self.delivered >= 5 * mtu {
            (self.service(base) * base.as_secs_f64() * 0.35) as u64
        } else {
            0
        };
        ((pair * base.as_secs_f64() * 0.65) as u64).max(first.min(64 * mtu))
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

// The bulk dispatcher needs to know about window jumps before the first
// whole stripe has been acknowledged. It reads this without locking Quinn.
struct Feedback {
    bytes: Arc<AtomicU64>,
    signal: Arc<tokio::sync::Notify>,
}

#[derive(Clone)]
struct Window {
    feedback: Arc<OnceLock<Feedback>>,
    datagrams: Arc<AtomicBool>,
    service: Arc<OnceLock<Arc<Service>>>,
    burst_start: Instant,
    burst_packets: u8,
    warm_bytes: u64,
    probe_bytes: u64,
    mtu: u64,
    cwnd: u64,
    start: Instant,
    last_ack: Instant,
    base: Duration,
    mean: Duration,
    acked: u64,
    small_acked: u64,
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
    round_min: Duration,
    previous_min: Duration,
    standing: Duration,
    previous_flight: Option<(u64, Duration)>,
    variation: Duration,
    train: Train,
    rising_bytes: u64,
    last_probe: Instant,
    probe_acked: u64,
    clear_rounds: u8,
    period: Instant,
    previous_low: Duration,
    current_low: Duration,
}
impl Window {
    fn new(now: Instant, mtu: u16) -> Self {
        Self {
            feedback: Arc::default(),
            datagrams: Arc::default(),
            service: Arc::default(),
            burst_start: now,
            burst_packets: 0,
            warm_bytes: 0,
            probe_bytes: 0,
            mtu: mtu.into(),
            cwnd: 10 * mtu as u64,
            start: now,
            last_ack: now,
            base: Duration::MAX,
            mean: Duration::ZERO,
            acked: 0,
            small_acked: 0,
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
            round_min: Duration::MAX,
            previous_min: Duration::MAX,
            standing: Duration::ZERO,
            previous_flight: None,
            variation: Duration::ZERO,
            train: Train::new(now),
            rising_bytes: 0,
            last_probe: now,
            probe_acked: 0,
            clear_rounds: 0,
            period: now,
            previous_low: Duration::MAX,
            current_low: Duration::MAX,
        }
    }
    fn publish(&self) {
        let Some(feed) = self.feedback.get() else {
            return;
        };
        let prev = feed.bytes.load(Relaxed);
        if self.cwnd.abs_diff(prev) < (prev / 8).max(4096) {
            return;
        }
        feed.bytes.store(self.cwnd, Relaxed);
        if self.cwnd > prev {
            feed.signal.notify_waiters();
        }
    }
    fn reset(&mut self, now: Instant) {
        self.start = now;
        self.mean = Duration::ZERO;
        self.acked = 0;
        self.small_acked = 0;
        self.lost = 0;
        self.peak = 0;
        self.round_min = Duration::MAX;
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
        self.round_min = self.round_min.min(raw);
        if !self.startup || bytes == 0 || (in_flight + bytes).max(self.peak) * 4 < self.cwnd * 3 {
            return;
        }
        let smoothed = self.latest.saturating_sub(self.base);
        // The shortest sample in an ACK batch is usually the newest packet.
        // Reserve the negotiated ACK delay. Only trust a rising raw sample
        // when the smoothed history also shows a developing queue.
        let queue = if raw != Duration::MAX && smoothed > Duration::from_micros(700) {
            let allowance = if bytes >= 2 * self.mtu {
                Duration::from_millis(2)
            } else {
                crate::net::ACK_DELAY
            };
            let fresh = raw.saturating_sub(self.base);
            // A retransmission can lift the smoothed RTT long after new
            // packets are again arriving at the propagation floor.
            smoothed
                .max(fresh.saturating_sub(allowance))
                .min(fresh + Duration::from_micros(600))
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
        let sustained = 6 * self.mtu;
        if self.rising_bytes >= sustained && self.cwnd >= 16 * self.mtu {
            self.startup = false;
            self.last_cut = now;
            // A modest overshoot after a measured, clean flight does not
            // require abandoning a quarter of the proven service rate.
            let delivered = (self.delivered_rate * self.base.as_secs_f64()) as u64;
            let keep = if self.lost == 0 && self.loss_fraction < 0.01 && queue < threshold * 2 {
                delivered.min(self.cwnd * 9 / 10)
            } else {
                0
            };
            self.cwnd = (self.cwnd * 3 / 4).max(keep);
            self.reset(now);
        } else {
            // At most one jump per flight. QUIC pacing still spaces
            // out the additional credit.
            let missing = self.lost + self.loss_missing > 0;
            let near = self.train.near_capacity(self.cwnd, self.base);
            // Rate hints can be compressed by the receiver. Use them
            // only to bootstrap a small window. Once several full
            // trains are in flight, rely on the ordinary ACK clock.
            if self.cwnd <= 128 * self.mtu
                && !near
                && !missing
                && self.loss_fraction < 0.01
                && queue < threshold / 2
                && self.base > Duration::from_millis(30)
                && now.saturating_duration_since(self.last_probe) >= self.base
            {
                // A few early ACKs for the new flight can precede the
                // first loss declarations. Require fresh data from that
                // flight before using a large pair of rate estimates.
                let limit = if self.probe_acked < 32 * self.mtu {
                    64 * self.mtu
                } else {
                    8 * self.cwnd
                };
                let target = self.train.initial_target(self.base, self.mtu).min(limit);
                if target > self.cwnd * 8 / 5 {
                    self.cwnd = target.min(32 << 20);
                    self.last_probe = now;
                    self.probe_acked = 0;
                    self.train.hints = [0.; 2];
                    return;
                }
            }
            let loss = missing || self.loss_fraction >= 0.01;
            let gain = if loss
                && self.cwnd >= 80 * self.mtu
                && (queue > threshold / 4 || self.standing > threshold / 4)
            {
                // On a lossy path the first rise in delay can precede a
                // usable train estimate by several rounds.
                bytes / 24
            } else if near {
                // Approach the measured service quickly, then taper as
                // the next flight comes close to filling the pipe.
                let bdp = self.train.rate * self.base.as_secs_f64();
                let headroom = 1. - self.cwnd as f64 / bdp;
                // With scattered losses, ACK spacing may only measure
                // the sender's own pace. Two clear rounds and current
                // feedback close to the floor allow a bounded probe.
                let clear = self.clear_rounds >= 2
                    && self.standing < threshold / 8
                    && queue < threshold / 6
                    && self.loss_fraction < 0.20;
                let gain = if clear && loss {
                    0.28
                } else if loss || queue > threshold / 3 {
                    0.04
                } else {
                    headroom.clamp(0.04, 0.25)
                };
                (bytes as f64 * gain) as u64
            } else if queue > threshold / 2 {
                bytes / 6
            } else if self.cwnd >= 80 * self.mtu && self.train.observations < 3 {
                // Do not double an unmeasured flight. When an entire
                // window was recently delivered with no queue or loss,
                // short ACK trains can simply reflect a high link rate.
                let delivered = self.delivered_rate * self.base.as_secs_f64();
                if !loss
                    && self.standing < threshold / 4
                    && queue < threshold / 4
                    && delivered >= self.cwnd as f64 * 0.55
                {
                    bytes / 2
                } else {
                    bytes / 3
                }
            } else if loss && self.base > Duration::from_millis(30) {
                // Loss obscures ACK spacing. Grow on delivered bytes when
                // both current and previous flights show a clear path.
                if self.loss_fraction < 0.20
                    && self.standing < threshold / 3
                    && queue < threshold / 3
                {
                    bytes * 3 / 4
                } else {
                    bytes / 4
                }
            } else if self.cwnd < 32 * self.mtu || self.base >= Duration::from_millis(40) {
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
    fn clear_history(&mut self) {
        self.previous_flight = None;
        self.variation = Duration::ZERO;
        self.previous_min = Duration::MAX;
        self.standing = Duration::ZERO;
        self.clear_rounds = 0;
        self.train = Train::new(self.last_ack);
        self.probe_acked = 0;
        self.rising_bytes = 0;
    }
    // Sparse traffic also samples the path before a transfer. During a
    // transfer only count falls at undiminished demand: our own drain is
    // not evidence of spare service.
    fn observe_flight(&mut self, busy: bool) {
        self.variation = self.variation.mul_f64(0.96);
        let previous = self.previous_flight.take();
        if self.lost != 0 || self.loss_fraction >= 0.01 {
            return;
        }
        if busy {
            if let Some((window, mean)) = previous
                && self.cwnd >= window
            {
                let drop = mean.saturating_sub(self.mean);
                self.variation = self.variation.max(drop.min(self.base));
            }
            self.previous_flight = Some((self.cwnd, self.mean));
        } else if self.acked <= self.mtu * 2
            && self.peak <= self.mtu * 2
            && self.base > Duration::from_millis(50)
            && self.round_min != Duration::MAX
        {
            let quiet = self
                .round_min
                .saturating_sub(self.base + crate::net::ACK_DELAY);
            self.variation = self.variation.max(quiet.min(self.base));
        }
    }
    fn finish_round(&mut self, now: Instant) {
        let base = self.base.min(self.mean).as_secs_f64();
        // A high mean with repeated returns to the propagation floor is
        // jitter, not a standing queue. The newest packet per ACK batch is
        // least affected by ACK coalescing. Let one full subsequent flight
        // confirm a rise before cutting a long, noisy path. Never use this
        // filter to suppress ECN, persistent loss or a severe loss event.
        let low = self.round_min.min(self.previous_min);
        self.previous_min = self.round_min;
        let mean_delay = self.mean.saturating_sub(self.base).as_secs_f64();
        let low_delay = self.mean.min(low).saturating_sub(self.base).as_secs_f64();
        // Waiting two flights costs very little on a stable short path,
        // but masks its initial queue. Smooth between a responsive mean
        // and a lower envelope as the feedback interval grows.
        let blend = ((base - 0.025) / 0.045).clamp(0., 1.);
        // Repeated loss makes a rising average more consequential even on a
        // long path. Restore the faster response as the loss evidence grows.
        let pressure = if self.lost == 0 {
            0.
        } else {
            (self.loss_fraction * 6.).min(0.7)
        };
        let variable = self.variation > (self.base / 12).max(Duration::from_millis(8));
        let trained = self.train.observations >= 3
            && now.saturating_duration_since(self.train.sampled)
                < (self.base * 6).max(Duration::from_secs(1));
        let stable = !variable && trained;
        let filter = if stable { 0.55 } else { 1. };
        let queue = mean_delay + blend * filter * (1. - pressure) * (low_delay - mean_delay);
        self.standing = Duration::from_secs_f64(queue);
        let rtt = base + queue;
        // The QUIC pacer can release a train of ten packets at once. At
        // modest rates its serialization delay is visible even on an empty
        // link. Keep a short memory of recently *delivered* service.
        let elapsed = now
            .saturating_duration_since(self.start)
            .as_secs_f64()
            .max(base)
            .max(0.001);
        let active = self.peak * 4 >= self.cwnd * 3 || self.acked + self.lost >= self.cwnd * 3 / 4;
        let previous_loss = self.loss_fraction;
        let severe = self.loss_feedback();
        self.observe_flight(active);
        let w = self.cwnd as f64;
        let mtu = self.mtu as f64;
        let rate = self.acked as f64 / elapsed;

        if let Some(service) = self.service.get() {
            if severe {
                service.record(now, self.base, 0.);
            } else if active && self.acked >= 32 * self.mtu && self.loss_fraction < 0.05 {
                service.record(now, self.base, rate);
            }
        }
        self.delivered_rate = (self.delivered_rate * 0.98).max(rate);
        let goal =
            (0.003 + base * (0.012 + blend * 0.032 * filter)).min(0.010) * (1. - 0.6 * pressure);
        // A new burst of drops together with a rising mean delay can
        // precede a standing queue by a round. Drain once on that edge.
        // An already lossy route at its propagation floor is unaffected.
        let onset = !self.startup
            && stable
            && blend > 0.5
            && self.lost > 0
            && previous_loss < 0.04
            && self.loss_fraction > previous_loss * 1.5 + 0.005
            && mean_delay > goal * 0.75
            && queue > goal * 0.4;
        // A delayed reverse flight can keep the sender far below observed
        // service. Spacing is only a reason to try a bounded increase, never
        // a rate to send at. Stop probing on loss or stale evidence.
        let discovery = variable
            && blend > 0.5
            && self.cwnd < 32 * self.mtu
            && self.lost == 0
            && self.loss_fraction < 0.01
            && queue < self.variation.as_secs_f64();
        let probe_limit = if variable {
            self.train.rate * (base + self.variation.as_secs_f64()) * 0.9
        } else {
            self.train.rate * base * 0.55
        };
        let spare = blend > 0.5
            && self.lost == 0
            && self.loss_fraction < 0.01
            && trained
            && w < probe_limit
            // A coalesced ACK can overstate service on a slow link.
            // Only demonstrated variation can excuse a standing queue.
            && (variable || queue < goal)
            && (queue < base * 0.5 + self.variation.as_secs_f64() || w < probe_limit * 0.4);
        let near = trained && self.train.near_capacity(self.cwnd, self.base);
        if active && queue < goal * 0.75 && !severe {
            self.clear_rounds = self.clear_rounds.saturating_add(1);
        } else {
            self.clear_rounds = 0;
        }
        let floor = self.delivered_rate * (base + goal * 0.5);
        // A drained, loss-free flight gives fresh propagation evidence. If
        // the path got longer, release the old floor and resume discovery.
        if active
            && !discovery
            && self.lost == 0
            && self.cwnd <= 10 * self.mtu
            && queue > goal
            && now.saturating_duration_since(self.last_cut) > Duration::from_secs(1)
        {
            self.current_low = self.mean;
            self.previous_low = Duration::MAX;
            self.startup = true;
            self.clear_history();
            self.last_cut = now;
            self.reset(now);
            return;
        }
        // Sparse interactive packets have little in common with full
        // bulk flights. Allow headroom for one late ACK round before the
        // next packet has to wait. This needs real demand, is bounded,
        // and defers to the normal response to congestion and losses.
        let interactive = self.small_acked * 8 >= self.acked * 7
            && self.acked >= self.mtu
            && self.lost == 0
            && self.loss_fraction < 0.02
            && self.cwnd < 32 * self.mtu
            && self.peak.max(self.acked) * 2 >= self.cwnd;
        let next = if interactive && !severe {
            (w * 1.2).min(32. * mtu)
        } else if !active {
            w
        } else if onset && !severe {
            w * 0.875
        } else if spare && !severe {
            (w * 1.4).min(probe_limit)
        } else if discovery && !severe {
            (w * 1.35).min(32. * mtu)
        } else if severe || queue > goal * 1.75 || (queue > goal && self.loss_fraction > 0.18) {
            self.startup = false;
            let drain = ((base + goal * 0.6) / rtt.max(1e-6)).clamp(0.6, 0.96);
            if severe {
                w * drain.min(0.8)
            } else {
                let cap = if stable { 0.94 } else { 0.99 };
                (w * drain).max(floor.min(w * (cap - 0.05 * pressure)))
            }
        } else if self.startup {
            w
        } else if queue > goal * 1.12 {
            self.startup = false;
            (w * 0.96).max(floor.min(w))
        } else {
            self.startup = false;
            let margin = (1. - queue / (goal * 1.15)).clamp(0.06, 1.);
            // Loss and batching sometimes expose the sender's own pace
            // as the measured capacity. Three clear flights with almost
            // no delay warrant another probe even at that estimate.
            let clear = self.clear_rounds >= 3 && queue < goal * 0.2 && mean_delay < goal * 0.4;
            if self.clear_rounds >= 2 && (!near || clear) && self.loss_fraction < 0.20 {
                // Re-probe after two busy rounds without a standing queue.
                let gain = if near {
                    if w < 96. * mtu { 0.15 } else { 0.065 }
                } else if self.loss_fraction >= 0.025 {
                    0.22
                } else {
                    0.35
                };
                w + (w * gain).max(mtu) * margin.max(0.65)
            } else {
                let step = if near && w >= floor * (1.05 - 0.25 * pressure) {
                    0.08 - 0.055 * blend
                } else {
                    0.08
                };
                w + (w * step).max(mtu) * margin
            }
        };
        self.cwnd = (next as u64).clamp(4 * self.mtu, 32 << 20);
        self.reset(now);
    }
}

impl Controller for Window {
    fn on_sent(&mut self, now: Instant, bytes: u64, _number: u64) {
        // Keep the normal initial window for the handshake and idle
        // traffic. Only an actual burst can spend this credit.
        if self.burst_packets >= 4
            || !self.startup
            || self.cwnd > 16 * self.mtu
            || bytes < self.mtu / 2
            || self.base == Duration::MAX
        {
            return;
        }
        let Some(service) = self.service.get() else {
            return;
        };
        if now.saturating_duration_since(self.burst_start) > Duration::from_millis(16) {
            self.burst_packets = 0;
            self.burst_start = now;
        }
        self.burst_packets += 1;
        if self.burst_packets == 4
            && self.lost == 0
            && self.loss_missing == 0
            && self.loss_fraction < 0.01
            && self.standing < Duration::from_millis(5)
        {
            let credit = service.credit(now, self.base);
            let target = credit.unwrap_or(0).min(128 * self.mtu);
            self.warm_bytes = target.saturating_sub(self.cwnd);
            self.cwnd += self.warm_bytes;
            // Unreliable data has no flow control back to its source.
            // Four large datagrams in 16 ms establish demand. Probe once
            // on a clean, authenticated path with no delivery history.
            // Bound this first flight by demand, time and packet count.
            if self.datagrams.load(Relaxed)
                && self.variation < self.base / 8
                && self.latest <= self.base + crate::net::ACK_DELAY
                && credit.is_none()
            {
                let span = now
                    .saturating_duration_since(self.burst_start)
                    .max(Duration::from_micros(100));
                let rate = (4. * self.mtu as f64 / span.as_secs_f64()).min(1_600_000.);
                let allowance = (rate * self.base.as_secs_f64()) as u64;
                self.probe_bytes = allowance.min(96 * self.mtu).saturating_sub(self.cwnd);
                self.cwnd += self.probe_bytes;
            }
            self.publish();
        }
    }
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
            self.loss_observed = 0;
            self.loss_missing = 0;
            self.clear_history();
        }
        self.last_ack = now;
        if self.startup && sent >= self.last_probe && bytes >= self.mtu / 2 {
            self.probe_acked += bytes;
        }
        self.train.ack(sent, now, bytes, self.mtu, self.base);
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
        if bytes < self.mtu / 2 {
            self.small_acked += bytes;
        }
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
        let previous = self.cwnd;
        self.startup_ack(now, in_flight);
        self.peak = self.peak.max(in_flight);
        if self.acked > 0
            && now.saturating_duration_since(self.start) >= self.base.max(Duration::from_millis(1))
        {
            self.finish_round(now);
        }
        if self.cwnd != previous {
            self.publish();
        }
    }
    fn on_congestion_event(&mut self, now: Instant, sent: Instant, persistent: bool, lost: u64) {
        if (persistent || lost == 0)
            && let Some(service) = self.service.get()
        {
            service.record(now, self.base, 0.);
        }
        if persistent {
            self.clear_history();
            self.delivered_rate = 0.;
            self.loss_fraction = 0.;
            self.loss_observed = 0;
            self.loss_missing = 0;
            self.cwnd = self.mtu * 4;
            self.startup = true;
            self.last_cut = now;
            self.reset(now);
        } else if lost == 0 && sent >= self.last_cut {
            // ECN is an explicit signal even if there were no missing packets.
            self.clear_history();
            self.cwnd = (self.cwnd * 3 / 4).max(4 * self.mtu);
            self.startup = false;
            self.last_cut = now;
            self.reset(now);
        } else {
            self.lost += lost;
            return;
        }
        self.publish();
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
    #[tokio::test]
    async fn transport_growth_wakes_a_waiting_sender_before_a_receipt() {
        let now = Instant::now();
        let mut w = Window::new(now, 1200);
        let bytes = Arc::new(AtomicU64::new(w.window()));
        let signal = Arc::new(tokio::sync::Notify::new());
        assert!(
            w.clone()
                .feedback
                .set(Feedback {
                    bytes: bytes.clone(),
                    signal: signal.clone()
                })
                .is_ok()
        );
        let mut waiter = std::pin::pin!(signal.notified());
        w.base = Duration::from_millis(65);
        w.latest = w.base;
        w.batch = 1200;
        w.on_end_acks(now, 10800, false, None);
        assert!(futures_util::poll!(&mut waiter).is_pending());
        w.batch = 4800;
        w.on_end_acks(now, 9600, false, None);
        assert!(futures_util::poll!(&mut waiter).is_ready());
        assert_eq!(bytes.load(Relaxed), w.window());
        w.on_congestion_event(now, now, true, 3600);
        assert_eq!(bytes.load(Relaxed), 4 * w.mtu);
    }
    #[test]
    fn only_cold_datagram_demand_can_probe_and_congestion_revokes_it() {
        let now = Instant::now();
        let base = Duration::from_millis(95);
        let route = Arc::new(Service::default());
        let new = || {
            let mut w = Window::new(now, 1200);
            w.base = base;
            w.latest = base;
            assert!(w.service.set(route.clone()).is_ok());
            w
        };
        let send = |w: &mut Window, size| {
            for i in 1..=4 {
                w.on_sent(now + base + Duration::from_millis(3 * i), size, i);
            }
        };
        let mut tcp = new();
        send(&mut tcp, 1200);
        assert_eq!(tcp.window(), tcp.initial_window());
        let mut udp = new();
        udp.datagrams.store(true, Relaxed);
        send(&mut udp, 160);
        assert_eq!(udp.window(), udp.initial_window());
        send(&mut udp, 1045);
        assert!(udp.probe_bytes > 0 && udp.window() <= 96 * udp.mtu);
        udp.on_congestion_event(now + base * 2, now + base, true, 3600);
        let mut sibling = new();
        sibling.datagrams.store(true, Relaxed);
        send(&mut sibling, 1200);
        assert_eq!(sibling.window(), sibling.initial_window());
    }
    #[test]
    fn warm_credit_needs_recent_matching_deliveries_and_demand() {
        let now = Instant::now();
        let base = Duration::from_millis(70);
        let service = Arc::new(Service::default());
        service.record(now, base, 40_000_000.);
        assert_eq!(service.credit(now, base), Some(0));
        service.record(now + base, base, 20_000_000.);
        assert_eq!(service.credit(now + base, base * 2), Some(0));
        assert_eq!(service.credit(now + Duration::from_secs(31), base), Some(0));
        let mut w = Window::new(now, 1200);
        w.base = base;
        let view = w.clone();
        assert!(view.service.set(service.clone()).is_ok());
        for i in 1..=50 {
            w.on_sent(now + base * i, 1200, i.into());
        }
        assert_eq!(w.window(), w.initial_window());
        for i in 1..=4 {
            w.on_sent(now + base * 51, 1200, 50 + i);
        }
        assert_eq!(w.window(), 128 * w.mtu);
        w.on_congestion_event(now + base * 52, now + base * 51, false, 0);
        assert_eq!(service.credit(now + base * 52, base), Some(0));
        assert!(w.window() < 128 * w.mtu);
    }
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
    fn compressed_first_train_has_bounded_credit_and_late_feedback_limits_it() {
        let t = Instant::now();
        let mut train = Train::new(t);
        let base = Duration::from_millis(90);
        let sent = t + Duration::from_millis(1);
        for _ in 0..4 {
            train.ack(sent, sent + base, 1200, 1200, base);
        }
        assert_eq!(train.initial_target(base, 1200), 0);
        for _ in 0..5 {
            train.ack(sent, sent + base, 1200, 1200, base);
        }
        assert_eq!(train.initial_target(base, 1200), 64 * 1200);
        train.ack(
            sent,
            sent + base + Duration::from_millis(40),
            1200,
            1200,
            base,
        );
        assert!(train.initial_target(base, 1200) < 10 * 1200);
    }
    #[test]
    fn a_new_loss_burst_drains_a_rising_queue_but_not_a_clear_path() {
        let t = Instant::now();
        let mut w = Window::new(t, 1200);
        w.base = Duration::from_millis(66);
        w.cwnd = 3_200_000;
        w.peak = w.cwnd;
        w.train.observations = 9;
        w.train.rate = 45_000_000.;
        w.startup = false;
        w.acked = w.cwnd - 120_000;
        w.lost = 120_000;
        w.mean = w.base;
        let mut clear = w.clone();
        clear.finish_round(t + w.base);
        assert!(clear.cwnd >= w.cwnd);
        w.mean += Duration::from_millis(5);
        w.finish_round(t + w.base);
        assert!(w.cwnd <= 2_880_000);
    }
    #[test]
    fn lossy_trains_can_track_the_senders_own_pace() {
        let t = Instant::now();
        let mut w = Window::new(t, 1200);
        w.base = Duration::from_millis(67);
        w.latest = w.base + Duration::from_micros(250);
        w.cwnd = 100_000;
        w.train.rate = 1_500_000.;
        w.train.observations = 6;
        w.loss_fraction = 0.10;
        w.clear_rounds = 2;
        w.standing = Duration::from_micros(120);
        w.batch = 12_000;
        w.startup_ack(t + w.base, w.cwnd);
        assert!(w.cwnd > 102_400);
        let first = w.cwnd;
        w.latest = w.base + Duration::from_millis(2);
        w.batch = 12_000;
        w.startup_ack(t + w.base, w.cwnd);
        assert!(w.cwnd < first + 1000);
    }
    #[test]
    fn a_second_large_jump_needs_feedback_from_the_first() {
        let t = Instant::now();
        let mut w = Window::new(t, 1200);
        w.base = Duration::from_millis(70);
        w.latest = w.base;
        w.cwnd = 64 * w.mtu;
        w.train.hints = [30_000_000.; 2];
        w.batch = 4 * w.mtu;
        w.probe_acked = w.batch;
        w.startup_ack(t + w.base, w.cwnd);
        assert!(w.cwnd < 70 * w.mtu);
        w.probe_acked = 36 * w.mtu;
        w.batch = 4 * w.mtu;
        w.startup_ack(t + w.base, w.cwnd);
        assert!(w.cwnd > 256 * w.mtu);
        assert_eq!(w.probe_acked, 0);
        let large = w.cwnd;
        w.train.hints = [90_000_000.; 2];
        w.probe_acked = large;
        w.batch = 6 * w.mtu;
        w.startup_ack(t + w.base * 3, large);
        assert!(w.cwnd <= large + 6 * w.mtu);
    }
    #[test]
    fn loss_and_delay_temper_startup_even_before_train_estimates() {
        let t = Instant::now();
        let mut w = Window::new(t, 1200);
        w.base = Duration::from_millis(72);
        w.latest = w.base + Duration::from_millis(2);
        w.loss_fraction = 0.08;
        w.cwnd = 256_000;
        w.batch = 12_000;
        w.startup_ack(t + w.base, w.cwnd);
        assert!(w.startup && w.cwnd > 256_000 && w.cwnd <= 257_000);
    }
    #[test]
    fn several_spaced_trains_temper_growth_near_capacity() {
        let t = Instant::now();
        let mut train = Train::new(t);
        let base = Duration::from_millis(80);
        for i in 1..=4 {
            let sent = t + Duration::from_millis(i * 4);
            train.ack(sent, sent + base, 1200, 1200, base);
            for j in 1..=6 {
                train.ack(
                    sent,
                    sent + base + Duration::from_micros(120 * j),
                    1200,
                    1200,
                    base,
                );
            }
        }
        assert!(!train.near_capacity(400_000, base));
        assert!(train.near_capacity(800_000, base));
        let mut compressed = Train::new(t);
        for i in 1..=10 {
            let sent = t + Duration::from_millis(i);
            for _ in 0..10 {
                compressed.ack(sent, sent + base, 1200, 1200, base);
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
    fn current_ack_train_can_disprove_an_old_rtt_spike() {
        let t = Instant::now();
        let mut w = Window::new(t, 1200);
        w.base = Duration::from_millis(68);
        w.latest = w.base + Duration::from_millis(19);
        w.cwnd = 22 * w.mtu;
        w.lost = 2 * w.mtu;
        for i in 0..4 {
            w.batch = 3 * w.mtu;
            w.ack_min = w.base + Duration::from_micros(240);
            w.startup_ack(t + Duration::from_millis(i), w.cwnd);
        }
        assert!(w.startup && w.cwnd > 28 * w.mtu);
        w.startup = false;
        w.train.observations = 5;
        w.train.rate = 500_000.;
        w.loss_fraction = 0.10;
        for i in 1..=3 {
            w.mean = w.base + Duration::from_micros(150);
            w.acked = w.cwnd;
            w.lost = w.cwnd / 9;
            w.finish_round(t + w.base * i);
        }
        assert!(w.cwnd > 35 * w.mtu);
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
    fn jitter_keeps_probing_but_a_persistent_queue_drains() {
        let now = Instant::now();
        let mut w = Window::new(now, 1200);
        w.base = Duration::from_millis(95);
        w.cwnd = 64_000;
        w.startup = false;
        for i in 1..=6 {
            w.acked = w.cwnd;
            w.mean = Duration::from_millis(113);
            w.round_min = Duration::from_millis(if i % 2 == 0 { 108 } else { 96 });
            w.finish_round(now + w.base * i);
        }
        let peak = w.cwnd;
        assert!(peak > 100_000);
        for i in 7..=10 {
            w.acked = w.cwnd;
            w.mean = Duration::from_millis(121);
            w.round_min = Duration::from_millis(115);
            w.finish_round(now + w.base * i);
        }
        assert!(w.cwnd < peak);
    }
    #[test]
    fn only_unforced_delay_recovery_gives_probe_credit() {
        let now = Instant::now();
        let mut w = Window::new(now, 1200);
        w.base = Duration::from_millis(100);
        w.cwnd = 240_000;
        w.startup = false;
        w.mean = Duration::from_millis(190);
        w.observe_flight(true);
        w.cwnd /= 2;
        w.mean = w.base;
        w.observe_flight(true);
        assert!(w.variation.is_zero());
        w.mean = Duration::from_millis(190);
        w.observe_flight(true);
        w.mean = Duration::from_millis(130);
        w.observe_flight(true);
        assert_eq!(w.variation, Duration::from_millis(60));
        w.train.rate = 2_000_000.;
        w.train.observations = 4;
        w.acked = w.cwnd;
        w.finish_round(now + w.base);
        assert!(w.cwnd > 120_000);
        w.on_congestion_event(now + w.base * 2, now + w.base, false, 0);
        assert!(w.variation.is_zero());
        assert_eq!(w.train.observations, 0);
    }
    #[test]
    fn compressed_feedback_cannot_override_a_stable_queue() {
        let now = Instant::now();
        let mut w = Window::new(now, 1200);
        w.base = Duration::from_millis(96);
        w.cwnd = 60_000;
        w.acked = w.cwnd;
        w.mean = w.base + Duration::from_millis(18);
        w.round_min = w.base + Duration::from_millis(12);
        w.train.rate = 8_000_000.;
        w.train.observations = 5;
        w.startup = false;
        w.finish_round(now + w.mean);
        assert!(w.cwnd < 60_000);
    }
    #[test]
    fn sparse_flights_can_accommodate_delayed_acks_without_unbounded_growth() {
        let t = Instant::now();
        let mut w = Window::new(t, 1200);
        w.base = Duration::from_millis(130);
        w.startup = false;
        for i in 1..=24 {
            w.mean = Duration::from_millis(173);
            w.acked = 12_000;
            w.small_acked = w.acked;
            w.finish_round(t + w.base * i);
        }
        assert!((24_000..=32 * w.mtu).contains(&w.cwnd));
        let stable = w.cwnd;
        w.mean = w.base;
        w.acked = 200;
        w.small_acked = w.acked;
        w.finish_round(t + w.base * 25);
        assert_eq!(w.cwnd, stable);
        w.on_congestion_event(t + w.base * 26, t + w.base * 25, false, 0);
        assert!(w.cwnd < stable);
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
