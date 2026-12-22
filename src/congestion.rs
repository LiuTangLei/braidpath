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

// At this rate the pacer's ten full packets take about 5 ms. Prefer
// piggybacked protection over another UDP tuple while they are busy.
const SHARED_QUEUE_RATE: f64 = 3_000_000.;

// A busy handshake serializes several full packets and a small
// acknowledgement. Start with four packets per observed delay spread
// until the first stream ACKs can replace that estimate.
pub fn initial_rate(packet: u64, spread: Duration) -> f64 {
    (4. * packet as f64 / spread.as_secs_f64().max(0.001)).min(850_000.)
}

pub fn return_recovered(conn: &quinn::Connection) {
    if let Ok(w) = conn.congestion_state().into_any().downcast::<Window>() {
        let _ = w.reverse_drain.set(Instant::now());
    }
}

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
    fn related(&self, path: &crate::path::Path) -> Option<Arc<Service>> {
        let key = (path.group, path.conn.remote_address().ip().to_canonical());
        self.0.lock().get(&key).and_then(Weak::upgrade)
    }
    // A busy, low-rate sibling can be sharing a packet-limited queue.
    // This applies to both directions: each additional UDP tuple used for
    // a request can also cost an ACK on the download path.
    pub fn narrow(&self, path: &crate::path::Path, now: Instant) -> bool {
        self.related(path).is_some_and(|route| {
            route
                .narrow
                .lock()
                .is_some_and(|at| now.saturating_duration_since(at) < Duration::from_millis(500))
        })
    }
    pub fn receiving(&self, path: &crate::path::Path, now: Instant, rate: f64) {
        if rate < SHARED_QUEUE_RATE
            && let Some(service) = self.related(path)
        {
            *service.narrow.lock() = Some(now);
        }
    }
    pub fn join(&self, path: &crate::path::Path, signal: &Arc<tokio::sync::Notify>) {
        let conn = &path.conn;
        let Ok(w) = conn.congestion_state().into_any().downcast::<Window>() else {
            return;
        };
        let _ = w.feedback.set(Feedback {
            bytes: path.window.clone(),
            signal: signal.clone(),
            pending: path.flight.clone(),
            acknowledged: path.acknowledged.clone(),
            pace: path.pace.clone(),
            peer_rate: path.peer_rate.clone(),
            receiver: path.service.clone(),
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
struct Service {
    sample: parking_lot::Mutex<Option<Sample>>,
    narrow: parking_lot::Mutex<Option<Instant>>,
}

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
        let mut sample = self.sample.lock();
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
        self.sample.lock().as_ref().map(|s| {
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
        "wire_rate":w.socket_rate*8,
        "return_recovered": w.reverse_drain.get().is_some(),
        "recovery_probes": w.recovery_probes,
        "startup_retested": w.discovery == Discovery::Retested,
        "mtu": w.mtu,
        "warm_bytes": w.warm_bytes,
        "probe_bytes": w.probe_bytes,
        "stream_pacing_bps": w.feedback.get().map_or(0, |f| f.pace.load(Relaxed) * 8),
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
    pending: Arc<AtomicU64>,
    acknowledged: Arc<AtomicU64>,
    pace: Arc<AtomicU64>,
    peer_rate: Arc<crate::path::startup::PeerRate>,
    receiver: Arc<AtomicU64>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Discovery {
    Initial,
    Retested,
    Revoked,
}

#[derive(Clone)]
struct Window {
    reverse_drain: Arc<OnceLock<Instant>>,
    discovery: Discovery,
    feedback: Arc<OnceLock<Feedback>>,
    datagrams: Arc<AtomicBool>,
    service: Arc<OnceLock<Arc<Service>>>,
    socket_rate: u64,
    burst_start: Instant,
    burst_packets: u8,
    warm_bytes: u64,
    probe_bytes: u64,
    mtu: u64,
    cwnd: u64,
    start: Instant,
    last_ack: Instant,
    base: Duration,
    min_rtt: Duration,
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
    recovery_probes: u64,
    clear_rounds: u8,
    period: Instant,
    previous_low: Duration,
    current_low: Duration,
}
impl Window {
    fn new(now: Instant, mtu: u16) -> Self {
        Self {
            reverse_drain: Arc::default(),
            discovery: Discovery::Initial,
            feedback: Arc::default(),
            datagrams: Arc::default(),
            service: Arc::default(),
            socket_rate: 0,
            burst_start: now,
            burst_packets: 0,
            warm_bytes: 0,
            probe_bytes: 0,
            mtu: mtu.into(),
            cwnd: 10 * mtu as u64,
            start: now,
            last_ack: now,
            base: Duration::MAX,
            min_rtt: Duration::MAX,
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
            recovery_probes: 0,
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
        let sustained = (self.cwnd / 6).clamp(6 * self.mtu, 24 * self.mtu);
        if self.rising_bytes >= sustained && self.cwnd >= 16 * self.mtu {
            self.startup = false;
            self.last_cut = now;
            // A modest overshoot after a measured, clean flight does not
            // require abandoning a quarter of the proven service rate.
            let delivered = (self.delivered_rate * self.base.as_secs_f64()) as u64;
            let keep = if self.lost <= self.mtu * 2
                && self.loss_fraction < 0.01
                && queue < threshold * 2
            {
                // At low service rates even the minimum pacing burst
                // can end discovery before the first full round. Count
                // the delivery of this train, with the usual time margin.
                let train = if self.probe_bytes > 0
                    && self.cwnd <= 64 * self.mtu
                    && self.train.last == now
                    && self.train.delivered >= 6 * self.mtu
                {
                    let floor = self.base.min(self.min_rtt);
                    (self.train.service(floor) * self.base.as_secs_f64()) as u64
                } else {
                    0
                };
                delivered.min(self.cwnd * 9 / 10).max(train.min(self.cwnd))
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
            // On a short RTT a single compressed ACK spans much of the
            // flight. Use a new full train at the floor and a smaller cap.
            let short = self.base <= Duration::from_millis(30);
            let prompt = short
                && self.probe_acked >= 6 * self.mtu
                && self.train.delivered >= 6 * self.mtu
                && self.train.last == now
                && raw <= self.base + Duration::from_micros(900);
            if self.cwnd <= 128 * self.mtu
                && !missing
                && self.loss_fraction < 0.01
                && queue < threshold / 2
                // A slow handshake can overstate the propagation floor
                // until several ACKs have arrived. Compressed ACKs alone
                // must not turn that initial delay into a large jump.
                && (self.base.saturating_sub(self.min_rtt) <= threshold
                    || raw <= self.min_rtt.saturating_add(threshold))
                && (!short || prompt)
                && now.saturating_duration_since(self.last_probe) >= self.base
            {
                // A few early ACKs for the new flight can precede the
                // first loss declarations. Require fresh data from that
                // flight before using a large pair of rate estimates.
                let early = self.probe_bytes > 0
                    && self.probe_acked >= 8 * self.mtu
                    && raw <= self.base + Duration::from_millis(2);
                let limit = if prompt {
                    // A second full train at the propagation floor can
                    // use the same limit as a confirmed longer flight.
                    if self.cwnd >= 24 * self.mtu && raw <= self.base + Duration::from_micros(500) {
                        8 * self.cwnd
                    } else {
                        6 * self.cwnd
                    }
                } else if self.probe_acked < 32 * self.mtu && !early {
                    64 * self.mtu
                } else if early && self.train.delivered >= 6 * self.mtu {
                    12 * self.cwnd
                } else {
                    8 * self.cwnd
                };
                // A short train returning just above the propagation floor
                // can invalidate a stale, sender-paced rate estimate. Require
                // feedback from the new flight before using its full rate.
                let fresh = if prompt {
                    let extra = raw.saturating_sub(self.base) + Duration::from_micros(175);
                    (self.train.delivered as f64 * self.base.as_secs_f64() / extra.as_secs_f64())
                        as u64
                } else if (self.probe_acked >= 32 * self.mtu || early)
                    && self.train.delivered >= 6 * self.mtu
                    && self.train.last == now
                    && queue < threshold / 3
                {
                    let gain = if raw <= self.base + Duration::from_millis(1) {
                        1.
                    } else {
                        0.75
                    };
                    (self.train.service(self.base) * self.base.as_secs_f64() * gain) as u64
                } else {
                    0
                };
                // A slow handshake can skew the smoothed floor by
                // several packets. In that case the ACK spacing of
                // complete trains bounds a newly compressed sample.
                let limit = if self.base.saturating_sub(self.min_rtt) > Duration::from_millis(3)
                    && self.train.observations >= 2
                    && raw > self.min_rtt.saturating_add(Duration::from_millis(1))
                {
                    limit.min(
                        (self.train.rate * self.base.as_secs_f64() * 1.25) as u64 + 8 * self.mtu,
                    )
                } else {
                    limit
                };
                let target = if near {
                    fresh
                } else {
                    self.train.initial_target(self.base, self.mtu).max(fresh)
                }
                .min(limit);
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
                let gain = if !loss
                    && (self.probe_bytes > 0 || prompt)
                    && self.standing < threshold / 4
                    && queue < threshold / 3
                    && raw <= self.base + threshold / 2
                    && self.cwnd < 2 * 1024 * 1024
                {
                    // With a paced first flight, its spacing mostly measures
                    // our own pacing rate. Clean, prompt ACKs can sustain
                    // normal slow start until the first increase in delay.
                    // Once several trains have stretched out, converge
                    // gradually even with the last few prompt ACKs.
                    if queue > threshold / 8 && self.train.observations >= 5 {
                        (bdp / self.cwnd as f64).clamp(0.25, 1.)
                    } else {
                        1.
                    }
                } else if clear {
                    0.5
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
                    bytes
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
        self.socket_rate = 0;
        if let Some(feedback) = self.feedback.get() {
            feedback.pace.store(0, Relaxed);
        }
        self.previous_flight = None;
        self.delivered_rate = 0.;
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
    // A transient return queue can interrupt discovery before there
    // is a reliable forward rate. Resume only after a fresh return
    // timestamp and our own busy, clean ACK round both show recovery.
    // Only the ordinary ACK clock can grow the window after this point.
    fn recheck_startup(&mut self, now: Instant, drained: bool) {
        if self.startup
            || self.discovery != Discovery::Initial
            || !drained
            || self.clear_rounds == 0
            || self.lost + self.loss_missing != 0
            || self.loss_fraction >= 0.01
            || self.acked < self.cwnd * 3 / 4
            || !self
                .reverse_drain
                .get()
                .is_some_and(|t| now.saturating_duration_since(*t) < self.base * 3)
            || !self
                .feedback
                .get()
                .is_some_and(|f| f.pending.load(Relaxed) >= self.cwnd)
        {
            return;
        }
        self.discovery = Discovery::Retested;
        self.startup = true;
        self.last_probe = now;
        self.probe_acked = 0;
        self.rising_bytes = 0;
        self.train = Train::new(now);
    }

    // ACK spacing can reflect our own pacing. Check that the smoothed
    // baseline itself is close to the raw minimum before probing, and
    // require a whole round of actual service at the current window.
    fn can_probe_delivery(&self, base: f64, rate: f64) -> bool {
        self.discovery != Discovery::Revoked
            && (0.035..0.20).contains(&self.loss_fraction)
            && self.lost * 4 < self.acked
            && rate * base >= 0.75 * self.cwnd as f64
            && self.mean.max(self.round_min).saturating_sub(self.min_rtt)
                < (self.base / 32).min(Duration::from_millis(2))
            && self
                .feedback
                .get()
                .is_some_and(|f| f.pending.load(Relaxed) >= self.cwnd)
    }

    // On a full path, a shallow queue can discard the entire probe
    // without raising the RTT. Extrapolate growth in confirmed delivery
    // rather than repeatedly multiplying the last offered window.
    fn delivery_window(
        &self,
        flight: f64,
        rate: f64,
        previous_rate: f64,
        queue: f64,
        goal: f64,
    ) -> f64 {
        let window = self.cwnd as f64;
        let target = flight / (1. - 0.8 * self.loss_fraction.min(0.20));
        let growth = if self.clear_rounds >= 2 {
            ((rate / previous_rate - 1.01) * 1.5).clamp(0., 0.30)
        } else {
            0.
        };
        let margin = (1. - queue / goal).max(0.);
        let next = (target * (1. + growth * margin)).clamp(window * 0.86, window * 1.30);
        if self.clear_rounds == 0 || self.loss_fraction >= 0.20 || self.lost * 3 > self.acked {
            return next.min(window);
        }
        // With no queue, low delivery could be a consequence of our own
        // window. Keep exploring, tapering as soon as delay is visible.
        // A single fast ACK is not enough to prove spare capacity. The
        // whole round must be close to the propagation floor.
        let delay = self.mean.saturating_sub(self.base).as_secs_f64();
        let headroom = (1. - 2.5 * delay / goal).max(0.);
        let step = window * 0.22 * headroom.powi(2);
        let minimum = if self.lost == 0 { self.mtu as f64 } else { 0. };
        next.max(window + step.max(minimum))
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
        // When a flight is only a few pacer bursts, a coalesced ACK
        // moves the mean by a sizable fraction of a short RTT. If a
        // fresh sample drained, discount at most three packets' worth
        // of that transient. Never discount a standing queue or loss.
        let batch = if stable
            && self.lost == 0
            && self.loss_fraction < 0.01
            && self.delivered_rate > 0.
            && self.cwnd <= 40 * self.mtu
        {
            (3. * self.mtu as f64 / self.delivered_rate)
                .min(base * 0.15)
                .min((mean_delay - low_delay) * 0.6)
        } else {
            0.
        };
        let queue = mean_delay + blend * filter * (1. - pressure) * (low_delay - mean_delay)
            - (1. - blend) * batch;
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
        // A scheduler pause can keep the smoothed RTT high for another
        // flight after the queue drained. Do not cut twice on the same
        // spike. Require both a falling mean after a cut and fresh ACKs
        // near the propagation floor. A held window cannot qualify again.
        let draining = trained
            && blend == 0.
            && self.lost == 0
            && self.loss_fraction < 0.01
            && self.acked >= self.cwnd * 3 / 4
            && self.round_min <= self.base + (self.base / 10).min(Duration::from_millis(1))
            && self.latest < self.mean
            && self.previous_flight.is_some_and(|(window, mean)| {
                self.cwnd < window && mean.saturating_sub(self.mean) >= self.base / 4
            });
        let previous_loss = self.loss_fraction;
        let severe = self.loss_feedback();
        self.observe_flight(active);
        let w = self.cwnd as f64;
        let mtu = self.mtu as f64;
        let rate = self.acked as f64 / elapsed;

        if let Some(service) = self.service.get() {
            // Low demand on an interactive stream says nothing about
            // the rate available to another connection on this route.
            let bulk = self.acked - self.small_acked;
            if active && bulk >= 4 * self.mtu && !self.datagrams.load(Relaxed) {
                *service.narrow.lock() = (rate < SHARED_QUEUE_RATE).then_some(now);
            }
            if severe {
                service.record(now, self.base, 0.);
            } else if active && bulk >= 16 * self.mtu && self.loss_fraction < 0.05 {
                service.record(now, self.base, rate);
            }
        }
        let previous_rate = self.delivered_rate;
        self.delivered_rate = (previous_rate * 0.98).max(rate);
        // Even an uncongested packet train occupies part of the RTT.
        // Keep room for up to four packets of serialization after
        // delivery is established. Revoke it on persistent loss.
        let serialization = if trained && self.acked >= 16 * self.mtu && self.loss_fraction < 0.035
        {
            (4. * mtu / self.delivered_rate).min(base * 0.10).min(0.007)
        } else {
            0.
        };
        let goal = (0.003 + base * (0.012 + blend * 0.032 * filter))
            .max(serialization)
            .min((base * 0.20).clamp(0.0012, 0.010))
            * (1. - 0.6 * pressure);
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
        self.recheck_startup(now, mean_delay < goal && queue < goal);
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
        let mut next = if interactive && !severe {
            (w * 1.2).min(32. * mtu)
        } else if !active {
            // A backlog of complete stripes may outlive a burst of
            // coalesced ACKs. When even the peak service cannot fill
            // this window, stop admitting extra work behind the queue.
            if !self.startup
                && self.acked >= 96 * self.mtu
                && w > floor * 1.5
                && self
                    .feedback
                    .get()
                    .is_some_and(|f| f.pending.load(Relaxed) >= self.cwnd)
            {
                (w * 0.93).max(floor * 1.4)
            } else {
                w
            }
        } else if onset && !severe {
            w * 0.875
        } else if !severe
            && !variable
            && blend > 0.5
            && self.cwnd >= 64 * self.mtu
            && self.acked - self.small_acked >= 32 * self.mtu
            && previous_rate > 0.
            && (!self.startup || self.lost * 2 > self.acked)
            && queue <= goal * 1.75
            && !self.datagrams.load(Relaxed)
        {
            self.startup = false;
            self.delivery_window(floor, rate, previous_rate, queue, goal)
        } else if spare && !severe {
            (w * 1.4).min(probe_limit)
        } else if discovery && !severe {
            (w * 1.35).min(32. * mtu)
        } else if draining && !severe && queue > goal {
            w
        } else if severe || queue > goal * 1.75 || (queue > goal && self.loss_fraction > 0.18) {
            self.startup = false;
            let drain = ((base + goal * 0.6) / rtt.max(1e-6)).clamp(0.6, 0.96);
            if severe && self.lost > self.acked && self.acked >= 8 * self.mtu && queue > goal {
                // Most of a full flight was lost *and* the bottleneck
                // is still queued. The old service peak is no longer a
                // floor. Let the surviving delivery rate bound the drain.
                self.delivered_rate = self.delivered_rate.min(rate * 1.25);
                (rate * (base + goal) * 1.15).clamp(w * 0.35, w * 0.8)
            } else if severe {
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
            // Measure a whole application flight on the receiver clock.
            // It can disprove our own pacing even if return-path jitter
            // compresses or stretches the wire ACKs. The local delivery
            // envelope still limits the influence of an external report.
            let remote = self
                .feedback
                .get()
                .map_or(0., |f| f.receiver.load(Relaxed) as f64);
            let service = if remote > 0. {
                remote.min(self.delivered_rate * 1.25)
            } else {
                rate
            };
            let filled = service * base / w;
            let busy = near
                && blend > 0.5
                && self.clear_rounds >= 2
                && self.acked >= 48 * self.mtu
                && self.acked >= self.cwnd / 2;
            let drained = self.round_min.saturating_sub(self.base).as_secs_f64() < goal * 0.35
                && mean_delay <= goal + self.variation.as_secs_f64().min(base * 0.5);
            let paced = busy
                && self.lost == 0
                && self.loss_fraction < 0.025
                && ((filled > 0.8 && drained && self.acked >= self.cwnd * 3 / 4)
                    || (service > self.train.rate * 1.15
                        && queue < goal * 0.55
                        && mean_delay < goal)
                    || (remote > 0.
                        && filled > 0.85
                        && queue < goal * 0.5
                        && mean_delay < goal * 1.25));
            // Do not pay for one loss twice; require agreement between
            // delivered service and a low queue before a smaller probe.
            let underestimated = busy
                && filled > 0.85
                && queue < goal * 0.6
                && service > self.train.rate * 1.7
                && self.loss_fraction < 0.06
                && self.lost * 32 <= self.acked
                && mean_delay < goal * 1.45;
            if clear && self.can_probe_delivery(base, rate) {
                self.recovery_probes += 1;
                w + self.acked.min(self.cwnd) as f64 / 3.
            } else if paced {
                self.clear_rounds = 0;
                w * if queue < goal * 0.25 { 1.3 } else { 1.18 }
            } else if underestimated {
                self.clear_rounds = 0;
                w * 1.10
            } else if self.clear_rounds >= 2 && (!near || clear) && self.loss_fraction < 0.20 {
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
        // The transport pacer groups at least ten packets. On a small
        // pipe, release shorter runs to it when real delivery samples
        // show that a single burst can occupy much of a flight.
        let pace = if self.feedback.get().is_some() {
            let spread = self.base.saturating_sub(self.min_rtt);
            // Loss can fragment the first train before we can measure
            // packet spacing. A delivered ACK batch and several losses
            // in the same round already justify spreading the next one.
            let fragmented = self.acked >= 6 * self.mtu
                && self.lost >= 3 * self.mtu
                && spread >= crate::net::ACK_DELAY / 2;
            if !self.datagrams.load(Relaxed)
                && (self.train.observations >= 2 || fragmented)
                && self.train.rate < 1_500_000.
                && spread > Duration::from_millis(3)
                && (self.loss_fraction > 0.015 || self.lost >= 2 * self.mtu)
                && self.delivered_rate > 120_000.
                && self.delivered_rate < 1_100_000.
                && self.delivered_rate * base < 32. * mtu
            {
                // Slow start and loss recovery still need room to
                // discover service above the most recent deliveries.
                let service = if self.train.observations >= 2 {
                    self.delivered_rate
                        .max(self.train.rate.min(self.delivered_rate * 1.5))
                } else {
                    self.delivered_rate
                };
                if self.socket_rate == 0 || queue > goal {
                    next = next.min((service * base + 4. * mtu).max(w * 0.86));
                } else if active
                    && !severe
                    && self.clear_rounds >= 2
                    && self.loss_fraction < 0.20
                    && self.acked >= self.cwnd / 2
                {
                    // The ACK train can measure our own pacer. On an empty
                    // pipe, explore beyond it by a bounded packet train.
                    next = next.max(w + 3. * mtu * (1. - queue / goal));
                }
                // A compressed train can briefly exceed the entire
                // service rate. Persistent packet loss calls for a
                // round at delivered service before the next probe.
                if self.loss_fraction > 0.065 && self.lost != 0 {
                    self.delivered_rate as u64
                } else {
                    (service * 1.05) as u64
                }
            } else {
                0
            }
        } else {
            0
        };
        self.cwnd = (next as u64).clamp(4 * self.mtu, 32 << 20);
        let emit = self.cwnd as f64 * 1.25 / rtt.max(0.001);
        self.socket_rate = if !self.datagrams.load(Relaxed)
            && !self.startup
            && self.acked - self.small_acked >= 4 * self.mtu
            && self.train.observations >= 2
            && self.train.rate < SHARED_QUEUE_RATE
            && emit < SHARED_QUEUE_RATE
            && base > 0.02
        {
            // The receiver can limit burstiness, never grant bytes.
            // Leave room for losses and discovery when delay is low.
            let measured = self.feedback.get().map_or(0, |f| f.peer_rate.recent(now));
            // Above one MTU per millisecond, the runtime timer cannot
            // resolve individual packets. Let the native pacer batch them.
            if measured == 0 || measured >= self.mtu * 1000 {
                0
            } else if queue > goal {
                emit.min(measured as f64 / (1. - self.loss_fraction.min(0.20))) as u64
            } else {
                // A lightly loaded receiver sees our own clock. Let the
                // congestion window control exploration in this case.
                emit as u64
            }
        } else {
            0
        };
        if let Some(feedback) = self.feedback.get() {
            // Once the UDP clock is running, its writes include both
            // retransmissions and payload. Charging payload on a second
            // clock would lower service after every lossy round.
            feedback
                .pace
                .store(if self.socket_rate == 0 { pace } else { 0 }, Relaxed);
        }
        self.reset(now);
    }
}

impl Controller for Window {
    fn on_sent(&mut self, now: Instant, bytes: u64, _number: u64) {
        crate::net::egress::arm(self.socket_rate, bytes >= self.mtu / 2);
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
        // MTU discovery can send several full-size probes while the
        // application is idle. Do not consume the first real burst on them.
        let datagram = self.datagrams.load(Relaxed);
        let pending = self.feedback.get().map(|q| q.pending.load(Relaxed));
        if !datagram && pending.is_some_and(|n| n < 8192) {
            return;
        }
        if now.saturating_duration_since(self.burst_start) > Duration::from_millis(16) {
            self.burst_packets = 0;
            self.burst_start = now;
        }
        // Quinn may report one whole UDP segmentation batch in one
        // callback. Count the full-sized datagrams in the batch rather
        // than waiting for four system calls on a fast sender.
        self.burst_packets = (self.burst_packets + (bytes / self.mtu).clamp(1, 4) as u8).min(4);
        if self.burst_packets == 4
            && self.lost == 0
            && (self.loss_missing == 0
                || (!datagram
                    && self.loss_missing <= 2 * self.mtu
                    && self.loss_observed < 8 * self.mtu))
            && self.loss_fraction < 0.01
            && self.standing < Duration::from_millis(5)
        {
            let credit = service.credit(now, self.base);
            let target = if self.loss_missing == 0 {
                credit.unwrap_or(0).min(128 * self.mtu)
            } else {
                0
            };
            self.warm_bytes = target.saturating_sub(self.cwnd);
            self.cwnd += self.warm_bytes;
            // Unreliable data has no flow control back to its source.
            // Four large datagrams in 16 ms establish demand. Probe once
            // on a clean, authenticated path with no delivery history.
            // Bound this first flight by demand, time and packet count.
            let quiet =
                self.variation < self.base / 8 && self.latest <= self.base + crate::net::ACK_DELAY;
            // A late handshake ACK should limit a stream's initial
            // allowance without keeping it at the handshake window.
            let delayed = !datagram
                && self.variation < self.base / 4
                && self.latest <= self.base + 2 * crate::net::ACK_DELAY;
            if (quiet || delayed) && credit.is_none() {
                let rate = if datagram {
                    let span = now
                        .saturating_duration_since(self.burst_start)
                        .max(Duration::from_micros(100));
                    (4. * self.mtu as f64 / span.as_secs_f64()).min(1_600_000.)
                } else if pending.is_some() {
                    // Only a backlogged authenticated stream can use this
                    // cold probe. The first packets still leave at the
                    // ordinary initial window. Wait for ACKs for more.
                    // Limit the initial flight if the handshake shows
                    // substantial serialization or ACK delay.
                    let spread = self.base.saturating_sub(self.min_rtt);
                    // An ACK just past the delayed-ACK timer does not
                    // imply that usable service suddenly halved. Bound the
                    // first flight continuously as serialization grows.
                    initial_rate(self.mtu, spread)
                } else {
                    0.
                };
                let allowance = (rate * self.base.as_secs_f64()) as u64;
                // Isolated losses from sparse control traffic are not
                // evidence for a large probe. Permit at most one extra
                // initial window until the first data ACKs arrive.
                let packets = if quiet && self.loss_missing == 0 {
                    96
                } else {
                    16
                };
                self.probe_bytes = allowance.min(packets * self.mtu).saturating_sub(self.cwnd);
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
        self.min_rtt = rtt.min();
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
        if self.batch > 0
            && let Some(feed) = self.feedback.get()
        {
            feed.acknowledged.fetch_add(self.batch, Relaxed);
        }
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
        if persistent || lost == 0 {
            self.discovery = Discovery::Revoked;
        }
        if persistent {
            self.clear_history();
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
                    signal: signal.clone(),
                    pending: Arc::default(),
                    acknowledged: Arc::default(),
                    pace: Arc::default(),
                    peer_rate: Arc::default(),
                    receiver: Arc::default(),
                })
                .is_ok()
        );
        let feedback = w.feedback.get().unwrap().acknowledged.clone();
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
        assert_eq!(feedback.load(Relaxed), 6000);
        w.on_end_acks(now, 9600, false, None);
        assert_eq!(feedback.load(Relaxed), 6000);
        w.on_congestion_event(now, now, true, 3600);
        assert_eq!(bytes.load(Relaxed), 4 * w.mtu);
    }
    #[test]
    fn a_drained_lossy_flight_can_probe_only_against_live_delivery() {
        let t = Instant::now();
        let mut w = Window::new(t, 1200);
        w.base = Duration::from_millis(68);
        w.min_rtt = w.base - Duration::from_micros(300);
        w.startup = false;
        w.clear_rounds = 2;
        w.cwnd = 120_000;
        w.loss_fraction = 0.14;
        w.lost = 16_800;
        w.acked = w.cwnd - w.lost;
        w.peak = w.cwnd;
        w.mean = w.base + Duration::from_micros(120);
        w.round_min = w.mean;
        let pending = Arc::new(AtomicU64::new(w.cwnd));
        assert!(
            w.feedback
                .set(Feedback {
                    bytes: Arc::default(),
                    signal: Arc::default(),
                    pending: pending.clone(),
                    acknowledged: Arc::default(),
                    pace: Arc::default(),
                    peer_rate: Arc::default(),
                    receiver: Arc::default(),
                })
                .is_ok()
        );
        let at = t + w.base;
        let check = |mut v: Window, end| {
            v.finish_round(end);
            assert_eq!(v.recovery_probes, 0);
        };
        let mut serialized = w.clone();
        serialized.min_rtt -= Duration::from_millis(5);
        check(serialized, at);
        let mut late = w.clone();
        late.round_min += Duration::from_millis(3);
        check(late, at);
        let mut fresh = w.clone();
        fresh.clear_rounds = 1;
        check(fresh, at);
        let mut marked = w.clone();
        marked.on_congestion_event(t, t, false, 0);
        marked.acked = w.acked;
        marked.lost = w.lost;
        marked.clear_rounds = w.clear_rounds;
        marked.mean = w.mean;
        marked.round_min = w.round_min;
        check(marked, at);
        let mut burst = w.clone();
        burst.lost = 40_000;
        check(burst, at);
        check(w.clone(), at + w.base);
        pending.store(0, Relaxed);
        check(w.clone(), at);
        pending.store(w.cwnd, Relaxed);
        let expected = w.cwnd + w.acked / 3;
        w.finish_round(at);
        assert_eq!(w.recovery_probes, 1);
        assert_eq!(w.cwnd, expected);
        assert!(!w.startup);
    }

    #[test]
    fn return_recovery_requires_a_fresh_busy_loss_free_flight() {
        let now = Instant::now();
        let mut w = Window::new(now, 1200);
        w.base = Duration::from_millis(70);
        w.cwnd = 72_000;
        w.startup = false;
        w.acked = w.cwnd;
        w.clear_rounds = 2;
        let pending = Arc::new(AtomicU64::new(0));
        assert!(
            w.feedback
                .set(Feedback {
                    bytes: Arc::default(),
                    signal: Arc::default(),
                    pending: pending.clone(),
                    acknowledged: Arc::default(),
                    pace: Arc::default(),
                    peer_rate: Arc::default(),
                    receiver: Arc::default(),
                })
                .is_ok()
        );
        w.reverse_drain.set(now).unwrap();
        w.recheck_startup(now, true);
        assert!(!w.startup);
        pending.store(w.cwnd, Relaxed);
        w.recheck_startup(now, false);
        assert!(!w.startup);
        let mut congested = w.clone();
        congested.on_congestion_event(now, now, false, 0);
        assert!(congested.discovery == Discovery::Revoked);
        w.lost = w.mtu;
        w.recheck_startup(now, true);
        assert!(!w.startup);
        w.lost = 0;
        w.recheck_startup(now + Duration::from_secs(16), true);
        assert!(!w.startup);
        w.recheck_startup(now, true);
        assert!(w.startup);
        assert_eq!(w.cwnd, 72_000);
        w.startup = false;
        w.recheck_startup(now, true);
        assert!(!w.startup);
    }

    #[test]
    fn datagram_demand_can_probe_and_congestion_revokes_it() {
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
    fn segmented_stream_probe_requires_demand_and_is_debited_once() {
        let now = Instant::now();
        let mut w = Window::new(now, 1200);
        w.base = Duration::from_millis(70);
        w.latest = w.base;
        let pending = Arc::new(AtomicU64::new(0));
        let signal = Arc::new(tokio::sync::Notify::new());
        let bytes = Arc::new(AtomicU64::new(w.window()));
        assert!(
            w.feedback
                .set(Feedback {
                    bytes: bytes.clone(),
                    signal,
                    pending: pending.clone(),
                    acknowledged: Arc::default(),
                    pace: Arc::default(),
                    peer_rate: Arc::default(),
                    receiver: Arc::default(),
                })
                .is_ok()
        );
        assert!(w.service.set(Arc::default()).is_ok());
        // MTU discovery must not spend the opportunity before demand exists.
        for n in 0..5 {
            w.on_sent(now, 1200, n);
        }
        assert_eq!(w.window(), w.initial_window());
        pending.store(24000, Relaxed);
        let mut lossy = w.clone();
        lossy.lost = 1200;
        lossy.on_sent(now + w.base, 4800, 9);
        assert_eq!(lossy.window(), w.initial_window());
        let mut control = w.clone();
        control.loss_observed = 3 * w.mtu;
        control.loss_missing = w.mtu;
        let mut burst = control.clone();
        burst.loss_missing = 3 * w.mtu;
        burst.on_sent(now + w.base, 4800, 9);
        assert_eq!(burst.window(), w.initial_window());
        control.on_sent(now + w.base, 4800, 9);
        assert!(control.window() > w.initial_window() && control.window() <= 16 * w.mtu);
        w.on_sent(now + w.base, 4800, 9);
        assert!(w.probe_bytes > 0 && w.window() <= 96 * w.mtu);
        assert_eq!(bytes.load(Relaxed), w.window());
        let first = w.window();
        w.on_sent(now + w.base * 2, 9600, 17);
        assert_eq!(w.window(), first);
    }
    #[test]
    fn wire_clock_replaces_stream_pacing_and_expires_with_its_samples() {
        let now = Instant::now();
        let mut w = Window::new(now, 1200);
        let pace: Arc<AtomicU64> = Arc::default();
        assert!(
            w.feedback
                .set(Feedback {
                    bytes: Arc::default(),
                    signal: Arc::default(),
                    pending: Arc::default(),
                    acknowledged: Arc::default(),
                    pace: pace.clone(),
                    peer_rate: Arc::default(),
                    receiver: Arc::default(),
                })
                .is_ok()
        );
        w.startup = false;
        w.base = Duration::from_millis(90);
        w.min_rtt = Duration::from_millis(84);
        w.train.observations = 4;
        w.train.rate = 320_000.;
        w.cwnd = 32_000;
        w.feedback.get().unwrap().peer_rate.record(1, now, 320_000);
        for i in 1..=3 {
            w.acked = 28_000;
            w.mean = w.base + Duration::from_millis(1);
            w.loss_fraction = if i == 1 { 0. } else { 0.1 };
            w.finish_round(now + w.base * i);
            assert!(w.socket_rate > 0);
            assert_eq!(pace.load(Relaxed), 0);
        }
        w.clear_history();
        assert_eq!(w.socket_rate, 0);
        assert_eq!(pace.load(Relaxed), 0);
        w.base = Duration::from_millis(94);
        w.min_rtt = Duration::from_millis(84);
        w.train = Train::new(now);
        w.loss_fraction = 0.;
        w.acked = 28_000;
        w.mean = w.base;
        w.lost = 4 * w.mtu;
        w.finish_round(now + w.base * 4);
        assert!(pace.load(Relaxed) > 0);
        w.acked = 28_000;
        w.mean = w.base;
        w.finish_round(now + w.base * 5);
        assert_eq!(pace.load(Relaxed), 0);
    }
    #[test]
    fn only_bulk_delivery_can_report_the_capacity_of_a_shared_route() {
        let start = Instant::now();
        let service = Arc::new(Service::default());
        let mut w = Window::new(start, 1200);
        assert!(w.service.set(service.clone()).is_ok());
        w.base = Duration::from_millis(24);
        w.cwnd = 24_000;
        for round in 1..=2 {
            w.acked = w.cwnd;
            w.small_acked = if round == 1 { w.acked } else { 0 };
            w.mean = w.base;
            w.round_min = w.base;
            w.finish_round(start + w.base * round);
            assert_eq!(service.narrow.lock().is_some(), round == 2);
            assert_eq!(service.sample.lock().is_some(), round == 2);
        }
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
    fn short_rtt_probe_requires_a_prompt_current_train() {
        let start = Instant::now();
        let mut w = Window::new(start, 1200);
        w.base = Duration::from_millis(6);
        w.latest = w.base;
        let now = start + w.base;
        w.train.last = now;
        w.train.delivered = 8 * w.mtu;
        w.probe_acked = w.train.delivered;
        w.batch = w.train.delivered;
        w.ack_min = w.base;
        let mut delayed = w.clone();
        delayed.ack_min += Duration::from_millis(3);
        let initial = w.cwnd;
        delayed.startup_ack(now, initial);
        assert!(delayed.cwnd <= initial * 2);
        w.startup_ack(now, initial);
        assert!(w.cwnd > initial * 2 && w.cwnd <= initial * 6);
        assert_eq!(w.probe_acked, 0);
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
    fn short_flight_only_discounts_transient_delay_after_training() {
        let now = Instant::now();
        let mut w = Window::new(now, 1400);
        w.base = Duration::from_millis(11);
        w.mean = Duration::from_millis(14);
        w.round_min = w.base;
        w.cwnd = 36_400;
        w.startup = false;
        w.acked = w.cwnd;
        w.delivered_rate = 2_500_000.;
        let measure = |mut s: Window| {
            s.finish_round(now + s.mean);
            s.standing
        };
        let full = w.mean - w.base;
        assert_eq!(measure(w.clone()), full);
        w.train.observations = 5;
        let discount = full - measure(w.clone());
        assert!(discount > Duration::ZERO && discount <= w.base * 15 / 100);
        let mut standing = w.clone();
        standing.round_min = w.mean;
        assert_eq!(measure(standing), full);
        w.lost = w.mtu;
        assert_eq!(measure(w), full);
    }

    #[test]
    fn a_short_path_can_hold_once_after_a_delay_spike_drains() {
        let now = Instant::now();
        let mut w = Window::new(now, 1400);
        w.base = Duration::from_millis(12);
        w.cwnd = 28_000;
        w.train.observations = 5;
        w.startup = false;
        w.previous_flight = Some((35_000, Duration::from_millis(40)));
        w.mean = Duration::from_millis(25);
        w.latest = Duration::from_millis(19);
        w.round_min = w.base + Duration::from_micros(500);
        w.acked = w.cwnd;
        let measure = |mut s: Window| {
            s.finish_round(now + s.mean);
            s.cwnd
        };
        assert_eq!(measure(w.clone()), w.cwnd);
        let mut held = w.clone();
        held.previous_flight.as_mut().unwrap().0 = w.cwnd;
        assert!(measure(held) < w.cwnd);
        let mut queued = w.clone();
        queued.round_min = w.latest;
        assert!(measure(queued) < w.cwnd);
        let mut lossy = w.clone();
        lossy.lost = w.mtu;
        assert!(measure(lossy) < w.cwnd);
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
    fn a_capacity_drop_retires_the_old_delivery_peak_only_with_queueing() {
        let t = Instant::now();
        let mut w = Window::new(t, 1200);
        w.base = Duration::from_millis(66);
        w.cwnd = 2_000_000;
        w.startup = false;
        w.delivered_rate = 30_000_000.;
        w.acked = 250_000;
        w.lost = 1_750_000;
        w.mean = w.base;
        let mut queued = w.clone();
        w.finish_round(t + w.base);
        queued.mean += Duration::from_millis(12);
        queued.finish_round(t + queued.mean);
        assert!(w.cwnd >= 1_500_000 && w.delivered_rate > 28_000_000.);
        assert_eq!(queued.cwnd, 700_000);
        assert!(queued.delivered_rate < 5_000_000.);
    }
    #[test]
    fn steady_bulk_growth_requires_a_rising_delivery_rate() {
        let now = Instant::now();
        let mut path = Window::new(now, 1200);
        path.startup = false;
        path.base = Duration::from_millis(70);
        path.mean = path.base + Duration::from_millis(1);
        path.round_min = path.base;
        path.clear_rounds = 1;
        path.cwnd = 1_200_000;
        path.acked = 1_110_000;
        path.delivered_rate = path.acked as f64 / path.base.as_secs_f64();
        path.train.rate = path.delivered_rate * 0.8;
        path.train.observations = 5;
        let before = path.cwnd;
        let round = now + path.base;
        let mut rising = path.clone();
        rising.delivered_rate *= 0.7;
        let mut overflow = rising.clone();
        overflow.lost = 450_000;
        let mut datagrams = path.clone();
        datagrams.datagrams = Arc::new(AtomicBool::new(true));
        for p in [&mut path, &mut rising, &mut overflow, &mut datagrams] {
            p.finish_round(round);
        }
        assert!((before..=before * 11 / 10).contains(&path.cwnd));
        assert!(rising.cwnd > before * 11 / 10);
        assert!(datagrams.cwnd > path.cwnd);
        assert!(overflow.cwnd <= before);
    }

    #[test]
    fn service_before_congestion_cannot_restore_a_cut_window() {
        let now = Instant::now();
        let mut w = Window::new(now, 1200);
        w.cwnd = 1_200_000;
        w.base = Duration::from_millis(70);
        w.delivered_rate = 20_000_000.;
        w.on_congestion_event(now, now, false, 0);
        let cut = w.cwnd;
        assert_eq!(w.delivered_rate, 0.);
        w.acked = cut;
        w.mean = w.base;
        w.round_min = w.base;
        w.finish_round(now + w.base);
        assert!(w.cwnd <= cut * 11 / 10);
    }

    #[test]
    fn faster_delivery_can_disprove_a_paced_train_once() {
        let now = Instant::now();
        let mut w = Window::new(now, 1200);
        w.base = Duration::from_millis(70);
        w.cwnd = 640_000;
        w.train.rate = 5_000_000.;
        w.train.observations = 5;
        w.startup = false;
        w.clear_rounds = 1;
        w.acked = w.cwnd;
        w.mean = w.base + Duration::from_millis(2);
        w.round_min = w.base + Duration::from_millis(1);
        let mut lost = w.clone();
        lost.lost = w.mtu;
        let initial = w.cwnd;
        lost.finish_round(now + w.base);
        w.finish_round(now + w.base);
        assert!(lost.cwnd <= initial * 11 / 10);
        assert!(w.cwnd > initial * 11 / 10);
        let probe = w.cwnd;
        w.acked = probe;
        w.mean = w.base + Duration::from_millis(2);
        w.round_min = w.base + Duration::from_millis(1);
        w.finish_round(now + w.base * 2);
        assert!(w.cwnd <= probe * 11 / 10);
    }
    #[test]
    fn scattered_loss_allows_a_smaller_probe_only_with_delivery_evidence() {
        let now = Instant::now();
        let mut w = Window::new(now, 1200);
        w.base = Duration::from_millis(70);
        w.cwnd = 640_000;
        w.acked = 576_000;
        w.lost = 6 * w.mtu;
        w.train.rate = 3_500_000.;
        w.train.observations = 5;
        w.startup = false;
        w.clear_rounds = 1;
        w.mean = w.base + Duration::from_millis(3);
        w.round_min = w.base + Duration::from_millis(2);
        let mut slow = w.clone();
        slow.train.rate = 6_000_000.;
        let mut burst = w.clone();
        burst.lost = 56 * w.mtu;
        for sample in [&mut w, &mut slow, &mut burst] {
            sample.finish_round(now + sample.base);
        }
        assert_eq!(w.cwnd, 704_000);
        assert_eq!(w.clear_rounds, 0);
        assert!(slow.cwnd < w.cwnd && burst.cwnd < w.cwnd);
    }

    #[test]
    fn jitter_needs_a_full_delivery_before_early_recovery() {
        let now = Instant::now();
        let mut w = Window::new(now, 1200);
        w.base = Duration::from_millis(70);
        w.cwnd = 100_000;
        w.train.rate = 1_200_000.;
        w.train.observations = 5;
        w.startup = false;
        w.clear_rounds = 1;
        w.acked = w.cwnd;
        w.mean = w.base + Duration::from_millis(5);
        w.round_min = w.base;
        w.variation = Duration::from_millis(5);
        let mut partial = w.clone();
        partial.acked /= 2;
        partial.peak = w.cwnd;
        let mut lossy = w.clone();
        lossy.lost = w.mtu;
        for path in [&mut w, &mut partial, &mut lossy] {
            path.finish_round(now + path.base);
        }
        assert!(w.cwnd > 110_000);
        assert!(partial.cwnd <= 110_000 && lossy.cwnd <= 110_000);
    }
    #[test]
    fn reverse_jitter_needs_a_new_minimum_and_a_busy_loss_free_round() {
        let now = Instant::now();
        let mut w = Window::new(now, 1400);
        w.base = Duration::from_millis(70);
        w.mean = Duration::from_millis(85);
        w.previous_min = w.base;
        w.round_min = w.base + Duration::from_micros(500);
        w.variation = Duration::from_millis(20);
        w.startup = false;
        w.train.observations = 6;
        w.train.rate = 4_000_000.;
        w.cwnd = 512_000;
        w.acked = w.cwnd;
        w.clear_rounds = 1;
        let probe = |mut path: Window| {
            path.finish_round(now + path.mean);
            path.cwnd > 600_000
        };
        assert!(probe(w.clone()));
        let mut stale = w.clone();
        stale.round_min = stale.mean;
        assert!(!probe(stale));
        let mut partial = w.clone();
        partial.acked /= 2;
        assert!(!probe(partial));
        w.lost = w.mtu;
        assert!(!probe(w));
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
