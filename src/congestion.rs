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
        atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};

pub struct Adaptive;

// At this rate the pacer's ten full packets take about 5 ms. Prefer
// piggybacked protection over another UDP tuple while they are busy.
const SHARED_QUEUE_RATE: f64 = 3_000_000.;
const OPENING_RATE: f64 = 1_600_000.;

// A busy handshake serializes several full packets and a small
// acknowledgement. Start with four packets per observed delay spread
// until the first stream ACKs can replace that estimate.
pub fn initial_rate(packet: u64, spread: Duration, delayed_ack: bool) -> f64 {
    // An isolated handshake ACK from the WebTransport endpoint can
    // include a full ACK interval even on an otherwise idle route.
    let (span, ceiling) = if delayed_ack {
        (spread.saturating_sub(crate::net::ACK_DELAY), OPENING_RATE)
    } else {
        (spread, 850_000.)
    };
    (4. * packet as f64 / span.as_secs_f64().max(0.001)).min(ceiling)
}

// A packet train received by the gateway measures serialization without
// waiting for ACK spacing to settle. Only use it to cap an opening flight.
pub fn initial_delivery(conn: &quinn::Connection, now: Instant, rate: u64) {
    if let Ok(w) = conn.congestion_state().into_any().downcast::<Window>() {
        w.observe_dispersion(now, rate);
    }
}

pub fn return_recovered(conn: &quinn::Connection) {
    if let Ok(w) = conn.congestion_state().into_any().downcast::<Window>() {
        let _ = w.reverse_drain.set(Instant::now());
    }
}

// The peer tests its first download flight for queue growth. An
// already saturated upload can delay those ACKs and end slow start
// while the peer still has a tiny window. Drain once, at the measured
// pre-download rate, without changing the transport's actual cwnd.
pub fn first_download(conn: &quinn::Connection, now: Instant) {
    if let Ok(w) = conn.congestion_state().into_any().downcast::<Window>()
        && let Some(f) = w.feedback.get()
        && f.queue_packets > 0
        && f.pending.load(Relaxed) != 0
        && w.delivered_rate > SHARED_QUEUE_RATE
        && w.min_rtt > crate::net::ACK_DELAY
        && w.min_rtt != Duration::MAX
    {
        let limit = (w.delivered_rate * w.min_rtt.as_secs_f64() * 0.85) as u64;
        let _ = f.opening.set((now + w.min_rtt * 5, limit));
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GameLoad {
    Quiet,
    Shared,
    Congested,
}

impl Routes {
    fn related(&self, path: &crate::path::Path) -> Option<Arc<Service>> {
        let key = (path.group, path.conn.remote_address().ip().to_canonical());
        self.0.lock().get(&key).and_then(Weak::upgrade)
    }
    // A busy, low-rate sibling can be sharing a packet-limited queue.
    // This applies to both directions: each additional UDP tuple used for
    // a request can also cost an ACK on the download path.
    pub fn narrow(&self, path: &crate::path::Path, now: Instant) -> bool {
        self.related(path).is_some_and(|route| route.narrow(now))
    }
    pub fn narrow_realtime(&self, path: &crate::path::Path, now: Instant) -> bool {
        self.related(path).is_some_and(|s| s.narrow_realtime(now))
    }
    pub fn note_datagram_pressure(&self, path: &crate::path::Path, now: Instant) {
        if let Some(s) = self.related(path) {
            *s.datagram_pressure.lock() = Some(now);
        }
    }
    pub fn game_upload(&self, path: &crate::path::Path, now: Instant, rate: u64) -> GameLoad {
        let Some(s) = self.related(path) else {
            return GameLoad::Quiet;
        };
        if (rate as f64) < SHARED_QUEUE_RATE {
            *s.narrow.lock() = Some(now);
        }
        s.game_load(now)
    }
    pub fn receiving(&self, path: &crate::path::Path, now: Instant, rate: f64) {
        if rate < SHARED_QUEUE_RATE
            && let Some(service) = self.related(path)
        {
            *service.narrow.lock() = Some(now);
        }
    }
    pub fn join(&self, path: &crate::path::Path, signal: &Arc<tokio::sync::Notify>, game: bool) {
        let Some(conn) = path.conn.quinn() else {
            return;
        };
        let Ok(w) = conn.congestion_state().into_any().downcast::<Window>() else {
            return;
        };
        let _ = w.feedback.set(Feedback {
            queue_packets: path.queue_packets,
            // Only the ordered WebTransport lane is marked before attach.
            // Game traffic marks on first use and has no ordered receipts.
            ordered_payload: (!game
                && path.conn.webtransport_client()
                && w.datagrams.load(Relaxed))
            .then(|| path.data.clone()),
            opening: OnceLock::new(),
            dispersion: OnceLock::new(),
            downloading: path.downloading.clone(),
            download_rate: path.download_rate.clone(),
            bytes: path.window.clone(),
            signal: signal.clone(),
            pending: path.flight.clone(),
            acknowledged: path.acknowledged.clone(),
            pace: path.pace.clone(),
            peer_rate: path.peer_rate.clone(),
            receiver: path.service.clone(),
            other_uploads: path.other_uploads.clone(),
            other_openings: path.other_openings.clone(),
            floor_us: path.floor_us.clone(),
            return_offset_us: path.return_offset_us.clone(),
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
        if game && conn.side() == quinn::Side::Client {
            let bytes = service.large_datagrams.get_or_init(Arc::default);
            let _ = path.large_datagrams.set(bytes.clone());
        }
        // The controller snapshot and live controller share this one cell.
        let _ = w.service.set(service);
    }
}

#[derive(Default)]
struct Service {
    opening: parking_lot::Mutex<Option<Instant>>,
    sample: parking_lot::Mutex<Option<Sample>>,
    narrow: parking_lot::Mutex<Option<Instant>>,
    realtime: parking_lot::Mutex<Option<Instant>>,
    datagram_pressure: parking_lot::Mutex<Option<Instant>>,
    large_datagrams: OnceLock<Arc<AtomicU64>>,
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
    fn recent(at: Option<Instant>, now: Instant) -> bool {
        at.is_some_and(|at| now.saturating_duration_since(at) < Duration::from_millis(500))
    }
    fn narrow(&self, now: Instant) -> bool {
        Self::recent(*self.narrow.lock(), now)
    }
    fn narrow_realtime(&self, now: Instant) -> bool {
        self.narrow(now) && Self::recent(*self.realtime.lock(), now)
    }
    fn game_load(&self, now: Instant) -> GameLoad {
        if !self.narrow_realtime(now) {
            GameLoad::Quiet
        } else if self
            .datagram_pressure
            .lock()
            .is_some_and(|at| now.saturating_duration_since(at) < 3 * crate::path::MEASURE_INTERVAL)
        {
            GameLoad::Congested
        } else {
            GameLoad::Shared
        }
    }
    // Two sockets on the same uplink can start a file simultaneously.
    // Keep their normal windows, but spend the extra cold credit once
    // until an ACK could have returned from the first flight.
    fn claim_opening(&self, now: Instant, base: Duration) -> bool {
        let mut opening = self.opening.lock();
        if opening.is_some_and(|at| now.saturating_duration_since(at) < base) {
            return false;
        }
        *opening = Some(now);
        true
    }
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
        "restart_bytes": w.restart_bytes,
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
    const SPAN: Duration = Duration::from_micros(650);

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
        if sent.duration_since(self.sent) > Self::SPAN {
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
        self.service_with_margin(base, Duration::from_millis(1))
    }
    fn service_with_margin(&self, base: Duration, margin: Duration) -> f64 {
        let elapsed = self.last.duration_since(self.sent).saturating_sub(base) + margin;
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
    fn fills_pipe(&self, window: u64, base: Duration) -> bool {
        window as f64 >= self.rate * base.as_secs_f64() * 0.72
    }
    fn near_capacity(&self, window: u64, base: Duration) -> bool {
        self.observations >= 3 && self.fills_pipe(window, base)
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
#[cfg_attr(test, derive(Default))]
struct Feedback {
    other_uploads: Arc<AtomicU64>,
    other_openings: Arc<AtomicU64>,
    queue_packets: u16,
    ordered_payload: Option<Arc<AtomicU64>>,
    opening: OnceLock<(Instant, u64)>,
    dispersion: OnceLock<(Instant, u64)>,
    downloading: Arc<AtomicBool>,
    download_rate: Arc<AtomicU64>,
    bytes: Arc<AtomicU64>,
    signal: Arc<tokio::sync::Notify>,
    pending: Arc<AtomicU64>,
    acknowledged: Arc<AtomicU64>,
    pace: Arc<AtomicU64>,
    peer_rate: Arc<crate::path::startup::PeerRate>,
    receiver: Arc<AtomicU64>,
    floor_us: Arc<AtomicU64>,
    return_offset_us: Arc<AtomicI64>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Discovery {
    Initial,
    Retested,
    Revoked,
}

/// Two epochs of smoothed samples. A lower RTT takes effect immediately.
/// A previous, shorter route ages out after a full observation interval.
#[derive(Clone)]
pub(crate) struct RttLow {
    period: Instant,
    previous_low: Duration,
    current_low: Duration,
}
impl RttLow {
    pub(crate) fn new(now: Instant) -> Self {
        Self {
            period: now,
            previous_low: Duration::MAX,
            current_low: Duration::MAX,
        }
    }
    pub(crate) fn long_period(base: Duration) -> Duration {
        base.saturating_mul(8)
            .clamp(Duration::from_secs(1), Duration::from_secs(8))
    }
    fn minimum(&self) -> Duration {
        self.previous_low.min(self.current_low)
    }
    pub(crate) fn observe(&mut self, now: Instant, sample: Duration, period: Duration) -> Duration {
        let age = now.saturating_duration_since(self.period);
        if age >= period {
            self.previous_low = if age < period * 2 {
                self.current_low
            } else {
                Duration::MAX
            };
            self.current_low = Duration::MAX;
            self.period = now;
        }
        self.current_low = self.current_low.min(sample);
        self.minimum()
    }
}

#[derive(Clone)]
struct Window {
    reverse_drain: Arc<OnceLock<Instant>>,
    discovery: Discovery,
    feedback: Arc<OnceLock<Feedback>>,
    datagrams: Arc<AtomicBool>,
    last_payload: u64,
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
    last_upload: Instant,
    resume_window: Option<u64>,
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
    restart_bytes: u64,
    clear_rounds: u8,
    calibration_released: bool,
    return_floor: Option<(Instant, i64)>,
    low: RttLow,
}
impl Window {
    fn new(now: Instant, mtu: u16) -> Self {
        Self {
            reverse_drain: Arc::default(),
            discovery: Discovery::Initial,
            feedback: Arc::default(),
            datagrams: Arc::default(),
            last_payload: 0,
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
            last_upload: now,
            resume_window: None,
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
            restart_bytes: 0,
            clear_rounds: 0,
            calibration_released: false,
            return_floor: None,
            low: RttLow::new(now),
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
    // A full record on a short WebTransport path can outlast the
    // propagation flight. Use the recent low for ACK scheduling, but
    // still deduct reverse queueing from the delivery credit. Once the
    // path carries two records per RTT the usual burst budget applies.
    fn small_upload_flight(&self) -> bool {
        self.min_rtt <= crate::path::VERY_SHORT_RTT
            && self.low.minimum() >= crate::path::SUB_MS_RTT
            && self.delivered_rate * self.min_rtt.as_secs_f64() < (2 * crate::wire::BLOCK) as f64
            && !self.datagrams.load(Relaxed)
    }
    fn observe_delay(&mut self, now: Instant, sample: Duration) {
        // Minima of *smoothed* samples from two rolling epochs. A single
        // compressed ACK or a previous route cannot set the floor forever.
        let feedback = self.feedback.get().filter(|f| f.queue_packets > 0);
        let gateway = feedback.is_some();
        let period = if gateway && self.min_rtt < crate::path::SUB_MS_RTT {
            3 * crate::path::MEASURE_INTERVAL
        } else if gateway && self.min_rtt <= crate::path::SHORT_RTT {
            Duration::from_millis(500)
        } else if gateway && self.min_rtt > crate::path::MEASURE_INTERVAL {
            // The first busy return flight can take a slower route than
            // the handshake. Keep at least eight full rounds in each
            // minimum so a single delayed ACK cannot move the floor.
            RttLow::long_period(self.min_rtt)
        } else {
            Duration::from_secs(8)
        };
        // One unusually short ACK batch can lower the baseline for
        // two epochs on a busy medium path. Keep the new delay sample,
        // but require another flight to confirm a lower baseline.
        let prior = self.low.minimum();
        let floor_sample = if gateway
            && prior > crate::path::SHORT_RTT
            && prior <= crate::path::MEASURE_INTERVAL
            && !self.datagrams.load(Relaxed)
            && let Some((_, mean)) = self.previous_flight
        {
            sample.max(mean.min(prior))
        } else {
            sample
        };
        self.base = self.low.observe(now, floor_sample, period);
        // Both senders can spend an entire flight draining each other's
        // bursts. Leave only a small allowance above the delivery floor.
        if let Some(f) = feedback
            && self.min_rtt <= crate::path::SHORT_RTT
            && self.delivered_rate > SHARED_QUEUE_RATE
        {
            if !self.small_upload_flight() {
                self.base = self
                    .base
                    .min(self.delivery_floor() + Duration::from_micros(180));
            } else if !f.downloading.load(Relaxed) {
                // A small upload can keep a queue through both epochs.
                // Bound the correction unless ACKs can wait behind a download.
                self.base = self.base.min(self.min_rtt + 2 * crate::path::FLOOR_MARGIN);
            }
        }
        self.latest = sample;
    }
    // Quinn's minimum is a lifetime low, even after a route change.
    // Discard the queue allowance from recent smoothed minima before
    // using them to correct a stale low. Keep the raw RTT for recovery.
    fn delivery_floor(&self) -> Duration {
        let recent = self.low.minimum();
        if recent == Duration::MAX || self.min_rtt > crate::path::SHORT_RTT {
            return self.min_rtt;
        }
        let mut floor = recent.saturating_sub(crate::path::FLOOR_MARGIN);
        // ACKs for a full upload can also wait behind a download.
        // Don't learn that second queue as part of the route delay.
        if floor > self.min_rtt
            && self.min_rtt >= crate::path::SUB_MS_RTT
            && self.feedback.get().is_some_and(|f| {
                f.queue_packets > 0
                    && f.downloading.load(Relaxed)
                    && f.pending.load(Relaxed) >= crate::wire::BLOCK as u64
            })
        {
            floor = floor.saturating_sub(crate::path::FLOOR_MARGIN);
        }
        floor.clamp(self.min_rtt, crate::path::SHORT_RTT)
    }
    fn long_gateway_path(&self) -> bool {
        self.min_rtt > crate::net::ACK_DELAY
            && self.min_rtt != Duration::MAX
            && self.feedback.get().is_some_and(|f| f.queue_packets > 0)
    }
    fn fresh_train(&self, now: Instant) -> bool {
        self.train.observations != 0
            && now.saturating_duration_since(self.train.sampled) < crate::path::startup::RATE_TTL
    }
    // The native pacer sends up to ten datagrams together. Distinguish
    // that serialization time from a persistent queue only while a bulk
    // stream is filling the flight on its own.
    fn native_batch(&self, now: Instant, backlog: u64, delayed_return: bool) -> bool {
        // Within one ACK interval, require a fresh measurement on
        // the same connection before allowing a full pacer batch.
        (self.min_rtt > crate::net::ACK_DELAY || delayed_return)
            && self.min_rtt <= crate::path::MEASURE_INTERVAL
            && self.busy_stream(now, backlog)
    }

    fn busy_stream(&self, now: Instant, backlog: u64) -> bool {
        self.lost + self.loss_missing == 0
            && self.loss_fraction < 0.01
            && !self.datagrams.load(Relaxed)
            && self
                .feedback
                .get()
                .is_some_and(|f| f.queue_packets == 0 && f.pending.load(Relaxed) >= backlog)
            && !self
                .service
                .get()
                .is_some_and(|s| Service::recent(*s.realtime.lock(), now))
    }
    fn medium_upload(&self) -> bool {
        self.min_rtt > crate::path::SHORT_RTT
            && self.min_rtt <= crate::path::MEASURE_INTERVAL
            && !self.datagrams.load(Relaxed)
            && self.feedback.get().is_some_and(|f| f.queue_packets != 0)
    }
    // Medium WebTransport uploads share the return path with the gateway's
    // download ACKs. Do not carry a packet train over an idle period.
    fn medium_train(&self, now: Instant) -> bool {
        self.medium_upload() && self.fresh_train(now)
    }
    // A bulk upload can start several round trips after the first
    // measured train. Keep the hint through startup only where a single
    // record already occupies most of the path.
    fn narrow_opening(&self, now: Instant) -> bool {
        self.min_rtt > crate::path::MEASURE_INTERVAL
            && self.train.observations != 0
            && now.saturating_duration_since(self.train.sampled) < Duration::from_secs(2)
            && self
                .train
                .fills_pipe(crate::wire::BLOCK as u64, self.min_rtt)
            && self
                .feedback
                .get()
                .is_some_and(|f| f.dispersion.get().is_none_or(|&(until, _)| now >= until))
            && self.narrow_gateway()
    }
    fn observe_dispersion(&self, now: Instant, rate: u64) {
        if let Some(f) = self.feedback.get()
            && f.queue_packets != 0
            && self.min_rtt > crate::path::SHORT_RTT
            && self.min_rtt != Duration::MAX
            // Long uplinks can fill the queue with a single unpaced
            // flight even when they can serialize a packet in under 1 ms.
            && ((rate < 1000 * self.mtu
                && rate as f64 * self.min_rtt.as_secs_f64() <= 1.5 * crate::wire::BLOCK as f64)
                || (self.min_rtt > crate::path::MEASURE_INTERVAL && rate < 2_000_000))
            && !self.datagrams.load(Relaxed)
        {
            let _ = f.dispersion.set((now + Duration::from_secs(4), rate));
        }
    }
    fn calibrated_flight(&self) -> Option<(u64, u64)> {
        let &(until, rate) = self.feedback.get()?.dispersion.get()?;
        if self.calibration_released
            || self.last_ack.max(self.last_upload) >= until
            || self.delivered_rate > rate as f64 * 1.25
        {
            return None;
        }
        let pipe = (rate as f64 * self.min_rtt.as_secs_f64()) as u64;
        Some((rate, (pipe + 3 * self.mtu).max(4 * self.mtu)))
    }
    fn narrow_gateway(&self) -> bool {
        self.long_gateway_path()
            && !self.datagrams.load(Relaxed)
            && self.train.rate < SHARED_QUEUE_RATE
            && self.delivered_rate < SHARED_QUEUE_RATE
    }
    // A short gateway round can carry multiple download records before
    // its next ACK. Use this as evidence of competing return traffic.
    // Only ACKed upload bytes earn more credit.
    fn can_probe_short_duplex(&self, now: Instant) -> bool {
        self.min_rtt > crate::path::VERY_SHORT_RTT
            && self.min_rtt <= crate::path::SHORT_RTT
            && self.lost + self.loss_missing == 0
            && self.loss_fraction < 0.01
            && self.discovery != Discovery::Revoked
            && !self.datagrams.load(Relaxed)
            // A fast download can share a very narrow uplink. Once a
            // full train fills it, leave discovery to the usual clock.
            && !(self.fresh_train(now)
                && self.train.rate < SHARED_QUEUE_RATE
                && self.train.near_capacity(self.cwnd / 2, self.min_rtt))
            && self.feedback.get().is_some_and(|f| {
                f.queue_packets != 0
                    && f.pending.load(Relaxed) >= self.cwnd
                    && f.downloading.load(Relaxed)
                    && f.download_rate.load(Relaxed) as f64 * crate::net::ACK_DELAY.as_secs_f64()
                        >= (2 * crate::wire::BLOCK) as f64
            })
    }
    fn upload_backlog(&self, now: Instant) -> Option<&Feedback> {
        let feedback = self.feedback.get()?;
        (feedback.pending.load(Relaxed) >= self.cwnd
            && !self
                .service
                .get()
                .is_some_and(|s| Service::recent(*s.realtime.lock(), now)))
        .then_some(feedback)
    }
    fn solo_backlog(&self, now: Instant) -> bool {
        self.upload_backlog(now)
            .is_some_and(|f| !f.downloading.load(Relaxed))
    }
    // On a long upload, spaced ACKs can reflect our opening pace.
    // A full train delivered near the propagation floor supplies an
    // independent bound. Reserve one whole pacing interval for timing
    // error and never borrow credit from a concurrent transfer.
    fn clear_upload_target(
        &self,
        now: Instant,
        queue: Duration,
        threshold: Duration,
    ) -> Option<u64> {
        if self.cwnd > 128 * self.mtu
            || self.standing.max(queue) >= threshold / 4
            || self.probe_acked < 8 * self.mtu
            || self.train.last != now
            || self.train.delivered < 8 * self.mtu
        {
            return None;
        }
        let mut rate = self.train.service_with_margin(self.min_rtt, Train::SPAN);
        let feedback = self.upload_backlog(now)?;
        let downloading = feedback.downloading.load(Relaxed)
            || feedback.download_rate.load(Relaxed) as f64 > SHARED_QUEUE_RATE;
        if self.clear_rounds == 0 || downloading {
            // A paced opening can take an entire RTT to send. Once three
            // quarters have returned, require agreement from both previous
            // trains and the current one before the round timer catches up.
            if self.probe_bytes == 0 || self.probe_acked < self.cwnd * 3 / 4 {
                return None;
            }
            rate = rate.min(self.train.hints[0]).min(self.train.hints[1]);
        }
        if downloading {
            // A returning download can compress the ACKs for a slow
            // opening flight. Check two previous trains and reserve
            // a quarter of their lowest rate for timing uncertainty.
            if rate <= 2. * SHARED_QUEUE_RATE
                || feedback.other_uploads.load(Relaxed) != 0
                || self.train.last.duration_since(self.train.sent) > self.min_rtt + Train::SPAN
            {
                return None;
            }
            rate *= 0.75;
        }
        (rate > SHARED_QUEUE_RATE).then_some((rate * self.min_rtt.as_secs_f64()) as u64)
    }

    fn startup_ack(&mut self, now: Instant, in_flight: u64) {
        let bytes = std::mem::take(&mut self.batch);
        let raw = std::mem::replace(&mut self.ack_min, Duration::MAX);
        self.round_min = self.round_min.min(raw);
        if !self.startup || bytes == 0 {
            return;
        }
        let flight = (in_flight + bytes).max(self.peak);
        // A reduced flight can fit in one delayed ACK. The smoothed
        // RTT can still reflect the outage. Check the fresh batch and
        // restore at most the initial window on actual delivery.
        if self.discovery == Discovery::Revoked
            && self.cwnd < self.initial_window()
            && bytes >= 2 * self.mtu
            && flight * 2 >= self.cwnd
            && self.lost + self.loss_missing == 0
            && self.loss_fraction < 0.01
            && self.min_rtt > crate::net::ACK_DELAY
            && self.min_rtt != Duration::MAX
            && raw <= now.saturating_duration_since(self.last_cut)
            && raw <= self.min_rtt + 2 * crate::net::ACK_DELAY
            && !self.datagrams.load(Relaxed)
            && self
                .feedback
                .get()
                .is_some_and(|f| f.pending.load(Relaxed) >= 8192)
        {
            let refill = bytes.min(self.initial_window() - self.cwnd);
            self.restart_bytes += refill;
            self.cwnd += refill;
            return;
        }
        // After a delayed handshake the pacer itself can prevent the
        // first application flight from filling. A prompt data ACK may
        // still replenish the opening window, up to a single record.
        if flight * 4 < self.cwnd * 3
            && bytes >= self.mtu
            && self.cwnd < crate::wire::BLOCK as u64
            && raw <= self.min_rtt.saturating_add(crate::net::ACK_DELAY)
            && self.can_probe_short_duplex(now)
        {
            self.cwnd = (self.cwnd + bytes).min(crate::wire::BLOCK as u64);
            return;
        }
        // The first segmented write can raise the window in on_sent
        // before the application has supplied a second record. Both
        // the measured flight and pending data must cover a third of
        // that window. A single small control reply is insufficient.
        if flight * 4 < self.cwnd * 3
            && !(flight * 3 >= self.cwnd
                && self.cwnd <= 128 * self.mtu
                && self.probe_bytes > 0
                && self.train.last == now
                && self.train.delivered >= 6 * self.mtu
                && raw <= self.base + Duration::from_millis(2)
                && (self.min_rtt > crate::path::MEASURE_INTERVAL
                    || (self.medium_train(now) && raw <= self.min_rtt + Duration::from_millis(1)))
                && self.lost + self.loss_missing == 0
                && self.loss_fraction < 0.01
                && self.feedback.get().is_some_and(|f| {
                    f.queue_packets > 0 && f.pending.load(Relaxed) * 3 >= self.cwnd
                }))
        {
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
        // Bulk data returning on the same connection can delay the
        // upload ACKs. Allow a transient extra interval only while the
        // preceding flight was clear. Use the wire rate measured here,
        // never a peer's claimed capacity.
        let duplex = self.min_rtt > crate::path::MEASURE_INTERVAL
            && self.cwnd >= 48 * self.mtu
            && self.lost + self.loss_missing == 0
            && self.loss_fraction < 0.01
            && self.feedback.get().is_some_and(|f| {
                f.queue_packets > 0 && f.download_rate.load(Relaxed) as f64 > SHARED_QUEUE_RATE
            });
        if queue > threshold && !(duplex && queue < 2 * threshold && self.standing < threshold) {
            self.rising_bytes += bytes;
        } else {
            self.rising_bytes = 0;
        }
        // A single delayed ACK cannot end discovery. Require a sustained
        // train, measured in bytes so ACK coalescing does not alter the rule.
        let sustained = (self.cwnd / 6).clamp(6 * self.mtu, 24 * self.mtu);
        if self.rising_bytes >= sustained && self.cwnd >= 16 * self.mtu {
            // Delayed ACKs from the first paced flight can arrive in
            // one burst. Freeze credit while the smoothed RTT is still
            // clear, at most until half that opening has returned.
            if self.probe_bytes >= self.cwnd / 2
                && self.probe_acked < self.cwnd / 2
                && self.train.observations < 3
                && smoothed < threshold
                && self.standing < threshold
                && self.lost + self.loss_missing == 0
                && self.loss_fraction < 0.01
                && self.min_rtt > crate::path::MEASURE_INTERVAL
                && self.long_gateway_path()
                && !self.datagrams.load(Relaxed)
                && self.solo_backlog(now)
            {
                return;
            }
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
            // A single slow train can limit a probe, never authorize one.
            // Waiting for three can double an already full narrow uplink.
            let fresh = self.fresh_train(now);
            let slow = self.delivered_rate < SHARED_QUEUE_RATE;
            let long_upload = self.min_rtt > crate::path::MEASURE_INTERVAL
                && self.long_gateway_path()
                && !self.datagrams.load(Relaxed);
            let constrained = long_upload
                && slow
                && self.cwnd >= 48 * self.mtu
                && (self.train.rate < SHARED_QUEUE_RATE * 1.5 || self.train.observations < 3);
            // A few compressed ACKs can advertise several times the
            // delivered rate. Once the opening flight is full, wait for
            // delivery to catch up before using that rate for a jump.
            let full = self.cwnd as f64 >= OPENING_RATE * self.min_rtt.as_secs_f64();
            let compressed = full
                && long_upload
                && slow
                && !duplex
                && self.train.rate > 1.5 * self.delivered_rate;
            let measured = self.medium_train(now)
                || (constrained && fresh && (!duplex || self.train.observations < 3))
                || self.narrow_opening(now)
                || (duplex
                    && self.train.rate >= SHARED_QUEUE_RATE
                    && self.train.observations >= 3
                    && fresh
                    && !self.datagrams.load(Relaxed));
            let near = self.train.near_capacity(self.cwnd, self.base)
                || (measured
                    && self.train.rate < SHARED_QUEUE_RATE
                    && self.train.fills_pipe(self.cwnd, self.min_rtt));
            // Rate hints can be compressed by the receiver. Use them
            // only to bootstrap a small window. Once several full
            // trains are in flight, rely on the ordinary ACK clock.
            // On a short RTT a single compressed ACK spans much of the
            // flight. Use a new full train at the floor and a smaller cap.
            let short = self.base <= Duration::from_millis(30);
            // On a measured medium path, require a backlog and a
            // baseline close to the minimum. Avoid using compressed
            // ACKs from a concurrent download to accelerate an upload.
            let prompt = (short
                || (self.medium_train(now)
                    && self.train.observations >= 2
                    && self.train.rate > SHARED_QUEUE_RATE
                    && self.base <= self.min_rtt + Duration::from_millis(2)
                    && self.feedback.get().is_some_and(|f| {
                        !f.downloading.load(Relaxed) && f.pending.load(Relaxed) >= self.cwnd
                    })))
                && self.probe_acked >= 6 * self.mtu
                && self.train.delivered >= 6 * self.mtu
                && self.train.last == now
                && raw <= self.base + Duration::from_micros(900);
            let upload = if long_upload && slow {
                self.clear_upload_target(now, queue, threshold)
            } else {
                None
            };
            // A partial opening was already checked against actual
            // demand, train size, loss and the latest RTT above.
            let limited = compressed
                || (near && measured)
                || (constrained && !fresh && flight * 4 >= self.cwnd * 3);
            if self.cwnd <= 128 * self.mtu && (!limited || upload.is_some())
                // A control ACK can race the first segmented write. Don't
                // spend the one-round rate probe before there is a burst.
                && (self.burst_packets == 4 || !self.long_gateway_path())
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
                    // Handshake and upload ACKs can lift the smoothed
                    // baseline. Subtract only the propagation floor
                    // from this train's elapsed time.
                    let floor = self.min_rtt.min(self.base);
                    (self.train.service(floor) * self.base.as_secs_f64() * gain) as u64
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
                let limit = if measured && upload.is_none() {
                    // A narrow uplink must carry download ACKs too.
                    // Leave room for them until the new flight returns.
                    let pipe = (self.train.rate * self.min_rtt.as_secs_f64()) as u64;
                    if short && self.medium_upload() && self.train.observations < 3 {
                        // Early ACK compression can suggest several times
                        // the real rate. Limit a first step to one doubling
                        // until three independent trains have arrived.
                        limit.min(pipe + 4 * self.mtu).min(self.cwnd * 2)
                    } else if constrained && duplex && self.train.observations < 3 {
                        limit.min(pipe * 3 / 4 + 4 * self.mtu)
                    } else {
                        limit.min(pipe + 4 * self.mtu)
                    }
                } else if prompt
                    && self.long_gateway_path()
                    && !self.datagrams.load(Relaxed)
                    && (short
                        || self
                            .feedback
                            .get()
                            .is_some_and(|f| f.downloading.load(Relaxed)))
                {
                    // A short flight or a busy download can bunch the first
                    // upload ACKs. Do not multiply an unmeasured burst again.
                    limit.min(2 * self.cwnd)
                } else {
                    limit
                };
                let target = if let Some(target) = upload {
                    target
                } else if near {
                    fresh
                } else {
                    self.train.initial_target(self.base, self.mtu).max(fresh)
                }
                .min(limit);
                // Each cold entrance can sample the whole uplink
                // between sibling bursts. Keep ordinary ACK-clocked
                // doubling and share only the unverified extra credit.
                let double = 2 * self.cwnd;
                let target = if long_upload
                    && target > double
                    && let Some(f) = self.feedback.get()
                    && f.receiver.load(Relaxed) == 0
                    && (duplex || f.downloading.load(Relaxed))
                {
                    double + (target - double) / (1 + f.other_openings.load(Relaxed))
                } else {
                    target
                };
                if target > self.cwnd * 8 / 5 {
                    self.cwnd = target.min(32 << 20);
                    self.last_probe = now;
                    self.probe_acked = 0;
                    self.train.hints = [0.; 2];
                    return;
                }
            }
            let loss = missing || self.loss_fraction >= 0.01;
            // ACKs can wait behind the download. Once a narrow uplink
            // is nearly full, the same measured headroom applies even
            // when a fast download is in progress.
            let cautious = full
                && slow
                && (duplex || compressed || (constrained && measured && self.narrow_gateway()));
            let gain = if cautious && (queue >= threshold / 3 || self.standing >= threshold / 3) {
                // The first burst of ACKs can still describe the idle
                // uplink. Stop doubling as soon as this flight queues.
                bytes / 32
            } else if compressed && !loss {
                bytes / 6
            } else if duplex
                && !(near && (measured || self.narrow_gateway()))
                && self.standing < threshold / 2
                && queue < threshold * 2
            {
                bytes * 3 / 4
            } else if loss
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
                    && self.base > crate::path::MEASURE_INTERVAL
                    && self.cwnd >= 64 * self.mtu
                    && (!measured || self.train.observations >= 3)
                    && self.narrow_gateway()
                {
                    // A full train can reach a narrow uplink before the
                    // last clean ACKs of the previous one arrive.
                    headroom.clamp(0.04, 0.15)
                } else if !loss && measured {
                    // A train paced by our own small window can understate
                    // the service rate for many rounds. On a clear upload,
                    // allow measured full-window delivery to reopen it.
                    let fast = self.delivered_rate > SHARED_QUEUE_RATE;
                    let fill = self.delivered_rate * self.min_rtt.as_secs_f64() / self.cwnd as f64;
                    if self.medium_train(now)
                        && self.train.observations >= 2
                        && self.standing < threshold / 4
                        && queue < threshold / 4
                        && (fill >= 0.8 || (fast && fill >= 0.65))
                        && self
                            .feedback
                            .get()
                            .is_some_and(|f| f.pending.load(Relaxed) >= self.cwnd)
                    {
                        if fast && self.cwnd as f64 <= self.train.rate * self.min_rtt.as_secs_f64()
                        {
                            0.5
                        } else {
                            0.35
                        }
                    } else if self.delivered_rate.min(self.train.rate) > SHARED_QUEUE_RATE
                        && self.standing < threshold / 2
                        && queue < threshold / 2
                    {
                        headroom.clamp(0.08, 0.35)
                    } else {
                        headroom.clamp(0.02, 0.25)
                    }
                } else if !loss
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
                // The leading ACK of a native batch can be prompt even
                // while its tail accounts for most of the mean delay.
                if self.cwnd < 40 * self.mtu
                    && queue < threshold
                    && raw <= self.min_rtt.saturating_add(Duration::from_millis(1))
                    && self.native_batch(now, self.cwnd, false)
                {
                    bytes / 2
                } else {
                    bytes / 6
                }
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
            // A brief gap in the download can make a full uplink look idle.
            // Keep using a fresh ACK train until delivery catches up.
            let filled = long_upload && !slow && near && fresh;
            // Segmentation and ACK coalescing can leave no measurable
            // train on a long duplex flight. Use the same bounded step
            // on either side of the rate threshold while whole rounds
            // confirm our own pace, without relying on a peer rate.
            let gain = if long_upload
                && duplex
                && self.train.observations == 0
                && self.cwnd >= 64 * self.mtu
                && self.clear_rounds >= 2
                && self.standing.max(queue) < threshold / 4
                && raw <= self.min_rtt + threshold / 4
                && self.delivered_rate * self.min_rtt.as_secs_f64() >= self.cwnd as f64 * 0.75
                && self
                    .feedback
                    .get()
                    .is_some_and(|f| f.pending.load(Relaxed) >= self.cwnd)
            {
                gain.min(bytes / 3)
            } else if (constrained || filled) && self.cwnd >= 64 * self.mtu {
                // Limit only growth. An ACK batch can arrive just as a
                // full flight reaches a slower uplink. A receipt can
                // tighten this limit, never raise transport credit.
                let mut rate = if filled {
                    self.train.rate
                } else if fresh {
                    self.train.rate.min(SHARED_QUEUE_RATE)
                } else {
                    self.delivered_rate.max(OPENING_RATE)
                };
                let received = self.feedback.get().map_or(0, |f| f.receiver.load(Relaxed));
                if received > 0 && self.train.observations >= 3 {
                    rate = rate.min((received as f64).max(self.delivered_rate) * 17. / 16.);
                }
                let pipe = rate * self.min_rtt.as_secs_f64();
                let room = (pipe / self.cwnd as f64 - 1.).clamp(1. / 16., 7. / 8.);
                gain.min((bytes as f64 * room) as u64)
            } else if long_upload
                && !slow
                && self.delivered_rate * self.min_rtt.as_secs_f64() < self.cwnd as f64 * 0.9
                && let Some(f) = self.feedback.get()
                && f.other_uploads.load(Relaxed) > 0
                && f.receiver.load(Relaxed) > 0
            {
                // A rapid succession of jumps can outrun both clocks
                // before delay rises. Allow up to a quarter-window
                // probe on a clear path, then taper as it queues.
                if self.latest.saturating_sub(self.min_rtt) >= crate::path::FLOOR_MARGIN {
                    gain.min(bytes / 16)
                } else if self.delivered_rate.max(f.receiver.load(Relaxed) as f64)
                    * self.min_rtt.as_secs_f64()
                    * 1.5
                    < self.cwnd as f64
                {
                    gain.min(bytes / 4)
                } else {
                    gain
                }
            } else {
                gain
            };
            // Do not mistake our own reduced pace after a persistent cut
            // for the capacity of the recovered path. A busy new flight
            // below the delay target can use ordinary ACK-clocked growth
            // up to half a stripe. Never reissue the cold-start probe.
            let gain = if gain < bytes
                && self.restart_bytes > 0
                && self.cwnd < crate::wire::BLOCK as u64 / 2
                && !loss
                && queue < threshold
                && self.standing < threshold
                && bytes >= self.mtu
                && raw <= now.saturating_duration_since(self.last_cut)
                && raw <= self.min_rtt.saturating_add(crate::net::ACK_DELAY)
                && !self.datagrams.load(Relaxed)
                && self
                    .feedback
                    .get()
                    .is_some_and(|f| f.pending.load(Relaxed) >= self.cwnd)
            {
                let refill = (bytes - gain).min(crate::wire::BLOCK as u64 / 2 - self.cwnd);
                self.restart_bytes += refill;
                gain + refill
            } else {
                gain
            };
            // A narrow upload can be limited by its own opening pace.
            // Refill only below the service confirmed by separate trains.
            let gain = if long_upload
                && fresh
                && !compressed
                && !duplex
                && !loss
                && self.train.observations >= 2
                && self.train.rate < SHARED_QUEUE_RATE
                && (self.cwnd as f64) * 1.125 < self.train.rate * self.min_rtt.as_secs_f64()
                && self.standing < threshold / 3
                && queue < threshold
                && self.solo_backlog(now)
            {
                gain.max(bytes / 8)
            } else {
                gain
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
        self.finish_loss_sample()
    }
    fn finish_loss_sample(&mut self) -> bool {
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
            feedback.return_offset_us.store(i64::MAX, Relaxed);
        }
        self.return_floor = None;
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
            // A lone ACK from the H3 gateway can wait for its 25 ms
            // timer. Do not turn that delay into route variation if the
            // corrected RTT still agrees with the opening baseline.
            let allowance = if self.startup
                && self.long_gateway_path()
                && !self.datagrams.load(Relaxed)
                && self.latest <= self.base + crate::net::ACK_DELAY
            {
                Duration::from_millis(25)
            } else {
                crate::net::ACK_DELAY
            };
            let quiet = self.round_min.saturating_sub(self.base + allowance);
            self.variation = self.variation.max(quiet.min(self.base));
        }
    }
    // A delay step on the forward leg can also end discovery early.
    // On a solo upload require two clean rounds, actual delivery at
    // both ends and enough measured service for a larger flight.
    fn upload_has_headroom(&self, now: Instant) -> bool {
        if self.min_rtt <= crate::path::MEASURE_INTERVAL
            || !self.long_gateway_path()
            || self.datagrams.load(Relaxed)
            || self.clear_rounds < 2
            || self.round_min.saturating_sub(self.min_rtt) > Duration::from_millis(2)
            || self.mean.saturating_sub(self.min_rtt) > Duration::from_millis(3)
            || !self.solo_backlog(now)
        {
            return false;
        }
        let Some(f) = self.feedback.get() else {
            return false;
        };
        let peer = f.receiver.load(Relaxed) as f64;
        let rate = if self.fresh_train(now) && self.train.observations >= 3 {
            self.train.rate
        } else if self.train.last == now && self.train.delivered >= 6 * self.mtu {
            // Spacing can be too short for the steady-state filter.
            // Use the lowest estimate of three trains, including this one.
            self.train
                .service_with_margin(self.min_rtt, Train::SPAN)
                .min(self.train.hints[0])
                .min(self.train.hints[1])
        } else {
            return false;
        };
        // A short train can measure the whole access link between
        // sibling bursts. Only the part not already being delivered by
        // other entrances on this uplink can justify a fresh ramp.
        let rate = rate - f.other_uploads.load(Relaxed) as f64;
        let required = self.cwnd as f64 / self.min_rtt.as_secs_f64();
        rate > SHARED_QUEUE_RATE
            && rate >= required * 1.5
            && self.delivered_rate.min(peer) >= required * 0.70
    }
    // Reopen the ACK clock once after a return queue drains or a
    // sustained upload demonstrates headroom. Neither signal grants
    // window credit by itself.
    fn recheck_startup(&mut self, now: Instant, drained: bool) {
        if self.startup
            || self.discovery != Discovery::Initial
            // A drained return leg does not indicate more upload bandwidth.
            || ((self.medium_train(now) || (self.min_rtt > crate::path::MEASURE_INTERVAL
                && self.narrow_gateway() && self.fresh_train(now)))
                && self.train.fills_pipe(self.cwnd, self.min_rtt)
                && self.delivered_rate >= self.train.rate * 0.70)
            || !drained
            || self.clear_rounds == 0
            || self.lost + self.loss_missing != 0
            || self.loss_fraction >= 0.01
            || self.acked < self.cwnd * 3 / 4
            || !self
                .feedback
                .get()
                .is_some_and(|f| f.pending.load(Relaxed) >= self.cwnd)
        {
            return;
        }
        if self
            .reverse_drain
            .get()
            .is_some_and(|t| now.saturating_duration_since(*t) < self.base * 3)
        {
            self.train = Train::new(now);
        } else if !self.upload_has_headroom(now) {
            return;
        }
        self.discovery = Discovery::Retested;
        self.startup = true;
        self.last_probe = now;
        self.probe_acked = 0;
        self.rising_bytes = 0;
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
        // Return traffic may delay ACKs enough to stop probing. Without
        // a concurrent download, require two clear rounds, a recent
        // return to the raw floor and delivery on both clocks.
        let mut step = window * 0.22 * headroom.powi(2);
        if self.min_rtt > crate::path::SHORT_RTT
            && self.lost == 0
            && self.loss_fraction < 0.01
            && self.acked >= self.cwnd / 2
            && rate > SHARED_QUEUE_RATE
            && delay < goal * 1.5
            && let Some(f) = self.feedback.get()
            && f.queue_packets > 0
            && f.pending.load(Relaxed) >= self.cwnd
        {
            let remote = f.receiver.load(Relaxed) as f64;
            if f.downloading.load(Relaxed) && remote * self.mean.as_secs_f64() >= window * 0.9 {
                step = step.max(window * margin / 12.);
            } else if self.min_rtt > crate::path::MEASURE_INTERVAL
                && self.clear_rounds >= 2
                && self.acked >= self.cwnd * 3 / 4
                && self.round_min <= self.min_rtt + Duration::from_millis(2)
                && rate.min(remote) * self.mean.as_secs_f64() >= window * 0.70
                && self.solo_backlog(self.last_ack)
            {
                // A delayed return can split the ACKs across adjacent
                // rounds. Count the bytes as well as the measured rates.
                step = step.max(window * margin / 8.);
            }
        }
        let minimum = if self.lost == 0 { self.mtu as f64 } else { 0. };
        next.max(window + step.max(minimum))
    }

    // Once the upload fills the measured pipe, a prompt ACK can be
    // the result of the last drain. Probe only the delay budget left on
    // both RTT clocks. Sibling paths each pay for their own increase.
    fn upload_probe_step(&self, now: Instant, rate: f64, goal: f64) -> Option<f64> {
        let f = self.feedback.get()?;
        let other = f.other_uploads.load(Relaxed) as f64;
        let own = rate.min(f.receiver.load(Relaxed) as f64);
        if other == 0.
            && (f.queue_packets == 0
                || own <= SHARED_QUEUE_RATE
                || (self.cwnd as f64) < own * self.min_rtt.as_secs_f64() * 0.9)
        {
            return None;
        }
        // Trains include wire overhead. Receipts count payload only.
        let full = self.fresh_train(now)
            && self.train.observations >= 3
            && self.train.rate <= (other + own) * 1.125;
        (own > 0. && (full || self.loss_fraction >= 0.01)).then(|| {
            let delay = self.mean.min(self.latest).saturating_sub(self.min_rtt);
            (own * (goal - delay.as_secs_f64())).max(self.mtu as f64)
        })
    }

    // The quickest receipt in each round compares two session clocks.
    // Subtract the recent floor to cancel their unknown offset. Ignore
    // missing samples and leave headroom for dispatch jitter.
    fn return_allowance(&mut self, now: Instant, queue: f64, narrow: bool) -> f64 {
        let Some(f) = self.feedback.get() else {
            return 0.;
        };
        let ordered = f.ordered_payload.is_some();
        let short = self.min_rtt <= crate::path::SHORT_RTT;
        if self.min_rtt <= crate::path::VERY_SHORT_RTT
            || (!short
                && !ordered
                && (f.queue_packets == 0 || self.min_rtt <= crate::path::MEASURE_INTERVAL))
        {
            return 0.;
        }
        let offset = f.return_offset_us.swap(i64::MAX, Relaxed);
        if offset == i64::MAX {
            return 0.;
        }
        let stream = !ordered && f.queue_packets == 0;
        const DISPATCH_US: i64 = 500;
        let floor = self.return_floor.get_or_insert((now, offset));
        if offset < floor.1 || now.saturating_duration_since(floor.0) > Duration::from_secs(4) {
            *floor = (now, offset);
        } else if stream && offset.saturating_sub(floor.1) <= DISPATCH_US {
            // A prompt mark confirms this baseline to within the jitter
            // we discard below. Do not replace it mid-transfer with a
            // queued sample. A sustained change still expires it.
            floor.0 = now;
        }
        // Only the increase above the fastest return is a delay sample.
        // Keep at least part of the queue and react to all loss signals.
        if self.lost + self.loss_missing != 0 || self.loss_fraction >= 0.01 {
            return 0.;
        }
        let reverse = offset.saturating_sub(floor.1) as f64 * 1e-6;
        if stream {
            // Measure the return trip on this connection. A stream report
            // can travel on a different path, so only use direction marks.
            let base = self.min_rtt.as_secs_f64();
            if queue < base / 2.
                && self.delivered_rate > SHARED_QUEUE_RATE
                && f.download_rate.load(Relaxed) as f64 > SHARED_QUEUE_RATE
                && self.acked - self.small_acked >= (16 * self.mtu).max(self.cwnd / 2)
                && self.busy_stream(now, self.cwnd / 2)
            {
                return (reverse - DISPATCH_US as f64 * 1e-6)
                    .clamp(0., base / 3.)
                    .min(queue * 0.75);
            }
            return 0.;
        }
        if ordered || short {
            // A full download can hold an entire flight of upload ACKs.
            // Ordered UDP already has its own connection and delivery clock.
            if (ordered
                || (f.downloading.load(Relaxed)
                    && f.download_rate.load(Relaxed) as f64 > SHARED_QUEUE_RATE))
                && self.acked >= self.mtu
                && self.cwnd <= 128 * self.mtu
                && f.pending.load(Relaxed) >= self.cwnd / 2
                && queue < 0.020
            {
                return (reverse - 0.001).clamp(0., 0.015).min(queue * 0.875);
            }
            return 0.;
        }
        if narrow
            && f.downloading.load(Relaxed)
            && !self.startup
            && self.acked >= self.cwnd / 2
            && f.pending.load(Relaxed) >= self.cwnd
            && f.receiver.load(Relaxed) > 0
            && queue < self.base.min(self.mean).as_secs_f64() / 4.
        {
            (reverse - 0.001).clamp(0., 0.010).min(queue * 0.75)
        } else {
            0.
        }
    }

    // After a delay step the old, shorter round timer can split one
    // ordered flight over two rounds. Require a real backlog and half
    // a window in use, even when neither half reached the busy threshold.
    fn ordered_delay_step(&self, since_cut: Duration, previous: Duration) -> Option<Duration> {
        // A delayed ACK can stretch the first minimum or the moving
        // average. Reject a rising queue and only keep the lower estimate.
        let low = self.round_min.min(previous);
        let tolerance = crate::net::ACK_DELAY / 4;
        (crate::path::short_ordered_rtt(self.min_rtt)
            && low != Duration::MAX
            && low.min(self.mean) >= self.base + self.base.max(crate::net::ACK_DELAY)
            && self.round_min.saturating_sub(previous) <= tolerance
            && previous.saturating_sub(self.round_min) <= crate::net::ACK_DELAY
            && low.saturating_sub(self.mean) <= tolerance
            && self.mean.saturating_sub(low) <= crate::net::ACK_DELAY
            && self.loss_missing == 0
            && self.loss_fraction < 0.01
            && self.acked >= self.mtu
            && self.peak.max(self.acked) * 2 >= self.cwnd
            && since_cut >= 4 * self.mean
            && self.feedback.get().is_some_and(|f| {
                f.ordered_payload.is_some() && f.pending.load(Relaxed) >= self.cwnd
            }))
        .then_some(low.min(self.mean))
    }

    // A large, fixed propagation change can look like a queue until
    // both RTT epochs turn over. Require two nearly flat flights on
    // either side of a cut and fresh spacing at the old window rate.
    fn upload_delay_step(&self, now: Instant) -> Option<Duration> {
        let (before, mean) = self.previous_flight?;
        let tolerance = crate::net::ACK_DELAY / 4;
        let low = self.round_min.min(self.previous_min);
        (self.cwnd < before
            && !self.startup
            && self.min_rtt > crate::path::MEASURE_INTERVAL
            && self.long_gateway_path()
            && !self.datagrams.load(Relaxed)
            && self.lost + self.loss_missing == 0
            && self.loss_fraction < 0.01
            && self.acked >= self.cwnd / 2
            && self.acked - self.small_acked >= 48 * self.mtu
            && low.saturating_sub(self.base) >= self.base / 4
            && self.round_min.abs_diff(self.previous_min) <= tolerance
            && self.mean.abs_diff(self.round_min) <= tolerance
            && mean.abs_diff(self.previous_min) <= tolerance
            && self.train.observations >= 3
            && self.train.sampled >= self.start
            && self.train.rate * self.base.as_secs_f64() >= before as f64
            && self.solo_backlog(now))
        .then_some(low.min(mean).min(self.mean))
    }

    fn finish_round(&mut self, now: Instant) {
        if let Some(low) = self.upload_delay_step(now) {
            self.low = RttLow::new(now);
            self.low.current_low = low;
            self.base = low;
        }
        // The receive grant uses the same evidence as this round, without
        // taking Quinn's connection lock for an extra controller snapshot.
        if let Some(f) = self.feedback.get().filter(|f| f.queue_packets > 0) {
            if self.min_rtt <= crate::path::SHORT_RTT {
                f.floor_us
                    .store(self.delivery_floor().as_micros() as u64, Relaxed);
            } else if self.min_rtt > crate::path::MEASURE_INTERVAL {
                // Export the rolling RTT low for long download grants.
                // Upload pacing and recovery retain the transport minimum.
                f.floor_us.store(self.base.as_micros() as u64, Relaxed);
            }
        }
        let base = self.base.min(self.mean).as_secs_f64();
        // A high mean with repeated returns to the propagation floor is
        // jitter, not a standing queue. The newest packet per ACK batch is
        // least affected by ACK coalescing. Let one full subsequent flight
        // confirm a rise before cutting a long, noisy path. Never use this
        // filter to suppress ECN, persistent loss or a severe loss event.
        let previous_min = std::mem::replace(&mut self.previous_min, self.round_min);
        let low = self.round_min.min(previous_min);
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
        // A batch can lift the mean even for a larger flight on a slow
        // WebTransport uplink. Require agreement between the ACK train
        // and delivered service. Only discount the transient above the
        // recent floor, and only in the mean's share of the estimate.
        let narrow = self.narrow_gateway();
        let batch = if stable
            && self.lost == 0
            && self.loss_fraction < 0.01
            && self.delivered_rate > 0.
            && (self.cwnd <= 40 * self.mtu || narrow)
        {
            let weight = if narrow {
                1. - blend * filter
            } else {
                1. - blend
            };
            weight
                * (3. * self.mtu as f64 / self.delivered_rate)
                    .min(base * 0.15)
                    .min((mean_delay - low_delay) * 0.6)
        } else {
            0.
        };
        let mut queue =
            mean_delay + blend * filter * (1. - pressure) * (low_delay - mean_delay) - batch;
        self.standing = Duration::from_secs_f64(queue);
        let reverse = self.return_allowance(now, queue, narrow);
        queue -= reverse;
        let rtt = base + queue;
        // The QUIC pacer can release a train of ten packets at once. At
        // modest rates its serialization delay is visible even on an empty
        // link. Keep a short memory of recently *delivered* service.
        let elapsed = now
            .saturating_duration_since(self.start)
            .as_secs_f64()
            .max(base)
            .max(0.001);
        // Loss revokes the startup exemption from the gateway's queue
        // limit. Base the response on the flight we can still send.
        // Otherwise the now unreachable startup window makes a saturated
        // uplink appear application-limited, even as packets keep dropping.
        if self.lost > 0 && self.startup && self.long_gateway_path() {
            self.cwnd = self.window();
        }
        // Measure fullness against the flight actually allowed by the
        // opening estimate. Do not save growth behind a temporary cap.
        if self.medium_upload()
            && let Some((rate, cap)) = self.calibrated_flight()
            && self.acked >= cap * 3 / 4
        {
            self.cwnd = self.cwnd.min(cap);
            // A narrow path can have less than 25% spare credit. Once
            // two busy rounds are clear and a whole flight returns close
            // to the transport floor, retire the calibration for good.
            if self.clear_rounds >= 2
                && self.delivered_rate >= rate as f64 * 0.9
                && self.lost == 0
                && self.loss_fraction < 0.01
            {
                if self.mean <= self.min_rtt + Duration::from_millis(2) {
                    self.calibration_released = true;
                } else {
                    // A low queue relative to a busy baseline does not
                    // prove more capacity. Continue with paced probing.
                    self.startup = false;
                }
            }
        }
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
        let bulk = self.acked - self.small_acked;

        if let Some(service) = self.service.get() {
            // A sibling can be carrying a call while the stream path
            // is idle. Only refresh this hint on actual DATAGRAM use
            // with at least a packet's worth of acknowledged traffic.
            if self.datagrams.load(Relaxed) && self.acked >= self.mtu {
                // The ordered lane is marked at attach. Its handshake
                // and MTU probes have no application data.
                let ordered = self.feedback.get().and_then(|f| f.ordered_payload.as_ref());
                let payload = ordered.map(|total| {
                    let sent = total.load(Relaxed);
                    sent.wrapping_sub(std::mem::replace(&mut self.last_payload, sent))
                });
                if payload != Some(0) {
                    *service.realtime.lock() = Some(now);
                    // An ordered stream can lose data without ever sending
                    // a repair DATAGRAM. Report pressure only when at least
                    // one packet of application traffic was in this round.
                    if payload.is_some_and(|n| n >= self.mtu)
                        && (self.lost >= self.mtu
                            || (self.min_rtt <= crate::path::SHORT_RTT
                                && self.round_min != Duration::MAX
                                && self.round_min > self.min_rtt + self.min_rtt / 4))
                    {
                        *service.datagram_pressure.lock() = Some(now);
                    }
                }
            }
            // Low demand on an interactive stream says nothing about
            // the rate available to another connection on this route.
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
        // A download can keep ACKs flowing for many rounds without
        // testing the upstream pipe. Do not shrink the receiver-aware
        // burst allowance on receipts alone. A busy round, loss or a
        // genuine idle restart still updates the estimate.
        if active
            || self.lost != 0
            || bulk >= 4 * self.mtu
            || self.feedback.get().is_none_or(|f| f.queue_packets == 0)
        {
            self.delivered_rate = (previous_rate * 0.98).max(rate);
        }
        let full_batch = active
            && stable
            && bulk >= 8 * self.mtu
            && self.native_batch(now, self.cwnd / 2, reverse > 0.);
        let serialization = if full_batch {
            (10. * mtu / self.delivered_rate + 0.0005)
                .min(base * 0.28)
                .min(0.005)
        } else if trained && self.acked >= 16 * self.mtu && self.loss_fraction < 0.035 {
            (4. * mtu / self.delivered_rate).min(base * 0.10).min(0.007)
        } else {
            0.
        };
        // On a fast WebTransport uplink leave less work in the gateway
        // queue. With traffic in both directions allow for ACKs waiting
        // behind returning data. Never increase the goal on loss alone.
        let short = self.min_rtt <= crate::path::SHORT_RTT;
        let gateway = self.feedback.get().filter(|f| f.queue_packets > 0);
        let downloading = gateway.is_some_and(|f| f.downloading.load(Relaxed));
        let short_gateway = short && gateway.is_some();
        let medium = !short && self.min_rtt <= crate::path::MEASURE_INTERVAL && gateway.is_some();
        // On a slow shared uplink, a burst of file packets can displace
        // the datagrams already arriving between ACKs. Budget roughly one
        // packet of serialization while both lanes are in use.
        let load =
            if short_gateway && narrow && self.cwnd <= 32 * self.mtu && self.delivered_rate > 0. {
                self.service
                    .get()
                    .map_or(GameLoad::Quiet, |s| s.game_load(now))
            } else {
                GameLoad::Quiet
            };
        let shared_upload = load != GameLoad::Quiet;
        let ceiling = if shared_upload {
            (mtu / self.delivered_rate).clamp(0.0008, 0.0015)
        } else if medium && self.delivered_rate > SHARED_QUEUE_RATE {
            // One returning bulk flight can also delay the upload ACKs.
            // Reserve extra time only during a measured, loss-free download.
            if downloading
                && self.lost + self.loss_missing == 0
                && self.loss_fraction < 0.01
                && gateway.is_some_and(|f| f.download_rate.load(Relaxed) as f64 > SHARED_QUEUE_RATE)
            {
                (base / 6.).min(0.004)
            } else {
                (base / 12.).clamp(0.0015, 0.003)
            }
        } else if short_gateway && self.delivered_rate > SHARED_QUEUE_RATE {
            if self.small_upload_flight() {
                // Permit part of a feedback interval for ACK dispatch.
                // A longer loaded RTT must not keep increasing this budget.
                0.0012 + (base / 2.).min(0.0012)
            } else if downloading {
                // Allow one MAX_DATA renewal and dispatch jitter.
                (base / 7. + 0.00073).max(0.00102)
            } else {
                (base * 0.08).max(0.00075)
            }
        } else {
            let ordinary = (base * 0.20).clamp(0.0012, 0.010);
            if full_batch {
                ordinary.max(serialization)
            } else {
                ordinary
            }
        };
        let goal = (0.003 + base * (0.012 + blend * 0.032 * filter))
            .max(serialization)
            .min(ceiling)
            * (1. - 0.6 * pressure);
        // A new burst of drops together with a rising mean delay can
        // precede a standing queue by a round. Drain once on that edge.
        // An already lossy route at its propagation floor is unaffected.
        let onset = !self.startup
            && stable
            && blend > 0.5
            && self.lost > 0
            && ((previous_loss < 0.04
                && self.loss_fraction > previous_loss * 1.5 + 0.005
                && mean_delay > goal * 0.75
                && queue > goal * 0.4)
                // A full, narrow uplink can stay queued through both
                // rolling minima. Drain on fresh losses only if even
                // the current packet train cannot fill this window.
                || (previous_loss >= 0.01
                    && self.min_rtt > crate::path::MEASURE_INTERVAL
                    && self.long_gateway_path()
                    && !self.datagrams.load(Relaxed)
                    && self.train.sampled >= self.start
                    && low != Duration::MAX
                    && low.min(self.mean).saturating_sub(self.min_rtt).as_secs_f64() > 2. * goal
                    && rate.max(self.train.rate) * (self.min_rtt.as_secs_f64() + goal) < w));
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
            // A slow admission response can inflate the initial RTT
            // variation. On a narrow duplex path, the train has already
            // paid for almost a whole flight at the current base.
            let extra = self.variation.as_secs_f64();
            let extra = if narrow && downloading {
                extra.min(goal)
            } else {
                extra
            };
            self.train.rate * (base + extra) * 0.9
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
        // A slower link can buffer the entire old flight without a loss.
        // Let the old peak decay faster only when two round minima have
        // risen and even freshly spaced packets show the lower service.
        // A propagation change alone can slow the round but not the train.
        let service = rate.max(self.train.rate);
        if active
            && !self.startup
            && self.min_rtt > crate::path::MEASURE_INTERVAL
            && self.long_gateway_path()
            && !self.datagrams.load(Relaxed)
            && self.lost == 0
            && bulk >= 48 * self.mtu
            && previous_min != Duration::MAX
            && low_delay > 2. * goal
            && stable
            && self.train.sampled >= self.start
            && service * base < w * 0.75
            && service < self.delivered_rate * 0.75
            && self.solo_backlog(now)
        {
            self.delivered_rate = (self.delivered_rate * 0.75).max(service * 1.1);
        }
        let floor = self.delivered_rate * (base + goal * 0.5);
        // A drained, loss-free flight gives fresh propagation evidence. If
        // the path got longer, release the old floor and resume discovery.
        let since_cut = now.saturating_duration_since(self.last_cut);
        if !discovery
            && self.lost == 0
            && self.cwnd <= 10 * self.mtu
            // A competing stream can keep the queue above target even
            // at ten packets. Retain the measured service in that case,
            // but allow discovery again if the RTT has doubled.
            && (!shared_upload || queue >= base)
            && queue > goal
            && let Some(new_low) = (active && since_cut > Duration::from_secs(1))
                .then_some(self.mean)
                .or_else(|| self.ordered_delay_step(since_cut, previous_min))
        {
            self.low.current_low = new_low;
            self.low.previous_low = Duration::MAX;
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
        // A solo upload can keep measuring its own low pacer after the
        // link speeds up. Probe only when a busy flight actually beats
        // the recent peak. A drained queue alone is common on slow links.
        let rising_upload = narrow
            && !self.startup
            && !downloading
            && !severe
            && self.base > crate::path::MEASURE_INTERVAL
            && self.clear_rounds >= 2
            && previous_rate > 0.
            && rate > previous_rate * 1.05
            && self.lost == 0
            && self.loss_fraction < 0.01
            && mean_delay < goal * 0.4
            && queue < goal * 0.25
            && bulk >= 16 * self.mtu
            && rate * base >= w * 0.75
            && self
                .feedback
                .get()
                .is_some_and(|f| f.pending.load(Relaxed) >= self.cwnd);
        // A receiver cap or an abrupt capacity drop can keep the peak
        // below the normal busy threshold. A full ACK sample, a deep
        // queue and heavy loss together disprove the old delivery floor.
        // A flight can have enough outcomes even if most were losses.
        // Keep the same minimum delivery sample as severe recovery.
        let collapse = self.long_gateway_path()
            && self.acked >= 8 * self.mtu
            && self.acked + self.lost >= 48 * self.mtu
            && self.lost * 3 > self.acked
            && rate * base < w * 0.5
            && queue > goal * 1.75;
        // File and ordered UDP senders can keep the same short uplink
        // full across both RTT epochs. Neither then fills its old window,
        // so check the raw minimum and fresh losses before the idle path.
        let shared_overflow = !active
            && short_gateway
            && self.min_rtt > crate::net::ACK_DELAY
            && self.lost >= 2 * self.mtu
            && self.lost * 3 > self.acked
            && self.acked + self.lost >= 8 * self.mtu
            && self.mean > self.min_rtt + 2 * crate::path::FLOOR_MARGIN
            && self.service.get().is_some_and(|s| s.narrow_realtime(now));
        let mut next = if collapse
            || shared_overflow
            || (active
                && severe
                && self.lost > self.acked
                && self.acked >= 8 * self.mtu
                && queue > goal)
        {
            self.startup = false;
            self.delivered_rate = self.delivered_rate.min(rate * 1.25);
            (rate * (base + goal) * 1.15).clamp(w * 0.35, w * 0.8)
        } else if rising_upload {
            w * 1.4
        } else if interactive && !severe {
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
                if narrow && self.base > crate::path::MEASURE_INTERVAL && w >= floor * 0.85 {
                    w + (service * goal).max(mtu).min(w * 0.10)
                } else {
                    w * if queue < goal * 0.25 { 1.3 } else { 1.18 }
                }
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
        // Returning data can skew the mean. Probe only as long as recent
        // ACKs still reach the lower delay goal and a full flight is busy.
        if active
            && !severe
            && bulk >= self.mtu
            && self.cwnd <= (3 * crate::wire::BLOCK) as u64
            && queue < base
            && low_delay < goal
            && self.fresh_train(now)
            && self.can_probe_short_duplex(now)
        {
            let mut probe = w + (bulk as f64 * 0.5).min(w * 0.5);
            // A pause in the download can release a whole batch of ACKs.
            // Once a full record fits, bound this extra probe by measured
            // delivery at the propagation floor plus the queue budget.
            // Keep a one-packet step to discover spare capacity.
            if self.cwnd >= crate::wire::BLOCK as u64 && self.delivered_rate > SHARED_QUEUE_RATE {
                let pipe = self.delivered_rate * (self.min_rtt.as_secs_f64() + goal);
                probe = probe.min(pipe.max(w + mtu));
            }
            next = next.max(probe);
        }
        // During a full bidirectional flight ACKs can wait for a renewal.
        // Allow a small window to recover to one full record before
        // preventing this slack from growing the queue.
        if next > w
            && self.min_rtt >= crate::path::SUB_MS_RTT
            && self.base <= crate::path::VERY_SHORT_RTT
            && self.cwnd >= crate::wire::BLOCK as u64
            && downloading
            && self.delivered_rate > SHARED_QUEUE_RATE
            && active
            && queue > crate::path::FLOOR_MARGIN.as_secs_f64()
        {
            next = w;
        }
        // Returning data or a short gateway packet train can delay ACKs
        // while the peer is receiving at the full rate. Do not repeatedly
        // drain below demonstrated delivery for one feedback interval.
        // This can only retain credit, never grow it or mask loss.
        if next < w
            && self.lost == 0
            && self.loss_fraction < 0.01
            && !severe
            && active
            && bulk >= 16 * self.mtu
            && self.delivered_rate > SHARED_QUEUE_RATE
            && (downloading || short_gateway)
        {
            let mut retained_rate = self.delivered_rate;
            let remote = self
                .feedback
                .get()
                .map_or(0., |f| f.receiver.load(Relaxed) as f64);
            let allowance = if (short || (medium && remote > 0.))
                && downloading
                && self.min_rtt > crate::net::ACK_DELAY
            {
                // A burst of ACKs can overstate delivery. When a queue
                // persists on a stable path, limit only the extra credit
                // retained for late ACKs. Never grow from a peer report.
                if queue > goal
                    && base <= self.min_rtt.as_secs_f64() + goal
                    && remote > SHARED_QUEUE_RATE
                {
                    retained_rate = retained_rate.min(remote * 1.125);
                }
                // A returning bulk flight can delay the upload ACKs beyond
                // one renewal when the RTT exceeds the ACK interval.
                goal * 1.5
            } else if short {
                goal * 1.25
            } else {
                (base * 0.25).clamp(crate::net::ACK_DELAY.as_secs_f64(), 0.020)
            };
            if queue <= allowance {
                next = next.max(w.min(retained_rate * rtt));
            } else if queue < (base * 0.5).min(0.020) {
                // The first cut already drained to a full delivered flight.
                // Don't cut below it while reverse ACKs are still queued.
                next = next.max(w.min(retained_rate * (base + goal * 0.5)));
            }
        }
        // An isolated fast ACK can hide a standing upload queue.
        // An ACK batch released when downloads finish can also look
        // like a speed increase. Keep a measured flight on narrow
        // uplinks and let a clear round probe above it in small steps.
        if (downloading || (narrow && !self.startup && self.fresh_train(now)))
            && self.min_rtt > crate::path::MEASURE_INTERVAL
            && active
            && bulk >= 32 * self.mtu
            && self.lost == 0
            && self.loss_fraction < 0.01
            && let Some(f) = self.feedback.get()
        {
            let received = f.receiver.load(Relaxed) as f64;
            let delivered = self.delivered_rate.max(received);
            let cap = delivered * (base + goal);
            if self.startup {
                if narrow
                    && self.train.observations >= 3
                    && received.min(self.delivered_rate) * base >= w * 0.75
                    && w >= cap
                    && mean_delay >= goal / 2.
                {
                    // Both ends measured a full flight. Stop adding credit
                    // on every ACK while the return queue is catching up.
                    self.startup = false;
                    next = next.min(cap);
                }
            } else if !downloading {
                if received > 0. && self.train.observations >= 2 {
                    next = next.min((w * 1.06).max(cap));
                }
            } else if mean_delay > goal && cap < w {
                next = next.min(cap.max(w * 0.9));
            } else if narrow && self.socket_rate != 0 && w >= self.train.rate * base {
                next = next.min(cap.max(w));
            } else if delivered < SHARED_QUEUE_RATE
                && received > 0.
                && self.train.observations >= 2
                && self.train.rate < 1.5 * SHARED_QUEUE_RATE
            {
                // A compressed ACK can lift the train above the wire clock.
                // A whole flight reaching the peer still bounds the next jump.
                next = next.min(w.max(delivered * (base + goal * 0.5) + 2. * mtu));
            }
            // A busy download delays upload ACKs even on an empty uplink.
            // Preserve at most one independently confirmed flight. Only
            // probe a small step after both delivery clocks catch up.
            if downloading
                && narrow
                && !self.startup
                && trained
                && !severe
                && self.loss_missing == 0
                && received > 0.
                && self.acked >= self.cwnd / 2
                && f.pending.load(Relaxed) >= self.cwnd
                && queue <= goal * 3.
                && mean_delay <= goal * 4.
            {
                let service = self
                    .train
                    .rate
                    .min(self.delivered_rate)
                    .min(received * 1.10);
                next = next.max(w.min(service * (base + goal)));
                if queue < goal
                    && self.acked >= self.cwnd * 3 / 4
                    && received.min(self.delivered_rate) * base >= w * 0.80
                {
                    next = next.max((w * 1.0625).min(self.train.rate * base));
                }
            }
        }
        // After startup, leave room to probe beyond delivered service in
        // small steps. A returning burst may retain a proven flight only.
        if downloading
            && !self.startup
            && active
            && self.lost == 0
            && self.delivered_rate > 0.
            && self.medium_train(now)
        {
            let pipe = self.delivered_rate * (self.min_rtt.as_secs_f64() + goal);
            // Both clocks have to support a faster probe. Stay within a
            // single delivered flight if upload ACKs arrive in a burst.
            if self.delivered_rate.min(self.train.rate) > SHARED_QUEUE_RATE
                && self.loss_fraction < 0.01
                && self.acked >= self.cwnd * 3 / 4
                && queue < goal * 0.60
                && mean_delay < goal
                && bulk >= 32 * self.mtu
                && !severe
            {
                next = next.max((w * 1.16).min(pipe));
            } else if narrow || self.train.near_capacity(self.cwnd, self.min_rtt) {
                next = next.min(pipe.max(w + (w * 0.04).max(mtu)));
            }
            if self.loss_fraction < 0.01
                && mean_delay < goal * 2.5
                && self.train.rate > self.delivered_rate
                && self.acked >= self.cwnd / 2
            {
                next = next.max(pipe.min(w));
            }
        }
        // A delayed ACK can end discovery before the upload fills a
        // confirmed packet train. Without a competing download, wait
        // for a clear round before using the same bounded probe.
        if (downloading || (!self.startup && queue < goal * 0.5 && mean_delay < goal))
            && active
            && self.medium_train(now)
            && self.lost + self.loss_missing == 0
            && self.loss_fraction < 0.01
            && !severe
            && self.train.observations >= 2
            && self.train.rate > SHARED_QUEUE_RATE
            && self.acked >= self.cwnd / 2
            && bulk >= 8 * self.mtu
            && queue <= goal
            && mean_delay <= goal * 1.5
            && self
                .feedback
                .get()
                .is_some_and(|f| f.pending.load(Relaxed) >= self.cwnd)
        {
            let pipe = self.train.rate * self.min_rtt.as_secs_f64();
            next = next.max((w * 1.5).min(pipe * 0.75));
        }
        // The transport pacer groups at least ten packets. On a small
        // pipe, release shorter runs to it when real delivery samples
        // show that a single burst can occupy much of a flight.
        let pace = if let Some(feedback) = self.feedback.get() {
            let spread = self.base.saturating_sub(self.min_rtt);
            // Loss can fragment the first train before we can measure
            // packet spacing. A delivered ACK batch and several losses
            // in the same round already justify spreading the next one.
            let fragmented = self.acked >= 6 * self.mtu
                && self.lost >= 3 * self.mtu
                && spread >= crate::net::ACK_DELAY / 2;
            let peer = feedback.receiver.load(Relaxed) as f64;
            if (downloading || mean_delay >= goal)
                && self.min_rtt > crate::path::MEASURE_INTERVAL
                && !self.startup
                && !self.datagrams.load(Relaxed)
                && feedback.queue_packets != 0
                && self.lost == 0
                && self.loss_fraction < 0.01
                && active
                && bulk >= 32 * self.mtu
                && self.train.observations >= 2
                && self.delivered_rate.min(peer) >= mtu * 1000.
                && self.delivered_rate.max(peer) < SHARED_QUEUE_RATE
            {
                // Individual packets serialize faster than one timer tick,
                // but a ten-packet burst can hold up a flight of download
                // ACKs. Spread short records using both delivery clocks.
                // When both ends keep up with a full flight, the record
                // clock can end up measuring its own rate. Probe by at
                // most one sixteenth while the queue remains shallow.
                let gain = if downloading
                    && queue < goal / 3.
                    && mean_delay < goal
                    && self.fresh_train(now)
                    && self.train.rate * base >= w * 1.125
                    && self.acked >= self.cwnd * 3 / 4
                    && self.delivered_rate.min(peer) * base >= w * 0.8
                    && feedback.pending.load(Relaxed) >= self.cwnd
                {
                    next = next.max(w * 1.0625);
                    1.10
                } else if mean_delay >= goal / 2. {
                    1.
                } else {
                    1.03
                };
                (self.delivered_rate.max(peer) * gain) as u64
            } else if !self.datagrams.load(Relaxed)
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
        if !self.startup
            && next > w
            && self.min_rtt > crate::path::MEASURE_INTERVAL
            && !self.datagrams.load(Relaxed)
            && let Some(step) = self.upload_probe_step(now, rate, goal)
        {
            next = next.min(w + step);
        }
        // Leave room for real-time traffic on a busy short duplex route.
        // A full upload flight can hold up both ordered UDP and the ACKs
        // for a download. Require fresh delivery and packet train samples.
        const SLACK: f64 = 0.0008;
        if short_gateway
            && self.min_rtt > crate::path::VERY_SHORT_RTT
            && downloading
            && !self.startup
            && bulk >= 16 * self.mtu
            && queue > SLACK
            && self.delivered_rate.min(self.train.rate) > SHARED_QUEUE_RATE
            && self.fresh_train(now)
            && self
                .service
                .get()
                .is_some_and(|s| Service::recent(*s.realtime.lock(), now))
        {
            let rate = self.delivered_rate.min(self.train.rate * 1.125);
            let reverse = (self.standing.as_secs_f64() - queue).clamp(0., SLACK);
            let pipe = rate * (self.min_rtt.as_secs_f64() + reverse + SLACK);
            next = next.min(pipe.max(w * 0.875));
        }
        self.cwnd = (next as u64).clamp(4 * self.mtu, 32 << 20);
        let emit = self.cwnd as f64 * 1.25 / rtt.max(0.001);
        let spread_pairs =
            shared_upload && active && bulk >= 4 * self.mtu && emit < SHARED_QUEUE_RATE;
        self.socket_rate = if spread_pairs {
            // On a short shared uplink ten queued packets can displace a
            // full flight of interactive traffic. Space pairs at the
            // normal window pace without capping delivery at a stale rate.
            // Recent pressure on the real-time socket removes the 25%
            // pacing gain for the file, without shrinking its window.
            if load == GameLoad::Congested {
                (emit / 1.25) as u64
            } else {
                emit as u64
            }
        } else if !self.datagrams.load(Relaxed)
            && !self.startup
            && bulk >= 4 * self.mtu
            && self.train.observations >= 2
            && self.train.rate < SHARED_QUEUE_RATE
            && emit < SHARED_QUEUE_RATE
            && base > 0.02
        {
            // WebTransport uplinks lack receiver-side UDP byte counters.
            // Once pacing spreads the packets, the ACK train can expire
            // even on a busy path. A full round of ACKs still measures
            // service, provided it agrees with recent delivery. Limit
            // the burst during probing without granting any window.
            let measured = self.feedback.get().map_or(0, |f| {
                if f.queue_packets == 0 {
                    f.peer_rate.recent(now).unwrap_or_default()
                } else if now.saturating_duration_since(self.train.sampled)
                    < crate::path::startup::RATE_TTL
                {
                    self.train.rate as u64
                } else {
                    0
                }
            });
            // Above one MTU per millisecond, the runtime timer cannot
            // resolve individual packets. Let the native pacer batch them.
            // On a narrow duplex path, bursts of data and ACKs share
            // a packet-limited queue. Leave room for return ACKs and
            // drain on loss without restricting the next solo upload.
            let duplex = self
                .feedback
                .get()
                .is_some_and(|f| f.downloading.load(Relaxed));
            // A busy upload can measure the socket timer itself. Once
            // a fresh train crosses one packet per millisecond and two
            // clear rounds almost keep up, leave pacing to QUIC again.
            let recovered = self.clear_rounds >= 2
                && ((measured >= self.mtu * 1000 && rate >= mtu * 750.)
                    || (self.calibration_released
                        && !duplex
                        && self.mean <= self.min_rtt + Duration::from_millis(2)
                        && self.acked >= self.cwnd / 2
                        && self
                            .feedback
                            .get()
                            .and_then(|f| f.dispersion.get())
                            .is_some_and(|&(until, _)| now < until)));
            // A simultaneous download can stretch a single ACK train
            // far below both delivery clocks. Do not pace a busy socket
            // below a packet per timer tick on that evidence alone.
            let delivered = duplex
                && self.min_rtt > crate::path::MEASURE_INTERVAL
                && rate.min(self.delivered_rate) >= mtu * 1000.
                && self
                    .feedback
                    .get()
                    .is_some_and(|f| f.receiver.load(Relaxed) >= self.mtu * 1000);
            // A sustained socket clock can prevent another packet train
            // from forming after a route recovers. Give QUIC one round
            // to measure the path, without granting any extra window.
            let paced = duplex
                && narrow
                && measured == 0
                && self.socket_rate != 0
                && self.clear_rounds >= 2
                && queue < goal * 0.5
                && self.acked >= self.cwnd * 3 / 4
                && self.feedback.get().is_some_and(|f| {
                    f.pending.load(Relaxed) >= self.cwnd
                        && rate.min(f.receiver.load(Relaxed) as f64)
                            >= self.socket_rate as f64 * 0.8
                });
            if active
                && self.lost == 0
                && self.loss_fraction < 0.01
                && (recovered || delivered || paced)
            {
                0
            } else if narrow
                && active
                && !rising_upload
                && (duplex || bulk >= 12 * self.mtu)
                && self.delivered_rate < mtu * 1000.
                && rate > self.delivered_rate * 0.65
            {
                let gain = match (duplex, self.lost > 0 || queue > goal) {
                    // Download data can briefly stretch the upload ACKs.
                    // If a fresh train still has headroom, keep the delivered
                    // rate for this round. Loss always takes precedence.
                    (true, true)
                        if self.lost == 0
                            && self.loss_fraction < 0.01
                            && self.min_rtt > crate::path::MEASURE_INTERVAL
                            && measured as f64 >= self.delivered_rate * 1.25 =>
                    {
                        1.
                    }
                    (true, true) => 0.92,
                    // A fresh train can lift a sender-paced estimate
                    // before we have a complete receipt from the peer.
                    (true, false)
                        if queue < goal / 2.
                            && self.min_rtt > crate::path::MEASURE_INTERVAL
                            && self.loss_fraction < 0.01
                            && (measured as f64 >= self.delivered_rate
                                || self.feedback.get().is_some_and(|f| {
                                    f.receiver.load(Relaxed) as f64 >= self.delivered_rate * 0.9
                                })) =>
                    {
                        (measured as f64 / self.delivered_rate).clamp(1.08, 1.16)
                    }
                    (true, false) => 1.02,
                    (false, true) => 1.01,
                    (false, false) => 1.08,
                };
                emit.min(self.delivered_rate * gain) as u64
            } else if measured == 0 || measured >= self.mtu * 1000 {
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
        crate::net::egress::arm(
            self.socket_rate,
            bytes >= self.mtu / 2,
            self.socket_rate != 0 && self.long_gateway_path(),
            // Once a full record can arrive within an ACK interval,
            // a synchronous kernel send can stall the next record.
            cfg!(target_os = "linux")
                && self.min_rtt <= crate::path::VERY_SHORT_RTT
                && self.mean < crate::net::ACK_DELAY
                && self.delivered_rate * crate::net::ACK_DELAY.as_secs_f64()
                    >= crate::wire::BLOCK as f64,
        );
        // A quiet stream may retain a full window from a much faster
        // uplink. Revalidate it when resuming beside real-time traffic
        // on the same authenticated route, including the first upload.
        if bytes >= self.mtu / 2
            && self.min_rtt > crate::path::MEASURE_INTERVAL
            && self.min_rtt != Duration::MAX
            && self
                .feedback
                .get()
                .is_some_and(|f| f.queue_packets != 0 && f.pending.load(Relaxed) >= 8192)
            && !self.datagrams.load(Relaxed)
        {
            let idle = 3 * self.min_rtt;
            if now.saturating_duration_since(self.last_upload) >= idle {
                let busy = self.service.get().is_some_and(|s| {
                    s.realtime
                        .lock()
                        .is_some_and(|at| now.saturating_duration_since(at) <= idle)
                });
                // The first upload may have no usable packet train.
                // A concurrent slow download still needs prompt ACKs.
                let sharing = self.feedback.get().is_some_and(|f| {
                    f.downloading.load(Relaxed)
                        && (1..SHARED_QUEUE_RATE as u64).contains(&f.download_rate.load(Relaxed))
                });
                self.resume_window = (busy
                    || (self.startup && (sharing || self.narrow_opening(now))))
                .then_some(crate::wire::BLOCK as u64);
            }
            self.last_upload = now;
        }
        // Keep the normal initial window for the handshake and idle
        // traffic. Only an actual burst can spend this credit.
        if self.burst_packets >= 4
            || !self.startup
            || self.cwnd > 16 * self.mtu
            // A larger discovered MTU does not change the size or
            // cadence of application datagrams. Use half of QUIC's
            // minimum packet size for them, even on jumbo paths.
            || bytes < 600
            || self.base == Duration::MAX
        {
            return;
        }
        let Some(service) = self.service.get().cloned() else {
            return;
        };
        // MTU discovery can send several full-size probes while the
        // application is idle. Do not consume the first real burst on them.
        let datagram = self.datagrams.load(Relaxed);
        let pending = self.feedback.get().map(|q| q.pending.load(Relaxed));
        if !datagram && (bytes < self.mtu / 2 || pending.is_some_and(|n| n < 8192)) {
            return;
        }
        if now.saturating_duration_since(self.burst_start) > Duration::from_millis(16) {
            self.burst_packets = 0;
            self.burst_start = now;
        }
        // Quinn may report one whole UDP segmentation batch in one
        // callback. Count the full-sized datagrams in the batch rather
        // than waiting for four system calls on a fast sender.
        // On a long WebTransport path an initial batch can be split
        // across pacing intervals. A full packet and eight MTUs already
        // assigned to this stream path establish the same demand.
        if !datagram
            && bytes >= self.mtu
            && self.long_gateway_path()
            && pending.is_some_and(|n| n >= 8 * self.mtu)
        {
            self.burst_packets = 4;
        } else {
            self.burst_packets = (self.burst_packets + (bytes / self.mtu).clamp(1, 4) as u8).min(4);
        }
        // A download can spend many rounds acknowledging control traffic
        // without filling the loss sampler. Account for that interval at
        // the start of the first real upload. A full packet loss or fresh
        // congestion still precludes a probe, as does a noisy sample.
        let small_loss = self.loss_missing != 0
            && self.loss_missing < self.mtu / 2
            && self.loss_observed >= 8 * self.mtu;
        if self.burst_packets == 4
            && !datagram
            && self.min_rtt > crate::path::MEASURE_INTERVAL
            && self.long_gateway_path()
            && self.discovery == Discovery::Initial
            && self.lost == 0
            && small_loss
        {
            self.finish_loss_sample();
        }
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
            let target = if self.loss_missing == 0 && !small_loss {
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
            // The opening ACK can still dominate the variation estimate.
            // Keep the smaller probe available to an on-time datagram
            // burst. Only reliable streams may use a second ACK interval.
            let allowance = if datagram {
                crate::net::ACK_DELAY
            } else {
                2 * crate::net::ACK_DELAY
            };
            let delayed = self.variation < self.base / 4 && self.latest <= self.base + allowance;
            if (quiet || delayed) && credit.is_none() {
                let rate = if datagram {
                    let span = now
                        .saturating_duration_since(self.burst_start)
                        .max(Duration::from_micros(100));
                    // Bound demand by the observed send size. A batch
                    // can represent more than one UDP packet.
                    (4. * bytes.min(self.mtu) as f64 / span.as_secs_f64()).min(1_600_000.)
                } else if pending.is_some() {
                    // Only a backlogged authenticated stream can use this
                    // cold probe. The first packets still leave at the
                    // ordinary initial window. Wait for ACKs for more.
                    // Limit the initial flight if the handshake shows
                    // substantial serialization or ACK delay.
                    let spread = self.base.saturating_sub(self.min_rtt);
                    // A late control ACK alone says little about the path.
                    // When both the recent floor and the latest sample
                    // stay above the minimum, keep the smaller first flight.
                    let prompt = !self.medium_upload()
                        || self.latest.min(self.base) <= self.min_rtt + self.min_rtt / 10;
                    let cold = initial_rate(
                        self.mtu,
                        spread,
                        quiet && prompt && self.long_gateway_path(),
                    );
                    if (self.medium_train(now) || self.narrow_opening(now))
                        && self.train.rate < SHARED_QUEUE_RATE
                    {
                        cold.min(
                            self.train.rate * self.min_rtt.as_secs_f64() / self.base.as_secs_f64(),
                        )
                    } else {
                        cold
                    }
                } else {
                    0.
                };
                let allowance = (rate * self.base.as_secs_f64()) as u64;
                // Isolated losses from sparse control traffic are not
                // evidence for a large probe. Permit at most one extra
                // initial window until the first data ACKs arrive.
                let packets = if quiet && self.loss_missing == 0 && !small_loss {
                    96
                } else if datagram
                    && self.min_rtt > crate::path::MEASURE_INTERVAL
                    && self.min_rtt != Duration::MAX
                    && self.latest <= self.base + Duration::from_millis(2)
                    && self
                        .feedback
                        .get()
                        .is_some_and(|f| f.ordered_payload.is_some())
                {
                    // A full round on the ordered lane can be waiting on
                    // a single missing stripe. If the admission jitter has
                    // cleared, allow at most twice the delayed opening.
                    32
                } else {
                    16
                };
                self.probe_bytes = allowance.min(packets * self.mtu).saturating_sub(self.cwnd);
                if self.probe_bytes > 0
                    && self.medium_upload()
                    && !service.claim_opening(now, self.base)
                {
                    self.probe_bytes = 0;
                }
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
        if let Some(limit) = self.resume_window
            && self.batch > 0
        {
            // Grow only on fresh, timely ACKs. If the smoothed history
            // confirms the delay, drain in proportion to the excess.
            // This limit never grants additional congestion credit.
            let timely = self.base + crate::net::ACK_DELAY;
            let block = crate::wire::BLOCK as u64;
            if self.ack_min <= timely {
                let mut next = limit.saturating_add(self.batch);
                if self.startup && self.narrow_opening(now) {
                    let pipe = (self.train.rate * self.min_rtt.as_secs_f64()) as u64;
                    next = next.min(pipe.max(limit.saturating_add(self.batch / 32)));
                }
                self.resume_window = (self.startup || next <= self.cwnd + block).then_some(next);
            } else if self.latest > timely {
                let extra = (self.latest - timely).as_secs_f64();
                let drain = self.batch as f64 * (extra / self.base.as_secs_f64()).min(0.5);
                self.resume_window = Some(limit.saturating_sub(drain as u64).max(block));
            }
        }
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
        let Some(f) = self.feedback.get().filter(|f| f.queue_packets > 0) else {
            return self.cwnd;
        };
        let mut window = self.cwnd.min(self.resume_window.unwrap_or(u64::MAX));
        // Leave room for a paced stripe. A faster delivered flight
        // invalidates the estimate before its time limit.
        if let Some((_, cap)) = self.calibrated_flight() {
            window = window.min(cap);
        }
        // A wire flight includes the propagation pipe and the burst the
        // receiver must process. Reserve at least a quarter of its queue
        // for ACKs and retransmissions. Two senders can refill it in one
        // turn on very short routes, or within one ACK interval during a
        // download. Leave a larger burst for submillisecond duplex paths.
        let downloading = f.downloading.load(Relaxed);
        let divisor = if self.min_rtt < crate::path::SUB_MS_RTT && downloading {
            6
        } else if self.min_rtt <= crate::path::VERY_SHORT_RTT
            || (downloading && self.min_rtt <= crate::net::ACK_DELAY)
        {
            8
        } else {
            4
        };
        let burst = (u64::from(f.queue_packets) * 3 / divisor).max(4) * self.mtu;
        if window <= burst || self.min_rtt == Duration::MAX {
            return window;
        }
        let pipe = (self.delivered_rate * self.delivery_floor().as_secs_f64() * 1.25) as u64;
        let limit = burst.saturating_add(pipe);
        if let Some(&(until, opening)) = f.opening.get()
            && self.last_ack < until
        {
            return window.min(limit).min(opening.max(burst));
        }
        // A full round's delivery estimate lags the ACK clock during
        // startup. On a clean, paced upload the old estimate can cap
        // the next flight long before it reaches the receiver's queue.
        if self.startup
            && self.min_rtt > crate::net::ACK_DELAY
            && self.lost == 0
            && self.loss_fraction < 0.01
        {
            return window;
        }
        window.min(limit)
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
    fn a_busy_upload_needs_a_second_flight_to_lower_its_baseline() {
        let now = Instant::now();
        let mut w = Window::new(now, 1400);
        assert!(
            w.feedback
                .set(Feedback {
                    queue_packets: 256,
                    ..Feedback::default()
                })
                .is_ok()
        );
        let base = Duration::from_millis(31);
        let short = Duration::from_millis(24);
        w.min_rtt = base;
        w.observe_delay(now, base);
        w.mean = base + Duration::from_millis(1);
        w.observe_flight(true);
        // Multiple packets from the same poll cannot confirm one another.
        w.min_rtt = short;
        for _ in 0..8 {
            w.observe_delay(now + base, short);
        }
        assert_eq!(w.latest, short);
        assert_eq!(w.base, base);
        // A genuinely shorter route is usable after a full new round.
        w.mean = short;
        w.observe_flight(true);
        w.observe_delay(now + base * 2, short);
        assert_eq!(w.base, short);
    }

    #[test]
    fn a_solo_upload_can_catch_up_to_a_recent_train_but_not_fill_a_queue() {
        let now = Instant::now();
        let mut w = Window::new(now, 1400);
        let base = Duration::from_millis(30);
        w.min_rtt = base;
        w.base = base;
        w.latest = base;
        w.cwnd = 64_000;
        w.acked = w.cwnd;
        w.peak = w.cwnd;
        w.startup = false;
        w.train.observations = 4;
        w.train.rate = 8_000_000.;
        w.train.sampled = now;
        w.delivered_rate = 2_000_000.;
        let pending = Arc::new(AtomicU64::new(w.cwnd * 2));
        assert!(
            w.feedback
                .set(Feedback {
                    queue_packets: 256,
                    pending: pending.clone(),
                    ..Feedback::default()
                })
                .is_ok()
        );
        let run = |mut x: Window, delay: u64, loss: u64| {
            x.mean = base + Duration::from_millis(delay);
            x.round_min = x.mean;
            x.lost = loss;
            x.finish_round(now + base);
            x.cwnd
        };
        let bound = w.cwnd * 3 / 2;
        assert_eq!(run(w.clone(), 0, 0), bound);
        assert!(run(w.clone(), 4, 0) < bound);
        assert!(run(w.clone(), 0, w.mtu) < bound);
        let mut aged = w.clone();
        aged.train.sampled = now - crate::path::startup::RATE_TTL;
        assert!(run(aged, 0, 0) < bound);
        pending.store(0, Relaxed);
        assert!(run(w, 0, 0) < bound);
    }

    #[test]
    fn a_persistent_cut_can_refill_the_initial_window_on_fresh_bulk_acks() {
        let now = Instant::now();
        let base = Duration::from_millis(108);
        for queue_packets in [0, 256] {
            let mut w = Window::new(now, 1400);
            w.base = base;
            w.min_rtt = base;
            w.latest = base + Duration::from_millis(27);
            w.on_congestion_event(now, now, true, 64_000);
            let pending = Arc::new(AtomicU64::new(64 << 10));
            assert!(
                w.feedback
                    .set(Feedback {
                        queue_packets,
                        pending: pending.clone(),
                        ..Feedback::default()
                    })
                    .is_ok()
            );
            let sample = |mut x: Window, extra| {
                x.ack_min = base + Duration::from_millis(extra);
                x.batch = 3 * x.mtu;
                x.startup_ack(now + 2 * base, 2 * x.mtu);
                x.cwnd
            };
            let full = w.cwnd + 3 * w.mtu;
            assert_eq!(sample(w.clone(), 12), full);
            assert!(sample(w.clone(), 24) < full);
            let mut partial = w.clone();
            partial.cwnd = partial.initial_window() - partial.mtu;
            assert_eq!(sample(partial, 12), w.initial_window());
            let mut stale = w.clone();
            stale.last_cut = now + base;
            assert!(sample(stale, 12) < full);
            let mut lossy = w.clone();
            lossy.lost = w.mtu;
            assert!(sample(lossy, 12) < full);
            pending.store(0, Relaxed);
            assert!(sample(w, 12) < full);
        }
    }

    #[test]
    fn a_recovered_flight_grows_on_new_data_while_the_mean_is_still_elevated() {
        let now = Instant::now();
        let base = Duration::from_millis(55);
        let mut w = Window::new(now, 1400);
        w.base = base;
        w.min_rtt = base;
        w.latest = base + Duration::from_millis(5);
        w.on_congestion_event(now, now, true, 64_000);
        let pending = Arc::new(AtomicU64::new(64 << 10));
        assert!(
            w.feedback
                .set(Feedback {
                    pending: pending.clone(),
                    ..Feedback::default()
                })
                .is_ok()
        );
        w.ack_min = base + Duration::from_millis(7);
        w.batch = 6 * w.mtu;
        w.startup_ack(now + 2 * base, 0);
        assert_eq!(w.cwnd, w.initial_window());
        w.standing = Duration::from_millis(3);
        w.ack_min = base + Duration::from_millis(3);
        w.batch = 3 * w.mtu;
        let next = |mut x: Window| {
            x.startup_ack(now + 3 * base, 7 * x.mtu);
            x.cwnd
        };
        let full = w.cwnd + w.batch;
        assert_eq!(next(w.clone()), full);
        let mut queued = w.clone();
        queued.standing = Duration::from_millis(8);
        assert!(next(queued) < full);
        let mut lost = w.clone();
        lost.lost = w.mtu;
        assert!(next(lost) < full);
        pending.store(0, Relaxed);
        assert!(next(w) < full);
    }

    #[test]
    fn a_drained_long_upload_needs_current_service_at_both_ends() {
        let now = Instant::now();
        let base = Duration::from_millis(102);
        let mut w = Window::new(now, 1400);
        w.base = base;
        w.min_rtt = base;
        w.latest = base;
        w.cwnd = 256_000;
        w.acked = w.cwnd;
        w.peak = w.cwnd;
        w.startup = false;
        w.clear_rounds = 1;
        w.delivered_rate = 2_450_000.;
        w.train.observations = 4;
        w.train.rate = 12_000_000.;
        let receiver = Arc::new(AtomicU64::new(2_300_000));
        assert!(
            w.feedback
                .set(Feedback {
                    queue_packets: 256,
                    pending: Arc::new(AtomicU64::new(2 * w.cwnd)),
                    receiver: receiver.clone(),
                    ..Feedback::default()
                })
                .is_ok()
        );
        let run = |mut x: Window, extra| {
            x.mean = base + Duration::from_millis(extra);
            x.round_min = x.mean;
            x.finish_round(now + base);
            x.startup && x.discovery == Discovery::Retested
        };
        assert!(run(w.clone(), 0));
        let mut retested = w.clone();
        retested.discovery = Discovery::Retested;
        assert!(!run(retested, 0));
        assert!(!run(w.clone(), 5));
        let mut stale = w.clone();
        stale.train.sampled = now - crate::path::startup::RATE_TTL;
        assert!(!run(stale, 0));
        let mut tight = w.clone();
        tight.train.observations = 0;
        tight.train.sent = now;
        tight.train.last = now + base;
        tight.train.delivered = 12 * w.mtu;
        tight.train.hints = [10_000_000.; 2];
        assert!(run(tight.clone(), 0));
        tight.train.hints[1] = 1_800_000.;
        assert!(!run(tight, 0));
        let mut limited = w.clone();
        limited.train.rate = 2_500_000.;
        assert!(!run(limited, 0));
        let mut loss = w.clone();
        loss.lost = w.mtu;
        assert!(!run(loss, 0));
        receiver.store(900_000, Relaxed);
        assert!(!run(w, 0));
    }

    #[test]
    fn cold_gateway_uploads_share_only_the_extra_first_flight() {
        let now = Instant::now();
        let mut first = Window::new(now, 1250);
        first.base = Duration::from_millis(31);
        first.min_rtt = first.base;
        first.latest = first.base;
        assert!(first.service.set(Arc::default()).is_ok());
        assert!(
            first
                .feedback
                .set(Feedback {
                    queue_packets: 256,
                    pending: Arc::new(AtomicU64::new(65536)),
                    ..Default::default()
                })
                .is_ok()
        );
        let mut sibling = first.clone();
        let mut later = first.clone();
        let mut separate = first.clone();
        let mut queued = first.clone();
        queued.service = Default::default();
        assert!(queued.service.set(Arc::default()).is_ok());
        queued.min_rtt = Duration::from_millis(26);
        queued.on_sent(now, 1250, 1);
        assert_eq!(queued.cwnd, 26_350); // 850,000 bytes/s for 31 ms
        separate.service = Default::default();
        assert!(separate.service.set(Arc::default()).is_ok());
        first.on_sent(now, 1250, 1);
        assert!(first.probe_bytes > 0);
        sibling.on_sent(now + first.base / 2, 1250, 1);
        assert_eq!(sibling.probe_bytes, 0);
        assert_eq!(sibling.cwnd, sibling.initial_window());
        separate.on_sent(now, 1250, 1);
        assert_eq!(separate.probe_bytes, first.probe_bytes);
        later.on_sent(now + first.base, 1250, 1);
        assert_eq!(later.probe_bytes, first.probe_bytes);
    }

    #[test]
    fn a_short_delay_spike_cannot_raise_the_route_floor() {
        let now = Instant::now();
        let mut low = RttLow::new(now);
        let previous = Duration::from_millis(100);
        let current = Duration::from_millis(160);
        let epoch = RttLow::long_period(previous);
        assert_eq!(low.observe(now, previous, epoch), previous);
        assert_eq!(low.observe(now + epoch, current, epoch), previous);
        assert_eq!(low.observe(now + epoch * 2, current, epoch), current);
        assert_eq!(low.observe(now + epoch * 2, previous, epoch), previous);
        // An idle connection must not retain a sample from before the pause.
        assert_eq!(low.observe(now + epoch * 5, current, epoch), current);
    }

    #[test]
    fn simultaneous_cold_uploads_share_only_the_large_window_jump() {
        let t = Instant::now();
        let base = Duration::from_millis(96);
        let now = t + base;
        let mut w = Window::new(t, 1400);
        w.base = base;
        w.min_rtt = base;
        w.latest = base;
        w.ack_min = base;
        w.cwnd = 96 * w.mtu;
        w.probe_bytes = w.cwnd - 10 * w.mtu;
        w.probe_acked = 16 * w.mtu;
        w.burst_packets = 4;
        w.batch = 8 * w.mtu;
        w.train.sent = t;
        w.train.last = now;
        w.train.delivered = w.batch;
        w.train.hints = [24e6; 2];
        w.train.observations = 1;
        w.train.rate = 24e6;
        w.train.sampled = now;
        let f = Feedback {
            queue_packets: 256,
            ..Feedback::default()
        };
        f.download_rate.store(10_000_000, Relaxed);
        f.pending.store(w.cwnd, Relaxed);
        assert!(w.feedback.set(f).is_ok());
        let grow = |siblings, receipt| {
            let mut probe = w.clone();
            let f = probe.feedback.get().unwrap();
            f.other_openings.store(siblings, Relaxed);
            f.receiver.store(receipt, Relaxed);
            probe.startup_ack(now, w.cwnd);
            probe.cwnd
        };
        let alone = grow(0, 0);
        assert!(alone > 4 * w.cwnd);
        assert_eq!(grow(3, 0), 2 * w.cwnd + (alone - 2 * w.cwnd) / 4);
        assert_eq!(grow(3, 4_000_000), alone);
        w.feedback.get().unwrap().download_rate.store(0, Relaxed);
        assert_eq!(grow(3, 0), grow(0, 0));
    }

    #[test]
    fn a_shared_startup_must_deliver_the_last_increase_before_doubling_again() {
        let now = Instant::now();
        let next = |other: u64, delay_ms, window| {
            let mut w = Window::new(now, 1400);
            w.min_rtt = Duration::from_millis(100);
            w.base = w.min_rtt;
            w.latest = w.base + Duration::from_millis(delay_ms);
            w.ack_min = w.latest;
            w.cwnd = window;
            w.delivered_rate = 5_000_000.;
            w.batch = 28_000;
            let f = Feedback {
                queue_packets: 256,
                ..Feedback::default()
            };
            f.receiver.store(4_500_000, Relaxed);
            f.other_uploads.store(other, Relaxed);
            assert!(w.feedback.set(f).is_ok());
            w.startup_ack(now + w.base, w.cwnd);
            w.cwnd
        };
        assert_eq!(next(15_000_000, 0, 900_000), 907_000);
        assert_eq!(next(0, 1, 700_000), 728_000);
        assert_eq!(next(15_000_000, 0, 700_000), 728_000);
        assert_eq!(next(15_000_000, 1, 700_000), 701_750);
    }

    #[test]
    fn a_full_single_upload_must_pay_for_the_next_probe() {
        let now = Instant::now();
        let mut w = Window::new(now, 1400);
        w.min_rtt = Duration::from_millis(100);
        w.mean = w.min_rtt + Duration::from_millis(2);
        w.latest = w.mean;
        w.cwnd = 2_000_000;
        w.train.rate = 19_000_000.;
        w.train.observations = 3;
        let f = Feedback {
            queue_packets: 256,
            ..Feedback::default()
        };
        f.receiver.store(20_000_000, Relaxed);
        assert!(w.feedback.set(f).is_ok());
        let probe = |w: &Window| w.upload_probe_step(now, 20_000_000., 0.006);
        assert_eq!(probe(&w), Some(80_000.));
        w.cwnd /= 2;
        assert_eq!(probe(&w), None);
        w.cwnd *= 2;
        w.train.rate *= 2.;
        assert_eq!(probe(&w), None);
        w.train.rate /= 2.;
        w.train.observations = 0;
        assert_eq!(probe(&w), None);
    }

    #[test]
    fn a_shared_upload_cannot_rediscover_its_siblings_bandwidth() {
        let now = Instant::now();
        let mut w = Window::new(now, 1400);
        w.min_rtt = Duration::from_millis(100);
        w.base = w.min_rtt;
        w.mean = w.base;
        w.round_min = w.base;
        w.startup = false;
        w.clear_rounds = 2;
        w.cwnd = 512_000;
        w.acked = w.cwnd;
        w.delivered_rate = 5_000_000.;
        w.train.rate = 20_000_000.;
        w.train.observations = 3;
        let f = Feedback {
            queue_packets: 256,
            ..Feedback::default()
        };
        f.pending.store(w.cwnd, Relaxed);
        f.receiver.store(5_000_000, Relaxed);
        f.other_uploads.store(15_000_000, Relaxed);
        assert!(w.feedback.set(f).is_ok());
        let next = |w: &Window| w.upload_probe_step(now, 5_000_000., 0.006);
        assert_eq!(next(&w), Some(30_000.));
        w.mean += Duration::from_millis(7);
        w.latest = w.mean;
        assert_eq!(next(&w), Some(w.mtu as f64));
        w.latest = w.base;
        assert_eq!(next(&w), Some(30_000.));
        w.mean = w.base;
        w.train.observations = 0;
        assert_eq!(next(&w), None);
        w.loss_fraction = 0.03;
        assert_eq!(next(&w), Some(30_000.));
        w.loss_fraction = 0.;
        w.train.observations = 3;
        w.recheck_startup(now, true);
        assert!(!w.startup && w.discovery == Discovery::Initial);
        w.feedback.get().unwrap().other_uploads.store(0, Relaxed);
        assert_eq!(next(&w), None);
        w.recheck_startup(now, true);
        assert!(w.startup);
    }

    #[test]
    fn a_paced_upload_needs_two_clear_rounds_and_both_delivery_clocks() {
        let mut w = Window::new(Instant::now(), 1400);
        w.min_rtt = Duration::from_millis(98);
        w.base = Duration::from_millis(99);
        w.mean = Duration::from_millis(102);
        w.round_min = w.base;
        w.cwnd = 1_100_000;
        w.acked = w.cwnd;
        let f = w.feedback.get_or_init(|| Feedback {
            queue_packets: 256,
            pending: Arc::new(AtomicU64::new(w.cwnd)),
            receiver: Arc::new(AtomicU64::new(10_000_000)),
            ..Default::default()
        });
        let next = |w: &Window, rate| w.delivery_window(1_050_000., rate, rate, 0.0015, 0.006);
        let ordinary = (w.cwnd + w.mtu) as f64;
        w.clear_rounds = 1;
        assert_eq!(next(&w, 10_000_000.), ordinary);
        w.clear_rounds = 2;
        assert!(next(&w, 10_000_000.) > ordinary);
        assert!(next(&w, 8_000_000.) > ordinary);
        assert_eq!(next(&w, 7_000_000.), ordinary);
        w.acked = w.cwnd * 2 / 3;
        assert_eq!(next(&w, 10_000_000.), ordinary);
        w.acked = w.cwnd;
        w.round_min += Duration::from_millis(3);
        assert_eq!(next(&w, 10_000_000.), ordinary);
        w.round_min = w.base;
        f.receiver.store(6_000_000, Relaxed);
        assert_eq!(next(&w, 10_000_000.), ordinary);
    }

    #[test]
    fn busy_duplex_can_probe_only_with_confirmed_upload_service() {
        let mut w = Window::new(Instant::now(), 1400);
        w.base = Duration::from_millis(110);
        w.min_rtt = w.base;
        w.mean = Duration::from_millis(116);
        w.cwnd = 1_280_000;
        w.acked = w.cwnd;
        w.clear_rounds = 1;
        let receiver = Arc::new(AtomicU64::new(10_800_000));
        let pending = Arc::new(AtomicU64::new(w.cwnd));
        assert!(
            w.feedback
                .set(Feedback {
                    queue_packets: 256,
                    downloading: Arc::new(AtomicBool::new(true)),
                    receiver: receiver.clone(),
                    pending: pending.clone(),
                    ..Default::default()
                })
                .is_ok()
        );
        // A full flight of application receipts confirms the uplink
        // while ACKs are waiting behind a simultaneous download.
        let next =
            |w: &Window| w.delivery_window(1_200_000., 10_800_000., 10_800_000., 0.003, 0.006);
        let ordinary = (w.cwnd + w.mtu) as f64;
        assert!(next(&w) > ordinary && next(&w) <= w.cwnd as f64 * 13. / 12.);
        pending.store(0, Relaxed);
        assert_eq!(next(&w), ordinary);
        pending.store(w.cwnd, Relaxed);
        receiver.store(6_000_000, Relaxed);
        assert_eq!(next(&w), ordinary);
        receiver.store(10_800_000, Relaxed);
        w.lost = w.mtu;
        assert_eq!(next(&w), w.cwnd as f64);
        w.lost = 0;
        w.mean += Duration::from_millis(4);
        assert_eq!(next(&w), ordinary);

        w.base = Duration::from_millis(30);
        w.min_rtt = w.base;
        w.mean = Duration::from_millis(33);
        w.cwnd = 350_000;
        w.acked = w.cwnd;
        let medium =
            |w: &Window| w.delivery_window(327_000., 10_800_000., 10_800_000., 0.001, 0.003);
        assert!(medium(&w) > (w.cwnd + w.mtu) as f64);
        receiver.store(0, Relaxed);
        assert_eq!(medium(&w), (w.cwnd + w.mtu) as f64);
    }

    #[test]
    fn duplex_overhang_requires_both_ends_to_report_a_short_flight() {
        let now = Instant::now();
        let run = |receiver, busy| {
            let mut w = Window::new(now, 1400);
            w.startup = false;
            w.min_rtt = Duration::from_millis(110);
            w.base = w.min_rtt;
            w.mean = Duration::from_millis(129);
            w.round_min = w.base;
            w.cwnd = 1_280_000;
            w.acked = 1_100_000;
            w.delivered_rate = 9_000_000.;
            assert!(
                w.feedback
                    .set(Feedback {
                        queue_packets: 256,
                        downloading: Arc::new(AtomicBool::new(busy)),
                        receiver: Arc::new(AtomicU64::new(receiver)),
                        ..Feedback::default()
                    })
                    .is_ok()
            );
            w.finish_round(now + w.mean);
            w.cwnd
        };
        // ACK compression leaves a clean minimum even as the mean rises.
        assert_eq!(run(8_500_000, true), 1_152_000);
        assert!(run(11_500_000, true) > 1_152_000);
        assert!(run(8_500_000, false) > 1_152_000);
    }

    #[test]
    fn a_loaded_duplex_flight_stops_startup_only_with_delivery_at_both_ends() {
        let now = Instant::now();
        let run = |peer| {
            let mut w = Window::new(now, 1400);
            w.base = Duration::from_millis(66);
            w.min_rtt = w.base;
            w.mean = w.base + Duration::from_millis(4);
            w.round_min = w.base;
            w.cwnd = 158_000;
            w.acked = 144_000;
            w.delivered_rate = 2_160_000.;
            w.train.rate = 2_190_000.;
            w.train.observations = 6;
            let pace = Arc::new(AtomicU64::new(0));
            assert!(
                w.feedback
                    .set(Feedback {
                        queue_packets: 256,
                        downloading: Arc::new(AtomicBool::new(true)),
                        receiver: Arc::new(AtomicU64::new(peer)),
                        pace: pace.clone(),
                        ..Feedback::default()
                    })
                    .is_ok()
            );
            w.finish_round(now + w.mean);
            (w.startup, w.cwnd, pace.load(Relaxed))
        };
        let (startup, window, rate) = run(2_100_000);
        assert!(!startup);
        assert!((140_000..158_000).contains(&window));
        assert!((2_100_000..2_400_000).contains(&rate));
        let (startup, _, rate) = run(0);
        assert!(startup);
        assert_eq!(rate, 0);
    }

    #[test]
    fn paced_duplex_limits_upload_growth_only_near_measured_capacity() {
        let now = Instant::now();
        let run = |train, clock| {
            let mut w = Window::new(now, 1400);
            w.startup = false;
            w.base = Duration::from_millis(110);
            w.min_rtt = w.base;
            w.mean = w.base;
            w.round_min = w.base;
            w.cwnd = 180_000;
            w.acked = w.cwnd;
            w.delivered_rate = 1_600_000.;
            w.train.rate = train;
            w.train.observations = 3;
            w.socket_rate = clock;
            assert!(
                w.feedback
                    .set(Feedback {
                        queue_packets: 256,
                        downloading: Arc::new(AtomicBool::new(true)),
                        ..Feedback::default()
                    })
                    .is_ok()
            );
            w.finish_round(now + w.mean);
            w.cwnd
        };
        let at_capacity = run(1_500_000., 1_600_000);
        assert!(at_capacity >= 180_000);
        assert!(at_capacity < run(2_400_000., 1_600_000));
        assert!(at_capacity < run(1_500_000., 0));
    }

    #[test]
    fn short_duplex_probes_use_real_upload_acks() {
        let now = Instant::now();
        let mut w = Window::new(now, 1400);
        w.min_rtt = Duration::from_millis(10);
        w.base = w.min_rtt;
        w.cwnd = 32 * w.mtu;
        let pending = Arc::new(AtomicU64::new(w.cwnd));
        let download_rate = Arc::new(AtomicU64::new(40_000_000));
        assert!(
            w.feedback
                .set(Feedback {
                    queue_packets: 256,
                    downloading: Arc::new(AtomicBool::new(true)),
                    download_rate: download_rate.clone(),
                    pending: pending.clone(),
                    ..Default::default()
                })
                .is_ok()
        );

        // A slow admission can keep the pacer below the initial window.
        // Replenish only what was acknowledged promptly.
        let opening = |raw, bytes, lost| {
            let mut trial = w.clone();
            trial.ack_min = Duration::from_millis(raw);
            trial.batch = bytes;
            trial.lost = lost;
            trial.startup_ack(now, 0);
            trial.cwnd
        };
        assert_eq!(opening(11, 2 * w.mtu, 0), w.cwnd + 2 * w.mtu);
        assert_eq!(opening(11, 100, 0), w.cwnd);
        assert_eq!(opening(20, 2 * w.mtu, 0), w.cwnd);
        assert_eq!(opening(11, 2 * w.mtu, 1), w.cwnd);
        assert_eq!(opening(11, 22 * w.mtu, 0), crate::wire::BLOCK as u64);

        // A full round with a higher mean can still drain completely.
        w.startup = false;
        w.acked = w.cwnd;
        w.mean = w.min_rtt + Duration::from_millis(5);
        w.train.observations = 3;
        w.train.rate = 4_000_000.;
        let after = |age, delay, lost| {
            let mut trial = w.clone();
            trial.round_min = w.min_rtt + Duration::from_millis(delay);
            trial.lost = lost;
            trial.finish_round(now + Duration::from_millis(age));
            trial.cwnd
        };
        assert_eq!(after(15, 0, 0), w.cwnd * 3 / 2);
        assert!(after(15, 5, 0) <= w.cwnd);
        assert!(after(15, 0, w.mtu) <= w.cwnd);
        assert!(after(500, 0, 0) <= w.cwnd);
        pending.store(0, Relaxed);
        assert!(after(15, 0, 0) <= w.cwnd);
        pending.store(w.cwnd, Relaxed);
        let mut narrow = w.clone();
        narrow.train.rate = 1_500_000.;
        assert!(!narrow.can_probe_short_duplex(now));
        // A recently clear ACK cannot justify repeated half-window jumps
        // once the existing flight covers the measured delivery rate.
        let mut full = w.clone();
        full.cwnd = 2 * crate::wire::BLOCK as u64;
        full.acked = full.cwnd;
        full.round_min = full.min_rtt;
        full.delivered_rate = 9_000_000.;
        pending.store(full.cwnd, Relaxed);
        let previous = full.cwnd;
        full.finish_round(now + Duration::from_millis(15));
        assert_eq!(full.cwnd, previous + full.mtu);
        pending.store(w.cwnd, Relaxed);
        download_rate.store(1_000_000, Relaxed);
        assert!(after(15, 0, 0) <= w.cwnd);
    }

    #[test]
    fn duplex_queue_can_preserve_credit_but_not_grow_it_or_hide_loss() {
        let now = Instant::now();
        let receiver = Arc::new(AtomicU64::new(0));
        let run = |base, acked, downloading, delay, lost, window| {
            let mut w = Window::new(now, 1400);
            w.startup = false;
            w.base = Duration::from_millis(base);
            w.min_rtt = w.base;
            w.mean = w.base + Duration::from_millis(delay);
            w.cwnd = window;
            w.acked = acked;
            w.lost = lost;
            w.delivered_rate = 60_000_000.;
            assert!(
                w.feedback
                    .set(Feedback {
                        queue_packets: 256,
                        downloading: Arc::new(AtomicBool::new(downloading)),
                        receiver: receiver.clone(),
                        ..Feedback::default()
                    })
                    .is_ok()
            );
            w.finish_round(now + w.mean);
            w.cwnd
        };
        // A busy download must not turn the allowance for a delayed
        // renewal into additional upstream growth on a short route.
        assert!(run(2, 150_000, true, 0, 0, 150_000) > 150_000);
        assert_eq!(run(2, 150_000, true, 1, 0, 150_000), 150_000);
        assert!(run(5, 150_000, true, 1, 0, 150_000) > 150_000);

        // One renewal can leave the ACKs almost 3 ms late on a 10 ms
        // route. Only preserve a demonstrated flight, with no loss.
        let short = |busy, delay, lost, window| run(10, 650_000, busy, delay, lost, window);
        assert_eq!(short(true, 3, 0, 750_000), 750_000);
        assert!(short(false, 3, 0, 750_000) < 750_000);
        assert!(short(true, 3, 1_400, 750_000) < 750_000);
        assert!(short(true, 4, 0, 750_000) < 750_000);
        assert!(short(true, 3, 0, 800_000) < 800_000);
        receiver.store(40_000_000, Relaxed);
        assert!(short(true, 3, 0, 750_000) < 750_000);
        receiver.store(100_000_000, Relaxed);
        assert!(short(true, 3, 0, 800_000) < 800_000);
        receiver.store(0, Relaxed);

        let after = |busy, delay, lost, window| run(30, 1_700_000, busy, delay, lost, window);
        assert_eq!(after(true, 7, 0, 2_000_000), 2_000_000);
        assert!(after(false, 7, 0, 2_000_000) < 2_000_000);
        assert!(after(true, 7, 1_400, 2_000_000) < 2_000_000);
        receiver.store(60_000_000, Relaxed);
        assert!(after(true, 7, 0, 2_000_000) < 2_000_000);
        receiver.store(0, Relaxed);

        // A larger queue must still drain. Stop repeated cuts at
        // one delivered flight, unless delay or loss keeps growing.
        let drained = after(true, 12, 0, 2_000_000);
        assert!((1_800_000..2_000_000).contains(&drained));
        assert_eq!(after(true, 12, 0, 1_800_000), 1_800_000);
        assert!(after(false, 12, 0, 1_800_000) < 1_800_000);
        assert!(after(true, 12, 1_400, 1_800_000) < 1_800_000);
        assert!(after(true, 15, 0, 1_800_000) < 1_800_000);
    }

    #[test]
    fn a_full_capped_flight_needs_to_drain_after_startup_loss() {
        let now = Instant::now();
        let mut w = Window::new(now, 1250);
        w.base = Duration::from_millis(80);
        w.min_rtt = w.base;
        w.cwnd = 900_000;
        w.delivered_rate = 3_000_000.;
        assert!(
            w.feedback
                .set(Feedback {
                    queue_packets: 256,
                    ..Feedback::default()
                })
                .is_ok()
        );
        assert_eq!(w.window(), w.cwnd);
        w.acked = 240_000;
        w.lost = 90_000;
        w.mean = Duration::from_millis(120);
        w.latest = w.mean;
        w.round_min = w.mean;
        w.peak = w.window();
        let limited = w.peak;
        assert!(limited * 4 < w.cwnd * 3);
        w.finish_round(now + w.base);
        assert!(!w.startup);
        assert!(w.cwnd < limited);
    }

    #[test]
    fn receiver_queue_bounds_bursts_but_not_bytes_in_transit() {
        let mut w = Window::new(Instant::now(), 1200);
        w.cwnd = 8 << 20;
        w.min_rtt = Duration::ZERO;
        assert_eq!(w.window(), w.cwnd);
        assert!(
            w.feedback
                .set(Feedback {
                    queue_packets: 256,
                    ..Feedback::default()
                })
                .is_ok()
        );
        assert_eq!(w.window(), 96 * w.mtu);
        let downloading = w.feedback.get().unwrap().downloading.clone();
        downloading.store(true, Relaxed);
        assert_eq!(w.window(), 128 * w.mtu);
        w.min_rtt = Duration::from_millis(2);
        assert_eq!(w.window(), 96 * w.mtu);
        w.min_rtt = crate::net::ACK_DELAY + Duration::from_micros(1);
        assert_eq!(w.window(), w.cwnd);
        w.startup = false;
        assert_eq!(w.window(), 192 * w.mtu);
        w.min_rtt = crate::net::ACK_DELAY;
        assert_eq!(w.window(), 96 * w.mtu);
        downloading.store(false, Relaxed);
        assert_eq!(w.window(), 192 * w.mtu);
        w.startup = true;
        w.min_rtt = Duration::from_millis(40);
        w.delivered_rate = 50_000_000.;
        // Let a new clean upload use ACK-clocked growth. The first
        // download and any loss still take priority over startup.
        assert_eq!(w.window(), w.cwnd);
        w.lost = w.mtu;
        assert_eq!(w.window(), 192 * w.mtu + 2_500_000);
        w.lost = 0;
        let until = w.last_ack + w.min_rtt * 5;
        w.feedback
            .get()
            .unwrap()
            .opening
            .set((until, 1_700_000))
            .unwrap();
        assert_eq!(w.window(), 1_700_000);
        w.last_ack = until;
        assert_eq!(w.window(), w.cwnd);
        w.startup = false;
        assert_eq!(w.window(), 192 * w.mtu + 2_500_000);
        w.cwnd = 4 * w.mtu;
        assert_eq!(w.window(), w.cwnd);
    }

    #[test]
    fn download_receipts_do_not_drain_the_next_webtransport_upload() {
        let start = Instant::now();
        let mut w = Window::new(start, 1452);
        w.startup = false;
        w.cwnd = 2 << 20;
        w.base = Duration::from_millis(30);
        w.min_rtt = w.base;
        w.delivered_rate = 60_000_000.;
        assert!(
            w.feedback
                .set(Feedback {
                    queue_packets: 256,
                    ..Feedback::default()
                })
                .is_ok()
        );
        for i in 1..=40 {
            w.acked = 4096;
            w.small_acked = w.acked;
            w.mean = w.base * 2;
            w.finish_round(start + w.base * i);
        }
        assert_eq!(w.window(), 2 << 20);
        w.acked = 4096;
        w.small_acked = w.acked;
        w.lost = w.mtu;
        w.mean = w.base;
        w.finish_round(start + w.base * 41);
        assert!(w.delivered_rate < 60_000_000.);
        w.clear_history();
        assert_eq!(w.window(), 192 * w.mtu);
    }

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
                    ..Feedback::default()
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
                    pending: pending.clone(),
                    ..Feedback::default()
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
                    pending: pending.clone(),
                    ..Feedback::default()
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
    fn a_gateway_train_can_only_limit_the_first_busy_flight() {
        let now = Instant::now();
        let mut w = Window::new(now, 1200);
        w.min_rtt = Duration::from_millis(100);
        w.base = w.min_rtt;
        w.cwnd = 144_000;
        assert!(
            w.feedback
                .set(Feedback {
                    queue_packets: 256,
                    ..Feedback::default()
                })
                .is_ok()
        );
        w.observe_dispersion(now, 2_000_000);
        assert_eq!(w.window(), w.cwnd);
        w.observe_dispersion(now, 500_000);
        assert_eq!(w.window(), 50_000 + 3 * w.mtu);
        w.cwnd = 24_000;
        assert_eq!(w.window(), w.cwnd);
        w.cwnd = 144_000;
        w.delivered_rate = 750_000.;
        assert_eq!(w.window(), w.cwnd);
        w.delivered_rate = 0.;
        w.train.observations = 2;
        w.train.rate = 500_000.;
        w.train.sampled = now + Duration::from_secs(3);
        assert!(!w.narrow_opening(w.train.sampled));
        w.last_upload = now + Duration::from_secs(4);
        assert!(w.narrow_opening(w.last_upload));
        assert_eq!(w.window(), w.cwnd);
        w.last_ack = w.last_upload;
        w.observe_dispersion(w.last_ack, 500_000);
        assert_eq!(w.window(), w.cwnd);
    }

    #[test]
    fn medium_upload_retires_the_initial_estimate_only_after_clear_busy_rounds() {
        let now = Instant::now();
        let mut w = Window::new(now, 1200);
        w.min_rtt = Duration::from_millis(36);
        w.base = w.min_rtt;
        w.previous_min = w.base;
        w.cwnd = 55_000;
        assert!(
            w.feedback
                .set(Feedback {
                    queue_packets: 256,
                    ..Feedback::default()
                })
                .is_ok()
        );
        w.feedback.get().unwrap().pending.store(1_000_000, Relaxed);
        w.observe_dispersion(now, 1_000_000);
        w.delivered_rate = 950_000.;
        w.peak = 39_600;
        w.last_ack = now + w.base;
        assert_eq!(w.window(), 39_600);
        for (clear, extra_ms, acked, released) in [
            (2, 1, 36_000, true),
            (1, 1, 36_000, false),
            (2, 3, 36_000, false),
            (2, 1, 18_000, false),
        ] {
            let mut probe = w.clone();
            probe.clear_rounds = clear;
            probe.acked = acked;
            probe.mean = w.base + Duration::from_millis(extra_ms);
            probe.latest = probe.mean;
            probe.round_min = probe.mean;
            probe.finish_round(w.last_ack);
            assert_eq!(probe.calibration_released, released);
            if extra_ms > 2 {
                assert!(!probe.startup);
            }
            probe.cwnd = 50_000;
            probe.delivered_rate = 1_000_000.;
            assert_eq!(probe.window(), if released { 50_000 } else { 39_600 });
            probe.last_ack = now + Duration::from_secs(4);
            assert_eq!(probe.window(), 50_000);
        }
    }

    #[test]
    fn only_a_recent_narrow_train_limits_an_idle_opening() {
        let begin = Instant::now();
        let base = Duration::from_millis(100);
        let block = crate::wire::BLOCK as u64;
        let mut w = Window::new(begin, 1200);
        w.base = base;
        w.min_rtt = base;
        w.latest = base;
        w.cwnd = 1 << 20;
        w.train.rate = 600_000.;
        w.train.observations = 1;
        assert!(
            w.feedback
                .set(Feedback {
                    queue_packets: 256,
                    pending: Arc::new(AtomicU64::new(block)),
                    ..Feedback::default()
                })
                .is_ok()
        );
        let mut stale = w.clone();
        let mut fast = w.clone();
        fast.train.rate = 2_000_000.;
        w.on_sent(begin + 5 * base, 1200, 1);
        assert_eq!(w.window(), block);
        stale.on_sent(begin + Duration::from_secs(2), 1200, 1);
        assert!(stale.window() > block);
        fast.on_sent(begin + 5 * base, 1200, 1);
        assert!(fast.window() > block);
    }

    #[test]
    fn a_call_shares_upload_restart_credit_only_while_active() {
        let begin = Instant::now();
        let base = Duration::from_millis(100);
        let now = begin + 4 * base;
        let block = crate::wire::BLOCK as u64;
        let mut w = Window::new(begin, 1200);
        w.base = base;
        w.min_rtt = base;
        w.latest = base;
        w.cwnd = 1 << 20;
        w.startup = false;
        let route = Arc::new(Service::default());
        *route.realtime.lock() = Some(now);
        assert!(w.service.set(route).is_ok());
        assert!(
            w.feedback
                .set(Feedback {
                    queue_packets: 256,
                    pending: Arc::new(AtomicU64::new(block)),
                    ..Feedback::default()
                })
                .is_ok()
        );

        w.on_sent(now, 1200, 1);
        assert_eq!(w.window(), block);
        w.batch = block / 4;
        w.ack_min = base;
        w.on_end_acks(now + base, block, false, None);
        assert_eq!(w.window(), block * 5 / 4);
        w.batch = block / 4;
        w.latest = 2 * base;
        w.ack_min = w.latest;
        w.on_end_acks(now + 2 * base, block, false, None);
        assert_eq!(w.window(), block * 9 / 8);
        w.on_sent(now + 4 * base, 1200, 2);
        assert!(w.window() > block * 2);
    }

    #[test]
    fn datagram_demand_is_independent_of_the_discovered_mtu() {
        let start = Instant::now();
        let base = Duration::from_millis(100);
        let send = |mtu| {
            let mut w = Window::new(start, 1200);
            w.on_mtu_update(mtu);
            w.base = base;
            w.latest = base;
            w.datagrams.store(true, Relaxed);
            assert!(w.service.set(Arc::default()).is_ok());
            for i in 0..4 {
                w.on_sent(start + base + Duration::from_millis(i * 4), 819, i);
            }
            assert!(w.probe_bytes > 0);
            w.window()
        };
        assert_eq!(send(1472), send(1710));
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
        let mut opening = new();
        opening.variation = base / 6;
        opening.datagrams.store(true, Relaxed);
        let mut late = opening.clone();
        late.latest += crate::net::ACK_DELAY + Duration::from_millis(1);
        send(&mut late, 1045);
        assert_eq!(late.probe_bytes, 0);
        send(&mut opening, 1045);
        assert!(opening.probe_bytes > 0 && opening.window() <= 16 * opening.mtu);
        let mut ordered = new();
        ordered.variation = base / 6;
        ordered.min_rtt = base;
        ordered.datagrams.store(true, Relaxed);
        assert!(
            ordered
                .feedback
                .set(Feedback {
                    ordered_payload: Some(Arc::default()),
                    ..Feedback::default()
                })
                .is_ok()
        );
        let mut queued = ordered.clone();
        queued.latest += Duration::from_millis(3);
        send(&mut ordered, 1045);
        send(&mut queued, 1045);
        assert_eq!(ordered.window(), 32 * ordered.mtu);
        assert_eq!(queued.window(), 16 * queued.mtu);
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
    fn a_sparse_gateway_ack_is_not_a_busy_route_sample() {
        let mut w = Window::new(Instant::now(), 1200);
        w.min_rtt = Duration::from_millis(100);
        w.base = w.min_rtt;
        w.latest = w.base;
        w.acked = w.mtu;
        w.peak = w.mtu;
        w.round_min = w.base + Duration::from_millis(25);
        assert!(
            w.feedback
                .set(Feedback {
                    queue_packets: 256,
                    ..Feedback::default()
                })
                .is_ok()
        );
        w.observe_flight(false);
        assert!(w.variation.is_zero());
        w.latest = w.base + 2 * crate::net::ACK_DELAY;
        w.observe_flight(false);
        assert_eq!(w.variation, Duration::from_millis(17));
    }

    #[test]
    fn control_ack_does_not_consume_the_first_webtransport_probe() {
        let start = Instant::now();
        let mut w = Window::new(start, 1200);
        w.base = Duration::from_millis(80);
        w.min_rtt = w.base - crate::net::ACK_DELAY;
        w.latest = w.base;
        w.train.hints = [10_000_000.; 2];
        w.burst_packets = 2;
        w.batch = 128;
        let now = start + w.base;
        assert!(w.service.set(Arc::default()).is_ok());
        assert!(
            w.feedback
                .set(Feedback {
                    queue_packets: 256,
                    ..Feedback::default()
                })
                .is_ok()
        );
        let initial = w.initial_window();
        w.startup_ack(now, initial);
        assert_eq!(w.last_probe, start);
        assert!(w.cwnd <= initial + 128);
        let pending = w.feedback.get().unwrap().pending.clone();
        pending.store(16 * w.mtu, Relaxed);
        w.on_sent(now, w.mtu, 1);
        assert_eq!(w.window(), 96 * w.mtu);
        w.on_sent(now + w.base, 4 * w.mtu, 2);
        assert_eq!(w.window(), 96 * w.mtu);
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
                    ..Feedback::default()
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
    fn a_long_download_accounts_for_control_loss_before_data_discovery() {
        let now = Instant::now();
        let mut w = Window::new(now, 1200);
        w.base = Duration::from_millis(100);
        w.latest = w.base;
        w.min_rtt = w.base;
        w.loss_observed = 20 * w.mtu;
        w.loss_missing = 240;
        assert!(w.service.set(Arc::default()).is_ok());
        assert!(
            w.feedback
                .set(Feedback {
                    queue_packets: 256,
                    pending: Arc::new(AtomicU64::new(32 << 10)),
                    ..Feedback::default()
                })
                .is_ok()
        );
        let mut fresh = w.clone();
        fresh.lost = 80;
        let mut full = w.clone();
        full.loss_missing = w.mtu;
        let mut short = w.clone();
        short.min_rtt = Duration::from_millis(12);
        let mut noisy = w.clone();
        noisy.loss_missing = 500;
        noisy.loss_observed = 8 * w.mtu;
        for mut other in [fresh, full, short, noisy] {
            other.on_sent(now, 4800, 1);
            assert_eq!(other.cwnd, other.initial_window());
        }
        w.on_sent(now, 4800, 1);
        assert!(w.cwnd > w.initial_window() && w.cwnd <= 16 * w.mtu);
        assert!(w.loss_fraction > 0.003 && w.loss_fraction < 0.004);
        assert_eq!(w.loss_missing, 0);
        assert_eq!(w.loss_observed, 0);
    }

    #[test]
    fn busy_gateway_upload_stays_paced_after_the_train_expires() {
        let train = Instant::now();
        let now = train + crate::path::startup::RATE_TTL;
        let mut w = Window::new(now, 1200);
        assert!(
            w.feedback
                .set(Feedback {
                    queue_packets: 64,
                    ..Feedback::default()
                })
                .is_ok()
        );
        w.startup = false;
        w.base = Duration::from_millis(90);
        w.min_rtt = w.base;
        w.mean = w.base;
        w.train.observations = 4;
        w.train.rate = 600_000.;
        w.train.sampled = train;
        w.cwnd = 60_000;
        w.acked = 54_000;
        let mut duplex = w.clone();
        let receiving = w.feedback.get().unwrap().downloading.clone();
        receiving.store(true, Relaxed);
        duplex.finish_round(now + w.base);
        assert_eq!(duplex.socket_rate, 612_000);
        let mut delayed = w.clone();
        delayed.mean += Duration::from_millis(15);
        delayed.round_min = delayed.mean;
        delayed.previous_min = delayed.mean;
        delayed.train.rate = 800_000.;
        let mut fresh = delayed.clone();
        fresh.train.sampled = now;
        delayed.finish_round(now + w.base);
        fresh.finish_round(now + w.base);
        assert_eq!(delayed.socket_rate, 552_000);
        assert_eq!(fresh.socket_rate, 600_000);

        let mut congested = w.clone();
        congested.train.rate = 800_000.;
        congested.train.sampled = now;
        congested.lost = congested.mtu;
        congested.finish_round(now + w.base);
        assert_eq!(congested.socket_rate, 552_000);

        receiving.store(false, Relaxed);
        w.finish_round(now + w.base);
        assert_eq!(w.socket_rate, 648_000);

        // A quiet round cannot renew the clock from stale measurements.
        w.acked = 6 * w.mtu;
        w.finish_round(now + w.base * 2);
        assert_eq!(w.socket_rate, 0);
    }

    #[test]
    fn a_clear_duplex_round_only_probes_with_a_backlog_and_current_feedback() {
        let now = Instant::now();
        for (backlog, fresh, gain) in [(false, true, 1.03), (true, false, 1.03), (true, true, 1.10)]
        {
            let mut w = Window::new(now, 1200);
            w.startup = false;
            w.base = Duration::from_millis(80);
            w.min_rtt = w.base;
            w.mean = w.base;
            w.round_min = w.base;
            w.previous_min = w.base;
            w.cwnd = 160_000;
            w.acked = w.cwnd;
            w.train.observations = 4;
            w.train.rate = 2_500_000.;
            if !fresh {
                w.train.sampled = now - crate::path::startup::RATE_TTL;
            }
            let feedback = Feedback {
                queue_packets: 256,
                downloading: Arc::new(AtomicBool::new(true)),
                receiver: Arc::new(AtomicU64::new(1_800_000)),
                ..Feedback::default()
            };
            if backlog {
                feedback.pending.store(w.cwnd, Relaxed);
            }
            assert!(w.feedback.set(feedback).is_ok());
            w.finish_round(now + w.base);
            let pace = w.feedback.get().unwrap().pace.load(Relaxed);
            assert_eq!(pace, (2_000_000. * gain) as u64);
            if fresh && backlog {
                assert!(w.cwnd >= 170_000);
            }
        }
    }

    #[test]
    fn duplex_retains_a_busy_narrow_flight_only_while_delivery_confirms_it() {
        let now = Instant::now();
        let mut w = Window::new(now, 1400);
        w.base = Duration::from_millis(60);
        w.min_rtt = w.base;
        w.mean = w.base + Duration::from_millis(9);
        w.previous_min = w.mean;
        w.round_min = w.mean;
        w.startup = false;
        w.cwnd = 120_000;
        w.acked = 96_000;
        w.delivered_rate = 2_000_000.;
        w.train.rate = 2_100_000.;
        w.train.observations = 4;
        let pending = Arc::new(AtomicU64::new(w.cwnd));
        let service = Arc::new(AtomicU64::new(1_900_000));
        assert!(
            w.feedback
                .set(Feedback {
                    queue_packets: 256,
                    downloading: Arc::new(AtomicBool::new(true)),
                    receiver: service.clone(),
                    pending: pending.clone(),
                    ..Feedback::default()
                })
                .is_ok()
        );
        let run = |mut flight: Window| {
            flight.finish_round(now + flight.mean);
            flight.cwnd
        };
        assert_eq!(run(w.clone()), w.cwnd);
        let mut lost = w.clone();
        lost.lost = w.mtu;
        assert!(run(lost) < w.cwnd);
        pending.store(0, Relaxed);
        assert!(run(w.clone()) < w.cwnd);
        pending.store(w.cwnd, Relaxed);
        service.store(800_000, Relaxed);
        assert!(run(w.clone()) < w.cwnd);
    }

    #[test]
    fn return_delay_needs_live_ordered_data_or_a_busy_short_download() {
        let now = Instant::now();
        for (packets, rtt_ms) in [(0, 6), (128, 6), (128, 12)] {
            let mut w = Window::new(now, 1400);
            w.min_rtt = Duration::from_millis(rtt_ms);
            w.cwnd = 20_000;
            w.acked = 5600;
            let offset = Arc::new(AtomicI64::new(-50_000));
            let feedback = Feedback {
                queue_packets: packets,
                ordered_payload: (packets == 0).then(Arc::default),
                return_offset_us: offset.clone(),
                ..Default::default()
            };
            let pending = feedback.pending.clone();
            let downloading = feedback.downloading.clone();
            let rate = feedback.download_rate.clone();
            assert!(w.feedback.set(feedback).is_ok());
            assert_eq!(w.return_allowance(now, 0.008, false), 0.);
            let sample = |w: &mut Window| {
                offset.store(-38_000, Relaxed);
                w.return_allowance(now + w.min_rtt, 0.008, false)
            };
            assert_eq!(sample(&mut w), 0.);
            pending.store(w.cwnd, Relaxed);
            if packets != 0 {
                assert_eq!(sample(&mut w), 0.);
                downloading.store(true, Relaxed);
                assert_eq!(sample(&mut w), 0.);
                rate.store(10_000_000, Relaxed);
            }
            assert_eq!(sample(&mut w), 0.007);
            assert_eq!(w.return_allowance(now + w.min_rtt, 0.008, false), 0.);
            w.lost = w.mtu;
            assert_eq!(sample(&mut w), 0.);
            w.lost = 0;
            offset.store(-38_000, Relaxed);
            assert_eq!(w.return_allowance(now + w.min_rtt, 0.021, false), 0.);
        }
    }

    #[test]
    fn only_fresh_return_samples_can_discount_a_busy_uplink_queue() {
        let now = Instant::now();
        let mut w = Window::new(now, 1400);
        w.startup = false;
        w.base = Duration::from_millis(80);
        w.min_rtt = w.base;
        w.mean = w.base + Duration::from_millis(10);
        w.cwnd = 80_000;
        w.acked = w.cwnd;
        let offset = Arc::new(AtomicI64::new(-50_000));
        let feedback = Feedback {
            queue_packets: 128,
            return_offset_us: offset.clone(),
            downloading: Arc::new(AtomicBool::new(true)),
            ..Default::default()
        };
        feedback.pending.store(140_000, Relaxed);
        feedback.receiver.store(880_000, Relaxed);
        assert!(w.feedback.set(feedback).is_ok());
        assert_eq!(w.return_allowance(now, 0.008, true), 0.);
        offset.store(-38_000, Relaxed);
        assert_eq!(w.return_allowance(now + w.base, 0.008, true), 0.006);
        // Receipts only cover one round. A deep queue or packet loss
        // still demands the full response.
        assert_eq!(w.return_allowance(now + w.base * 2, 0.008, true), 0.);
        offset.store(-38_000, Relaxed);
        assert_eq!(w.return_allowance(now + w.base * 3, 0.024, true), 0.);
        w.lost = w.mtu;
        offset.store(-38_000, Relaxed);
        assert_eq!(w.return_allowance(now + w.base * 4, 0.008, true), 0.);
        w.lost = 0;
        offset.store(-38_000, Relaxed);
        assert_eq!(
            w.return_allowance(now + Duration::from_secs(5), 0.008, true),
            0.
        );
        w.clear_history();
        assert!(w.return_floor.is_none());
    }

    #[test]
    fn a_busy_socket_needs_recent_service_to_remeasure_a_stale_train() {
        let now = Instant::now();
        let mut w = Window::new(now, 1400);
        w.startup = false;
        w.base = Duration::from_millis(80);
        w.min_rtt = w.base;
        w.mean = w.base;
        w.clear_rounds = 1;
        // Below the 48-packet flight that can already probe the window.
        w.cwnd = 64_000;
        w.acked = 60_000;
        w.socket_rate = 750_000;
        w.train.rate = 750_000.;
        w.train.observations = 5;
        let pending = Arc::new(AtomicU64::new(160_000));
        let receiver = Arc::new(AtomicU64::new(750_000));
        assert!(
            w.feedback
                .set(Feedback {
                    queue_packets: 128,
                    pending: pending.clone(),
                    receiver: receiver.clone(),
                    downloading: Arc::new(AtomicBool::new(true)),
                    ..Default::default()
                })
                .is_ok()
        );
        let run = |mut w: Window| {
            w.train.sampled = now - crate::path::startup::RATE_TTL;
            w.finish_round(now + w.base);
            w.socket_rate
        };
        assert_eq!(run(w.clone()), 0);
        let mut lost = w.clone();
        lost.lost = w.mtu;
        assert_ne!(run(lost), 0);
        pending.store(0, Relaxed);
        assert_ne!(run(w.clone()), 0);
        pending.store(160_000, Relaxed);
        receiver.store(450_000, Relaxed);
        assert_ne!(run(w), 0);
    }

    #[test]
    fn busy_duplex_upload_uses_both_delivery_clocks_before_releasing_timer() {
        let now = Instant::now();
        let mut w = Window::new(now, 1200);
        let delivered = Arc::new(AtomicU64::new(1_800_000));
        assert!(
            w.feedback
                .set(Feedback {
                    queue_packets: 256,
                    downloading: Arc::new(AtomicBool::new(true)),
                    receiver: delivered.clone(),
                    ..Feedback::default()
                })
                .is_ok()
        );
        w.startup = false;
        w.base = Duration::from_millis(80);
        w.min_rtt = w.base;
        w.mean = w.base + Duration::from_millis(8);
        w.previous_min = w.mean;
        w.round_min = w.mean;
        w.train.observations = 4;
        w.train.rate = 500_000.;
        w.acked = 160_000;
        w.cwnd = w.acked;
        let mut busy = w.clone();
        busy.finish_round(now + w.base);
        assert_eq!(busy.socket_rate, 0);
        let mut lost = w.clone();
        lost.lost = 2 * w.mtu;
        lost.finish_round(now + w.base);
        assert_ne!(lost.socket_rate, 0);
        delivered.store(500_000, Relaxed);
        let mut slow = w.clone();
        slow.finish_round(now + w.base);
        assert_eq!(slow.socket_rate, 500_000);

        w.mean = w.base;
        w.train.rate = 1_300_000.;
        w.clear_rounds = 3;
        w.cwnd = 88_000;
        w.acked = w.cwnd;
        w.finish_round(now + w.base);
        assert_eq!(w.socket_rate, 0);
    }

    #[test]
    fn a_drained_upload_needs_rising_delivery_to_outgrow_its_pacer() {
        let now = Instant::now();
        let mut w = Window::new(now, 1200);
        let feedback = Feedback {
            queue_packets: 64,
            ..Feedback::default()
        };
        feedback.pending.store(192_000, Relaxed);
        let downloading = feedback.downloading.clone();
        assert!(w.feedback.set(feedback).is_ok());
        w.startup = false;
        w.base = Duration::from_millis(100);
        w.min_rtt = w.base;
        w.mean = w.base + Duration::from_millis(1);
        w.round_min = w.base;
        w.clear_rounds = 1;
        w.cwnd = 96_000;
        w.acked = 84_000;
        w.train.observations = 4;
        w.train.rate = 650_000.;
        w.delivered_rate = 720_000.;
        // A full receiver sample after a duplex transfer still permits
        // a probe but must not mistake a released ACK batch for a
        // sustained rate increase.
        let mut measured = w.clone();
        measured.train.sampled = now;
        measured
            .feedback
            .get()
            .unwrap()
            .receiver
            .store(800_000, Relaxed);
        measured.finish_round(now + w.base);
        assert!(measured.cwnd > w.cwnd && measured.cwnd <= w.cwnd * 106 / 100);
        w.feedback.get().unwrap().receiver.store(0, Relaxed);
        let mut flat = w.clone();
        flat.delivered_rate = 840_000.;
        let mut duplex = w.clone();
        let end = now + w.base;
        w.finish_round(end);
        flat.finish_round(end);
        downloading.store(true, Relaxed);
        duplex.finish_round(end);
        assert!(w.cwnd > flat.cwnd && w.cwnd > duplex.cwnd);
        assert!(w.socket_rate > flat.socket_rate);
        assert!(duplex.socket_rate <= flat.socket_rate);
    }

    #[test]
    fn wire_clock_replaces_stream_pacing_and_expires_with_its_samples() {
        let now = Instant::now();
        let mut w = Window::new(now, 1200);
        let pace: Arc<AtomicU64> = Arc::default();
        assert!(
            w.feedback
                .set(Feedback {
                    pace: pace.clone(),
                    ..Feedback::default()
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
    fn webtransport_uplink_only_spaces_writes_with_a_fresh_slow_train() {
        let now = Instant::now();
        let mut w = Window::new(now, 1400);
        assert!(
            w.feedback
                .set(Feedback {
                    queue_packets: 256,
                    ..Feedback::default()
                })
                .is_ok()
        );
        w.startup = false;
        w.base = Duration::from_millis(50);
        w.min_rtt = w.base;
        w.mean = w.base + Duration::from_millis(5);
        w.round_min = w.base;
        w.cwnd = 50 * w.mtu;
        w.acked = w.cwnd;
        w.delivered_rate = 1_200_000.;
        w.train.rate = 1_100_000.;
        w.train.observations = 4;
        let mut fresh = w.clone();
        fresh.finish_round(now + w.mean);
        assert!(fresh.socket_rate > 0);
        assert_eq!(fresh.feedback.get().unwrap().pace.load(Relaxed), 0);

        let mut expired = w.clone();
        expired.finish_round(now + crate::path::startup::RATE_TTL);
        assert_eq!(expired.socket_rate, 0);
        let mut fast = w.clone();
        fast.train.rate = SHARED_QUEUE_RATE;
        fast.finish_round(now + w.mean);
        assert_eq!(fast.socket_rate, 0);
        assert!(fresh.standing < fast.standing);

        let mut congested = w.clone();
        congested.round_min = w.mean;
        congested.finish_round(now + w.mean);
        assert_eq!(congested.standing, w.mean - w.base);
        assert!(congested.cwnd < w.cwnd);
        w.lost = w.mtu;
        w.finish_round(now + w.mean);
        assert!(w.standing >= fast.standing);
    }

    #[test]
    fn ordered_probes_do_not_refresh_the_realtime_hint() {
        let start = Instant::now();
        let service = Arc::new(Service::default());
        let mut w = Window::new(start, 1200);
        assert!(w.service.set(service.clone()).is_ok());
        let sent = Arc::new(AtomicU64::new(0));
        assert!(
            w.feedback
                .set(Feedback {
                    ordered_payload: Some(sent.clone()),
                    ..Feedback::default()
                })
                .is_ok()
        );
        w.datagrams.store(true, Relaxed);
        let base = Duration::from_millis(72);
        w.base = base;
        w.min_rtt = base;
        for i in 1..=4 {
            w.acked = 2 * w.mtu;
            w.mean = base;
            w.round_min = base;
            w.lost = w.mtu;
            if i == 2 {
                sent.fetch_add(128, Relaxed);
            } else if i == 4 {
                sent.fetch_add(2 * w.mtu, Relaxed);
            }
            w.finish_round(start + i * base);
            let last = match i {
                1 => None,
                2 | 3 => Some(start + 2 * base),
                _ => Some(start + 4 * base),
            };
            assert_eq!(*service.realtime.lock(), last);
            assert_eq!(*service.datagram_pressure.lock(), last.filter(|_| i == 4));
        }

        // A busy round never returning to the propagation floor matters,
        // but a single delayed ACK or a lone probe cannot trigger it.
        w.min_rtt = Duration::from_millis(12);
        w.base = w.min_rtt;
        for i in 5..=6 {
            w.mean = w.min_rtt * 2;
            w.round_min = if i == 5 { w.min_rtt } else { w.mean };
            w.acked = 4 * w.mtu;
            sent.fetch_add(w.acked, Relaxed);
            w.finish_round(start + i * base);
            let at = if i == 5 { 4 } else { 6 };
            assert_eq!(*service.datagram_pressure.lock(), Some(start + at * base));
        }
    }

    #[test]
    fn game_pressure_expires_before_the_realtime_hint() {
        let now = Instant::now();
        let s = Service::default();
        *s.datagram_pressure.lock() = Some(now);
        *s.realtime.lock() = Some(now);
        assert_eq!(s.game_load(now), GameLoad::Quiet);
        *s.narrow.lock() = Some(now);
        assert_eq!(s.game_load(now), GameLoad::Congested);
        assert_eq!(
            s.game_load(now + 3 * crate::path::MEASURE_INTERVAL),
            GameLoad::Shared
        );
        assert_eq!(
            s.game_load(now + Duration::from_millis(500)),
            GameLoad::Quiet
        );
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
    fn overloaded_shared_flights_drain_even_below_the_previous_window() {
        let begin = Instant::now();
        let now = begin + Duration::from_millis(20);
        let assess = |lost: u64, lag: u64, shared: bool, ordered: bool| {
            let mut w = Window::new(begin, 1200);
            w.min_rtt = Duration::from_millis(12);
            // A long queue can fill both epochs of the RTT minimum.
            w.base = w.min_rtt + Duration::from_millis(lag);
            w.mean = w.base;
            w.round_min = w.base;
            w.cwnd = 44 * w.mtu;
            w.acked = 12 * w.mtu;
            w.lost = lost * w.mtu;
            w.datagrams.store(ordered, Relaxed);
            let route = Arc::new(Service::default());
            *route.realtime.lock() = shared.then_some(now);
            *route.narrow.lock() = Some(now);
            assert!(w.service.set(route).is_ok());
            assert!(
                w.feedback
                    .set(Feedback {
                        queue_packets: 256,
                        ordered_payload: ordered.then(|| Arc::new(AtomicU64::new(0))),
                        ..Feedback::default()
                    })
                    .is_ok()
            );
            w.finish_round(now);
            w
        };
        for ordered in [true, false] {
            let congested = assess(10, 7, true, ordered);
            assert!(!congested.startup);
            assert!(congested.cwnd <= 36 * congested.mtu);
            for clear in [
                assess(0, 7, true, ordered),
                assess(1, 7, true, ordered),
                assess(10, 0, true, ordered),
                assess(10, 7, false, ordered),
            ] {
                // Fragmented stream trains may still pace temporarily.
                assert!(clear.startup);
            }
        }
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
    fn a_rolling_low_must_not_hide_repeated_loss_on_a_full_uplink() {
        let t = Instant::now();
        let mut w = Window::new(t, 1400);
        w.min_rtt = Duration::from_millis(84);
        w.base = Duration::from_millis(95);
        w.mean = Duration::from_millis(97);
        w.latest = w.mean;
        w.previous_min = w.base;
        w.round_min = w.base;
        w.cwnd = 182_000;
        w.peak = w.cwnd;
        w.clear_rounds = 5;
        w.startup = false;
        w.train.observations = 12;
        w.train.rate = 1_720_000.;
        w.delivered_rate = 1_660_000.;
        w.acked = 157_000;
        w.lost = 17_000;
        w.loss_fraction = 0.09;
        let now = t + w.mean;
        w.train.sampled = now;
        let f = Feedback {
            queue_packets: 256,
            ..Feedback::default()
        };
        f.receiver.store(1_610_000, Relaxed);
        f.pending.store(w.cwnd, Relaxed);
        assert!(w.feedback.set(f).is_ok());
        let finish = |mut v: Window| {
            v.finish_round(now);
            v.cwnd
        };
        assert!(finish(w.clone()) < w.cwnd);
        let mut clear = w.clone();
        clear.min_rtt = w.base;
        assert!(finish(clear) >= w.cwnd);
        let mut fast = w.clone();
        fast.train.rate *= 3.;
        assert!(finish(fast) >= w.cwnd);
        w.lost = 0;
        assert!(finish(w.clone()) >= w.cwnd);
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
    fn prompt_marks_refresh_the_clock_floor_but_queued_marks_expire() {
        let t = Instant::now();
        let mut w = Window::new(t, 1400);
        w.min_rtt = Duration::from_millis(7);
        let f = Feedback::default();
        let offset = f.return_offset_us.clone();
        assert!(w.feedback.set(f).is_ok());
        for (sec, sample, expected) in [
            (0, -10000, -10000),
            (3, -9950, -10000),
            (5, -8000, -10000),
            (8, -7500, -7500),
        ] {
            offset.store(sample, Relaxed);
            w.return_allowance(t + Duration::from_secs(sec), 0.002, false);
            assert_eq!(w.return_floor.unwrap().1, expected);
        }
    }

    #[test]
    fn a_bulk_upload_can_delay_the_servers_download_acks() {
        let t = Instant::now();
        let mut w = Window::new(t, 1400);
        w.base = Duration::from_millis(8);
        w.min_rtt = w.base;
        w.mean = Duration::from_millis(10);
        w.round_min = w.mean;
        w.latest = w.mean;
        w.startup = false;
        w.cwnd = 128 * w.mtu;
        w.acked = w.cwnd;
        w.peak = w.cwnd;
        w.delivered_rate = w.cwnd as f64 / w.mean.as_secs_f64();
        w.train.observations = 4;
        w.train.rate = w.delivered_rate;
        let f = Feedback::default();
        f.pending.store(w.cwnd, Relaxed);
        assert!(w.feedback.set(f).is_ok());
        let service = Arc::new(Service::default());
        assert!(w.service.set(service.clone()).is_ok());
        w.return_floor = Some((t, 300));
        let round = |mut path: Window, incoming| {
            path.feedback
                .get()
                .unwrap()
                .return_offset_us
                .store(2300, Relaxed);
            path.feedback
                .get()
                .unwrap()
                .download_rate
                .store(incoming, Relaxed);
            path.finish_round(t + path.mean);
            path.cwnd
        };
        let busy = 18_000_000;
        let single = round(w.clone(), 0);
        assert!(round(w.clone(), busy) > single);
        assert_eq!(round(w.clone(), 1_000_000), single);
        let mut unmeasured = w.clone();
        unmeasured.return_floor = None;
        assert_eq!(round(unmeasured, busy), single);
        let mut congested = w.clone();
        congested.lost = w.mtu;
        assert_eq!(round(congested.clone(), busy), round(congested, 0));

        // A 64 KiB flight on a 6 ms link can contain a full pacer
        // train in addition to the measured return queue.
        let mut small = w.clone();
        small.min_rtt = Duration::from_millis(6);
        small.base = small.min_rtt;
        small.mean = Duration::from_micros(8400);
        small.round_min = small.mean;
        small.latest = small.mean;
        small.cwnd = 48 * small.mtu;
        small.acked = small.cwnd;
        small.peak = small.cwnd;
        small.delivered_rate = small.cwnd as f64 / small.mean.as_secs_f64();
        small.train.rate = small.delivered_rate;
        small.return_floor = Some((t, 900));
        assert!(round(small.clone(), 0) < small.cwnd);
        assert!(round(small.clone(), busy) >= small.cwnd);

        *service.realtime.lock() = Some(t);
        assert_eq!(round(w.clone(), busy), round(w, 0));
    }

    #[test]
    fn native_batch_slack_requires_a_busy_stream_and_no_shared_traffic() {
        let t = Instant::now();
        let mut w = Window::new(t, 1200);
        w.base = Duration::from_millis(12);
        w.min_rtt = w.base;
        w.latest = w.base + Duration::from_millis(2);
        w.train.observations = 3;
        w.train.rate = 10_000_000.;
        w.ack_min = w.base + Duration::from_millis(1);
        w.batch = 6 * w.mtu;
        let now = t + w.latest;
        let service = Arc::new(Service::default());
        assert!(w.service.set(service.clone()).is_ok());
        assert!(w.feedback.set(Feedback::default()).is_ok());
        let grow = |mut path: Window| {
            path.startup_ack(now, w.cwnd);
            path.cwnd - w.cwnd
        };
        assert_eq!(grow(w.clone()), w.batch / 6);
        w.feedback.get().unwrap().pending.store(w.cwnd, Relaxed);
        assert_eq!(grow(w.clone()), w.batch / 2);
        let mut lost = w.clone();
        lost.lost = w.mtu;
        assert_eq!(grow(lost), w.batch / 6);
        *service.realtime.lock() = Some(now);
        assert_eq!(grow(w.clone()), w.batch / 6);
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
    fn medium_upload_probes_only_a_busy_measured_uplink() {
        let start = Instant::now();
        let mut w = Window::new(start, 1200);
        w.base = Duration::from_millis(40);
        w.min_rtt = w.base - Duration::from_millis(1);
        w.latest = w.base;
        w.cwnd = 72 * w.mtu;
        w.burst_packets = 4;
        let now = start + w.base;
        w.train.last = now;
        w.train.sampled = now;
        w.train.observations = 2;
        w.train.rate = 8_000_000.;
        w.train.delivered = 6 * w.mtu;
        w.probe_acked = w.train.delivered;
        w.batch = w.train.delivered;
        w.ack_min = w.base + Duration::from_micros(700);
        assert!(
            w.feedback
                .set(Feedback {
                    queue_packets: 256,
                    ..Feedback::default()
                })
                .is_ok()
        );
        let check = |mut path: Window, jump: bool| {
            path.startup_ack(now, w.cwnd);
            assert_eq!(path.cwnd > 2 * w.cwnd, jump);
            assert!(path.cwnd <= 312_000 + 4 * w.mtu);
        };
        check(w.clone(), false);
        let f = w.feedback.get().unwrap();
        f.pending.store(2 * w.cwnd, Relaxed);
        check(w.clone(), true);
        let mut thin = w.clone();
        thin.train.observations = 1;
        check(thin, false);
        f.downloading.store(true, Relaxed);
        check(w.clone(), false);
    }

    #[test]
    fn an_unmeasured_short_or_duplex_gateway_batch_can_only_double_the_window() {
        let start = Instant::now();
        let mut w = Window::new(start, 1200);
        w.base = Duration::from_millis(20);
        w.min_rtt = w.base;
        w.latest = w.base;
        w.burst_packets = 4;
        let now = start + w.base;
        w.train.last = now;
        w.train.delivered = 8 * w.mtu;
        w.probe_acked = w.train.delivered;
        w.batch = w.train.delivered;
        w.ack_min = w.base;
        assert!(
            w.feedback
                .set(Feedback {
                    queue_packets: 256,
                    ..Feedback::default()
                })
                .is_ok()
        );
        let initial = w.cwnd;
        let mut single = w.clone();
        single.startup_ack(now, initial);
        assert_eq!(single.cwnd, 2 * initial);
        // A compressed first train may precede the first download
        // notification. Don't spend its full estimate immediately.
        let mut measured = w.clone();
        measured.train.rate = 10_000_000.;
        measured.train.sampled = now;
        measured.train.observations = 2;
        let mut confirmed = measured.clone();
        measured.startup_ack(now, initial);
        assert_eq!(measured.cwnd, 2 * initial);
        confirmed.train.observations = 3;
        confirmed.startup_ack(now, initial);
        assert!(confirmed.cwnd > 2 * initial);
        let mut short = w.clone();
        short.base = Duration::from_millis(12);
        short.min_rtt = short.base;
        short.latest = short.base;
        short.ack_min = short.base;
        short.startup_ack(now, initial);
        assert_eq!(short.cwnd, 2 * initial);
        w.feedback.get().unwrap().downloading.store(true, Relaxed);
        w.startup_ack(now, initial);
        assert_eq!(w.cwnd, 2 * initial);
    }

    #[test]
    fn partial_opening_train_needs_backlog_and_a_prompt_lossless_ack() {
        let t = Instant::now();
        let mut w = Window::new(t, 1472);
        w.base = Duration::from_millis(110);
        w.min_rtt = w.base;
        w.latest = w.base;
        w.ack_min = w.base;
        w.cwnd = 96 * w.mtu;
        w.burst_packets = 4;
        w.probe_bytes = 86 * w.mtu;
        w.probe_acked = 24 * w.mtu;
        w.batch = 6 * w.mtu;
        w.train.delivered = w.batch;
        let now = t + w.base;
        w.train.last = now;
        let pending = Arc::new(AtomicU64::new(0));
        assert!(
            w.feedback
                .set(Feedback {
                    queue_packets: 256,
                    pending: pending.clone(),
                    ..Default::default()
                })
                .is_ok()
        );
        let original = w.cwnd;
        let sample = |mut x: Window| {
            x.startup_ack(now, 40 * x.mtu);
            x.cwnd
        };
        assert_eq!(sample(w.clone()), original);
        pending.store(original / 4, Relaxed);
        assert_eq!(sample(w.clone()), original);
        pending.store(crate::wire::BLOCK as u64, Relaxed);
        let mut late = w.clone();
        late.ack_min += Duration::from_millis(4);
        assert_eq!(sample(late), original);
        let mut loss = w.clone();
        loss.loss_missing = w.mtu;
        assert_eq!(sample(loss), original);
        // A slow handshake can leave three milliseconds of queueing in
        // the smoothed baseline. The train still took the full wire time.
        let mut delayed = w.clone();
        delayed.min_rtt -= Duration::from_millis(3);
        let target = sample(delayed);
        assert!(target > original && target <= 2 * original);
        assert!(sample(w) > original * 2);
    }

    #[test]
    fn download_only_discounts_one_shallow_startup_queue() {
        let t = Instant::now();
        let mut w = Window::new(t, 1472);
        w.base = Duration::from_millis(110);
        w.min_rtt = w.base;
        w.latest = w.base + Duration::from_millis(9);
        w.ack_min = w.latest;
        w.cwnd = 96 * w.mtu;
        w.batch = 24 * w.mtu;
        let rate = Arc::new(AtomicU64::new(0));
        assert!(
            w.feedback
                .set(Feedback {
                    queue_packets: 256,
                    download_rate: rate.clone(),
                    ..Default::default()
                })
                .is_ok()
        );
        let sample = |mut x: Window| {
            x.startup_ack(t + x.base, x.cwnd);
            x.startup
        };
        assert!(!sample(w.clone()));
        rate.store(12_000_000, Relaxed);
        assert!(sample(w.clone()));
        let mut busy = w.clone();
        busy.standing = Duration::from_millis(8);
        assert!(!sample(busy));
        let mut loss = w.clone();
        loss.lost = w.mtu;
        assert!(!sample(loss));
        w.latest += Duration::from_millis(8);
        w.ack_min = w.latest;
        assert!(!sample(w));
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
    fn delayed_first_batches_hold_credit_until_the_opening_is_confirmed() {
        let t = Instant::now();
        let mut w = Window::new(t, 1400);
        w.min_rtt = Duration::from_millis(100);
        w.base = Duration::from_millis(102);
        w.latest = Duration::from_millis(107);
        w.ack_min = Duration::from_millis(114);
        w.cwnd = 96 * w.mtu;
        w.probe_bytes = w.cwnd - w.initial_window();
        w.probe_acked = 40 * w.mtu;
        w.rising_bytes = 16 * w.mtu;
        w.batch = 10 * w.mtu;
        w.feedback.get_or_init(|| Feedback {
            queue_packets: 256,
            pending: Arc::new(AtomicU64::new(w.cwnd * 2)),
            ..Default::default()
        });
        let before = w.cwnd;
        let mut sustained = w.clone();
        sustained.probe_acked = before / 2;
        let mut loss = w.clone();
        loss.lost = w.mtu;
        let mut queued = w.clone();
        queued.latest = w.ack_min;
        for path in [&mut w, &mut sustained, &mut loss, &mut queued] {
            path.startup_ack(t + path.base, before);
        }
        assert!(w.startup && w.cwnd == before);
        for path in [sustained, loss, queued] {
            assert!(!path.startup && path.cwnd < before);
        }
        w.ack_min = w.base;
        w.batch = 10 * w.mtu;
        w.probe_acked += w.batch;
        w.startup_ack(t + w.base, before);
        assert!(w.startup && w.rising_bytes == 0);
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
    fn medium_gateway_limits_a_full_upload_without_restarting_discovery() {
        let now = Instant::now();
        let mut w = Window::new(now, 1200);
        w.base = Duration::from_millis(42);
        w.latest = w.base;
        w.min_rtt = Duration::from_millis(40);
        w.ack_min = w.base;
        w.cwnd = 72_000;
        w.probe_bytes = 48_000;
        w.train.observations = 1;
        w.train.rate = 1_800_000.;
        w.delivered_rate = w.train.rate;
        w.batch = 12_000;
        assert!(
            w.feedback
                .set(Feedback {
                    queue_packets: 256,
                    pending: Arc::new(AtomicU64::new(144_000)),
                    ..Feedback::default()
                })
                .is_ok()
        );
        let mut stale = w.clone();
        // Two clear flights can disprove a train limited by our own
        // opening pace, even before the upload reaches the fast rate.
        let mut paced = w.clone();
        paced.train.observations = 2;
        paced.startup_ack(now + w.base, paced.cwnd);
        assert_eq!(paced.cwnd, 76_200);
        w.startup_ack(now + w.base, w.cwnd);
        assert!(w.cwnd > 72_000 && w.cwnd < 73_000);
        stale.startup_ack(now + crate::path::startup::RATE_TTL, stale.cwnd);
        assert_eq!(stale.cwnd, 84_000);

        w.startup = false;
        w.clear_rounds = 2;
        w.acked = w.cwnd;
        w.reverse_drain.set(now).unwrap();
        w.recheck_startup(now + w.base, true);
        assert!(!w.startup);
        w.train.rate *= 2.;
        w.recheck_startup(now + w.base, true);
        assert!(w.startup);
    }

    #[test]
    fn a_drained_download_does_not_reopen_a_full_long_uplink() {
        let now = Instant::now();
        let mut w = Window::new(now, 1200);
        w.min_rtt = Duration::from_millis(80);
        w.base = w.min_rtt;
        w.cwnd = 144_000;
        w.train.observations = 3;
        w.train.rate = 1_800_000.;
        w.delivered_rate = w.train.rate;
        w.startup = false;
        w.clear_rounds = 2;
        w.acked = w.cwnd;
        assert!(
            w.feedback
                .set(Feedback {
                    queue_packets: 256,
                    pending: Arc::new(AtomicU64::new(2 * w.cwnd)),
                    ..Feedback::default()
                })
                .is_ok()
        );
        w.reverse_drain.set(now).unwrap();
        w.recheck_startup(now + w.base, true);
        assert!(!w.startup);
        w.delivered_rate *= 0.5;
        w.recheck_startup(now + w.base, true);
        assert!(w.startup);
    }

    #[test]
    fn unspaced_duplex_acks_can_grow_only_on_full_clear_flights() {
        let now = Instant::now();
        let mut w = Window::new(now, 1200);
        w.min_rtt = Duration::from_millis(100);
        w.base = w.min_rtt;
        w.latest = w.base;
        w.ack_min = w.base;
        w.clear_rounds = 2;
        w.cwnd = 200_000;
        w.delivered_rate = 1_800_000.;
        w.batch = 24_000;
        let f = Feedback {
            queue_packets: 256,
            ..Feedback::default()
        };
        f.download_rate.store(12_000_000, Relaxed);
        f.pending.store(400_000, Relaxed);
        assert!(w.feedback.set(f).is_ok());
        let grow = |mut v: Window| {
            v.startup_ack(now + v.base, v.cwnd);
            v.cwnd
        };
        assert_eq!(grow(w.clone()), 208_000);
        let mut queued = w.clone();
        queued.latest += Duration::from_millis(2);
        queued.ack_min = queued.latest;
        assert!(grow(queued) <= 201_500);
        let mut idle = w.clone();
        idle.delivered_rate /= 2.;
        assert_eq!(grow(idle), 201_500);
        let mut faster = w.clone();
        faster.delivered_rate *= 2.;
        faster.cwnd *= 2;
        assert_eq!(grow(faster), 408_000);
        w.feedback.get().unwrap().pending.store(0, Relaxed);
        assert_eq!(grow(w), 201_500);
    }

    #[test]
    fn a_full_fast_uplink_tapers_even_while_downloading() {
        let now = Instant::now();
        let mut w = Window::new(now, 1200);
        w.min_rtt = Duration::from_millis(80);
        w.base = w.min_rtt;
        w.latest = w.base;
        w.ack_min = w.base;
        w.cwnd = 320_000;
        w.train.observations = 3;
        w.train.rate = 4_000_000.;
        w.delivered_rate = w.train.rate;
        w.batch = 24_000;
        assert!(
            w.feedback
                .set(Feedback {
                    queue_packets: 256,
                    download_rate: Arc::new(AtomicU64::new(12_000_000)),
                    ..Feedback::default()
                })
                .is_ok()
        );
        let mut expired = w.clone();
        w.startup_ack(now + w.base, w.cwnd);
        expired.startup_ack(now + crate::path::startup::RATE_TTL, expired.cwnd);
        // At a full measured flight, the same cap applies during a
        // download and between ranges. An expired sample cannot cap it.
        assert_eq!(w.cwnd, 320_000 + 24_000 / 16);
        assert_eq!(expired.cwnd, 320_000 + 24_000 * 3 / 4);
    }

    #[test]
    fn a_compressed_upload_train_cannot_double_a_full_flight() {
        let now = Instant::now();
        let mut w = Window::new(now, 1200);
        w.min_rtt = Duration::from_millis(65);
        w.base = w.min_rtt;
        w.latest = w.base;
        w.ack_min = w.base;
        w.cwnd = 120_000;
        w.delivered_rate = 1_600_000.;
        w.train.rate = 5_500_000.;
        w.train.sampled = now;
        w.train.observations = 2;
        w.train.delivered = 12_000;
        w.probe_bytes = 96_000;
        w.probe_acked = 48_000;
        w.burst_packets = 4;
        w.batch = 24_000;
        assert!(
            w.feedback
                .set(Feedback {
                    queue_packets: 256,
                    ..Feedback::default()
                })
                .is_ok()
        );
        w.startup_ack(now + w.base, w.cwnd);
        assert_eq!(w.cwnd, 124_000);
    }

    #[test]
    fn long_upload_probe_requires_a_clear_backlogged_train() {
        let t = Instant::now();
        let base = Duration::from_millis(80);
        let run = |count: u64, delay: u64, pending: u64, down: bool, realtime: bool| {
            let mut w = Window::new(t, 1200);
            let now = t + base + Duration::from_millis(delay);
            w.base = base;
            w.min_rtt = base;
            w.latest = base;
            w.ack_min = base;
            w.cwnd = 144_000;
            w.delivered_rate = 1_600_000.;
            w.train.rate = 1_700_000.;
            w.train.observations = 3;
            w.train.delivered = count * w.mtu;
            w.train.last = now;
            w.train.sampled = now;
            w.clear_rounds = 2;
            w.probe_bytes = 96_000;
            w.probe_acked = 48_000;
            w.burst_packets = 4;
            w.batch = 24_000;
            let f = Feedback {
                queue_packets: 256,
                ..Feedback::default()
            };
            f.pending.store(pending, Relaxed);
            f.downloading.store(down, Relaxed);
            assert!(w.feedback.set(f).is_ok());
            let service = Arc::new(Service::default());
            *service.realtime.lock() = realtime.then_some(now);
            assert!(w.service.set(service).is_ok());
            w.startup_ack(now, w.cwnd);
            w.cwnd
        };
        let flight = 144_000;
        let ceiling = (12_000. * base.as_secs_f64() / Train::SPAN.as_secs_f64()) as u64;
        let cwnd = run(10, 0, flight, false, false);
        assert!(cwnd > flight * 2 && cwnd <= ceiling, "{cwnd}");
        assert!(run(7, 0, flight, false, false) < flight * 2);
        assert!(run(10, 5, flight, false, false) < flight * 2);
        assert!(run(10, 0, 0, false, false) < flight * 2);
        assert!(run(10, 0, flight, true, false) < flight * 2);
        assert!(run(10, 0, flight, false, true) < flight * 2);
    }

    #[test]
    fn a_busy_first_flight_needs_two_other_trains_before_the_round_closes() {
        let t = Instant::now();
        let base = Duration::from_millis(100);
        let now = t + base;
        let mut w = Window::new(t, 1200);
        w.min_rtt = base;
        w.base = base;
        w.cwnd = 96 * w.mtu;
        w.probe_bytes = w.cwnd - 10 * w.mtu;
        w.train.sent = t;
        w.train.last = now;
        w.train.delivered = 10 * w.mtu;
        let f = Feedback {
            queue_packets: 256,
            ..Feedback::default()
        };
        f.pending.store(w.cwnd, Relaxed);
        assert!(w.feedback.set(f).is_ok());
        let target =
            |w: &Window| w.clear_upload_target(now, Duration::ZERO, Duration::from_millis(7));
        w.train.hints = [8e6, 6e6];
        w.probe_acked = w.cwnd / 2;
        assert_eq!(target(&w), None);
        w.probe_acked = w.cwnd * 3 / 4;
        assert_eq!(target(&w), Some(600_000));
        let f = w.feedback.get().unwrap();
        f.downloading.store(true, Relaxed);
        assert_eq!(target(&w), None);
        w.train.hints = [9e6, 8e6];
        assert_eq!(target(&w), Some(600_000));
        f.other_uploads.store(1_000_000, Relaxed);
        assert_eq!(target(&w), None);
        f.other_uploads.store(0, Relaxed);
        f.downloading.store(false, Relaxed);
        w.train.hints[0] = 0.;
        assert_eq!(target(&w), None);
        w.train.hints[0] = 8e6;
        w.probe_bytes = 0;
        assert_eq!(target(&w), None);
    }

    #[test]
    fn long_startup_refills_only_an_uncontested_busy_upload() {
        let start = Instant::now();
        let base = Duration::from_millis(100);
        let now = start + base;
        let mut w = Window::new(start, 1200);
        w.base = base;
        w.min_rtt = base;
        w.latest = base + Duration::from_millis(4);
        w.ack_min = w.latest;
        w.cwnd = 196_608;
        w.burst_packets = 4;
        w.batch = 16 * w.mtu;
        w.delivered_rate = 1_760_000.;
        w.train.last = now;
        w.train.sampled = now;
        w.train.observations = 4;
        w.train.rate = 2_450_000.;
        let f = Feedback {
            queue_packets: 256,
            ..Feedback::default()
        };
        f.pending.store(2 * w.cwnd, Relaxed);
        assert!(w.feedback.set(f).is_ok());
        let service = Arc::new(Service::default());
        assert!(w.service.set(service.clone()).is_ok());
        let growth = |mut v: Window| {
            v.startup_ack(now, v.cwnd);
            v.cwnd - w.cwnd
        };
        let probe = w.batch / 8;
        assert_eq!(growth(w.clone()), probe);
        let mut queue = w.clone();
        queue.standing = Duration::from_millis(4);
        assert!(growth(queue) < probe);
        let mut loss = w.clone();
        loss.lost = w.mtu;
        assert!(growth(loss) < probe);
        let mut slow = w.clone();
        slow.train.rate = 2_000_000.;
        assert!(growth(slow) < probe);
        *service.realtime.lock() = Some(now);
        assert!(growth(w.clone()) < probe);
        *service.realtime.lock() = None;
        w.feedback.get().unwrap().downloading.store(true, Relaxed);
        assert!(growth(w.clone()) < probe);
    }

    #[test]
    fn narrow_gateway_limits_the_last_clean_startup_train() {
        let t = Instant::now();
        let run = |packets, down| {
            let mut w = Window::new(t, 1200);
            w.base = Duration::from_millis(80);
            w.latest = w.base;
            w.min_rtt = w.base;
            w.cwnd = 144_000;
            w.ack_min = w.base;
            w.train.observations = 5;
            w.train.rate = 1_700_000.;
            w.delivered_rate = 1_700_000.;
            w.probe_bytes = 96_000;
            w.batch = 24_000;
            assert!(
                w.feedback
                    .set(Feedback {
                        queue_packets: packets,
                        download_rate: Arc::new(AtomicU64::new(down)),
                        ..Feedback::default()
                    })
                    .is_ok()
            );
            w.startup_ack(t + w.base, w.cwnd);
            w.cwnd
        };
        assert_eq!(run(0, 0), 168_000);
        assert_eq!(run(256, 0), 144_960);
        assert_eq!(run(256, 12_000_000), 144_960);
    }
    #[test]
    fn a_range_pause_does_not_double_a_full_upload() {
        let now = Instant::now();
        let grow = |rate, age| {
            let mut w = Window::new(now, 1400);
            w.base = Duration::from_millis(80);
            w.latest = w.base;
            w.min_rtt = w.base;
            w.cwnd = 400_000;
            w.ack_min = w.base;
            w.train.observations = 5;
            w.train.rate = rate;
            w.train.sampled = now;
            w.delivered_rate = 5_000_000.;
            w.probe_bytes = 96_000;
            w.batch = 32_000;
            assert!(
                w.feedback
                    .set(Feedback {
                        queue_packets: 256,
                        receiver: Arc::new(AtomicU64::new(5_000_000)),
                        ..Feedback::default()
                    })
                    .is_ok()
            );
            w.startup_ack(now + age, w.cwnd);
            w.cwnd
        };
        let fresh = Duration::from_millis(80);
        assert_eq!(grow(5_000_000., fresh), 402_000);
        assert_eq!(grow(10_000_000., fresh), 432_000);
        assert_eq!(grow(5_000_000., crate::path::startup::RATE_TTL), 432_000);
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
    fn gateway_delivery_floor_recovers_without_forgetting_a_real_queue() {
        let now = Instant::now();
        let mut w = Window::new(now, 1400);
        assert!(
            w.feedback
                .set(Feedback {
                    queue_packets: 256,
                    ..Feedback::default()
                })
                .is_ok()
        );
        w.delivered_rate = 125_000_000.;
        w.cwnd = 2_000_000;
        w.min_rtt = Duration::from_millis(5);
        let clean = Duration::from_micros(5200);
        w.observe_delay(now, clean);
        w.observe_delay(now + Duration::from_millis(50), Duration::from_millis(9));
        assert_eq!(w.base, Duration::from_micros(5180));

        // The raw low is now impossible to reach. A single queued
        // sample must not become the propagation estimate either.
        w.min_rtt = Duration::from_millis(3);
        w.observe_delay(now + Duration::from_millis(100), clean);
        assert_eq!(w.delivery_floor(), Duration::from_micros(4600));
        assert_eq!(w.base, Duration::from_micros(4780));
        let feedback = w.feedback.get().unwrap();
        feedback.downloading.store(true, Relaxed);
        assert_eq!(w.delivery_floor(), Duration::from_micros(4600));
        feedback.pending.store(crate::wire::BLOCK as u64, Relaxed);
        assert_eq!(w.delivery_floor(), Duration::from_micros(4000));
        feedback.downloading.store(false, Relaxed);
        feedback.pending.store(0, Relaxed);
        assert_eq!(w.delivery_floor(), Duration::from_micros(4600));
        // Keep room for one real 5 ms flight at the observed rate.
        assert!(w.window() >= 625_000);

        // A lasting increase also has to replace both earlier epochs.
        let longer = Duration::from_micros(6400);
        w.observe_delay(now + Duration::from_millis(500), longer);
        assert!(w.delivery_floor() < clean);
        w.observe_delay(now + Duration::from_millis(1000), longer);
        assert_eq!(w.delivery_floor(), Duration::from_micros(5800));
        w.acked = w.mtu;
        w.mean = longer;
        w.finish_round(now + Duration::from_millis(1000));
        assert_eq!(w.feedback.get().unwrap().floor_us.load(Relaxed), 5800);
    }

    #[test]
    fn a_batched_gateway_ack_keeps_a_full_busy_rtt_for_uploads() {
        let now = Instant::now();
        let mut w = Window::new(now, 1200);
        let feedback = Feedback {
            queue_packets: 256,
            ..Feedback::default()
        };
        feedback.downloading.store(true, Relaxed);
        feedback
            .pending
            .store(2 * crate::wire::BLOCK as u64, Relaxed);
        assert!(w.feedback.set(feedback).is_ok());
        w.delivered_rate = 20_000_000.;
        w.min_rtt = Duration::from_micros(690);
        let busy = Duration::from_micros(2400);
        w.observe_delay(now, busy);
        assert_eq!(w.base, busy);
        // Correct delivery credit independently. The same ACK wait
        // must not be charged as a standing queue on every flight.
        assert_eq!(w.delivery_floor(), busy - crate::path::FLOOR_MARGIN);
        w.observe_delay(now + Duration::from_millis(1), busy * 2);
        assert_eq!(w.base, busy);
        w.feedback.get().unwrap().downloading.store(false, Relaxed);
        w.observe_delay(now + Duration::from_millis(2), busy);
        assert_eq!(w.base, w.min_rtt + 2 * crate::path::FLOOR_MARGIN);
        w.observe_delay(now + Duration::from_millis(3), w.min_rtt);
        assert_eq!(w.base, w.min_rtt);
        assert!(!w.small_upload_flight());
    }

    #[test]
    fn submillisecond_low_cannot_pin_a_longer_gateway_route() {
        let now = Instant::now();
        let mut w = Window::new(now, 1400);
        assert!(
            w.feedback
                .set(Feedback {
                    queue_packets: 256,
                    ..Feedback::default()
                })
                .is_ok()
        );
        let local = Duration::from_micros(400);
        w.min_rtt = local;
        w.observe_delay(now, local);
        let next = Duration::from_millis(5);
        w.observe_delay(now + Duration::from_millis(25), next);
        assert_eq!(w.delivery_floor(), local);
        w.observe_delay(now + Duration::from_millis(300), next);
        assert_eq!(w.delivery_floor(), next - crate::path::FLOOR_MARGIN);
        w.observe_delay(now + Duration::from_millis(325), local);
        assert_eq!(w.delivery_floor(), local);
    }

    #[test]
    fn long_gateway_route_ages_a_fast_handshake_after_two_busy_epochs() {
        let now = Instant::now();
        let mut w = Window::new(now, 1200);
        assert!(
            w.feedback
                .set(Feedback {
                    queue_packets: 256,
                    ..Feedback::default()
                })
                .is_ok()
        );
        let first = Duration::from_millis(84);
        let next = Duration::from_millis(104);
        w.min_rtt = first;
        w.observe_delay(now, first);
        w.observe_delay(now + Duration::from_secs(1), next);
        assert_eq!(w.base, first);
        w.observe_delay(now + Duration::from_secs(2), next);
        assert_eq!(w.base, next);
        w.acked = w.mtu;
        w.mean = next;
        w.finish_round(now + Duration::from_secs(2));
        assert_eq!(w.feedback.get().unwrap().floor_us.load(Relaxed), 104_000);
        w.observe_delay(now + Duration::from_millis(2100), first);
        assert_eq!(w.base, first);
    }

    #[test]
    fn a_small_ordered_flight_needs_two_consistent_rounds_to_follow_a_delay_step() {
        let start = Instant::now();
        let base = Duration::from_millis(6);
        let high = Duration::from_millis(28);
        let now = start + Duration::from_millis(400);
        for case in [
            "delayed",
            "split",
            "sparse",
            "spike",
            "idle",
            "loss",
            "rising",
            "file",
            "recovery",
            "missing",
            "small_step",
            "queue",
            "narrow",
            "long",
            "local",
            "late_ack",
            "no_previous",
            "stale",
        ] {
            let base = match case {
                "queue" => Duration::from_millis(14),
                "narrow" => Duration::from_millis(12),
                "long" => Duration::from_millis(22),
                _ => base,
            };
            let mut w = Window::new(start, 1200);
            w.observe_delay(start, base);
            w.min_rtt = match case {
                "queue" => Duration::from_millis(6),
                "local" => Duration::from_millis(2),
                _ => base,
            };
            let minimum = w.min_rtt;
            w.startup = false;
            w.cwnd = 8 * w.mtu;
            w.acked = match case {
                "split" => w.cwnd / 2,
                "sparse" => w.mtu,
                _ => w.cwnd,
            };
            let high = match case {
                "small_step" => base + Duration::from_millis(5),
                "queue" => base + Duration::from_millis(10),
                "long" => 2 * base,
                _ => high,
            };
            w.mean = if case == "late_ack" {
                high + Duration::from_millis(5)
            } else {
                high
            };
            w.round_min = high;
            w.previous_min = match case {
                "spike" => base,
                "rising" => high - Duration::from_millis(5),
                "late_ack" => high + Duration::from_millis(6),
                "no_previous" => Duration::MAX,
                "stale" => high + Duration::from_millis(11),
                _ => high,
            };
            if case == "loss" {
                w.lost = w.mtu;
            }
            if case == "missing" {
                w.loss_missing = w.mtu;
            }
            if case == "recovery" {
                w.last_cut = now - high;
            }
            w.datagrams.store(case != "file", Relaxed);
            let pending = if case == "idle" { 0 } else { 2 * w.cwnd };
            let feedback = Feedback {
                ordered_payload: (case != "file").then(|| Arc::new(AtomicU64::new(65536))),
                pending: Arc::new(AtomicU64::new(pending)),
                ..Default::default()
            };
            assert!(w.feedback.set(feedback).is_ok());
            let sample = w.mean;
            w.finish_round(now);
            w.observe_delay(now + sample, sample);
            assert_eq!(
                w.base,
                if matches!(case, "delayed" | "split" | "late_ack") {
                    high
                } else {
                    base
                },
                "{case}"
            );
            assert_eq!(w.min_rtt, minimum);
        }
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
    fn a_busy_sibling_does_not_restart_a_short_upload_on_queueing() {
        let begin = Instant::now();
        let now = begin + Duration::from_secs(2);
        let assess = |age: Duration, excess: u64, loss_age: Option<Duration>| {
            let mut w = Window::new(begin, 1200);
            w.base = Duration::from_millis(12);
            w.min_rtt = w.base;
            w.start = now - w.base;
            w.mean = w.base + Duration::from_millis(excess);
            w.latest = w.mean;
            w.round_min = w.mean;
            w.startup = false;
            w.acked = w.cwnd;
            let route = Arc::new(Service::default());
            *route.realtime.lock() = Some(now - age);
            *route.datagram_pressure.lock() = loss_age.map(|t| now - t);
            assert!(w.service.set(route).is_ok());
            assert!(
                w.feedback
                    .set(Feedback {
                        queue_packets: 256,
                        ..Feedback::default()
                    })
                    .is_ok()
            );
            w.finish_round(now);
            w
        };

        let busy = assess(Duration::ZERO, 4, None);
        assert!(!busy.startup && busy.delivered_rate > 0.);
        assert!(busy.socket_rate > 0 && busy.socket_rate < SHARED_QUEUE_RATE as u64);
        assert_eq!(busy.feedback.get().unwrap().pace.load(Relaxed), 0);
        let loss = assess(Duration::ZERO, 4, Some(Duration::ZERO));
        assert_eq!(loss.cwnd, busy.cwnd);
        assert!(0 < loss.socket_rate && loss.socket_rate < busy.socket_rate);
        let clear = assess(Duration::ZERO, 4, Some(3 * crate::path::MEASURE_INTERVAL));
        assert_eq!(clear.socket_rate, busy.socket_rate);
        let expired = assess(Duration::from_millis(500), 4, None);
        assert!(expired.startup);
        assert_eq!(expired.socket_rate, 0);
        assert!(assess(Duration::ZERO, 12, None).startup);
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
    fn a_gateway_can_confirm_a_rate_drop_in_one_full_queued_flight() {
        let start = Instant::now();
        let mut w = Window::new(start, 1250);
        w.base = Duration::from_millis(85);
        w.min_rtt = w.base;
        w.cwnd = 850_000;
        w.peak = 615_000;
        w.acked = 255_000;
        w.lost = 185_000;
        w.delivered_rate = 8_000_000.;
        w.startup = false;
        w.mean = w.base;
        assert!(
            w.feedback
                .set(Feedback {
                    queue_packets: 256,
                    ..Feedback::default()
                })
                .is_ok()
        );
        let mut queued = w.clone();
        queued.mean += Duration::from_millis(35);
        queued.round_min = queued.mean;
        w.finish_round(start + w.base);
        queued.finish_round(start + queued.mean);
        assert!(w.delivered_rate > 7_000_000.);
        assert!(queued.delivered_rate < 3_000_000.);
        assert!(queued.cwnd < 400_000);
    }

    #[test]
    fn a_heavily_lost_flight_can_still_confirm_an_uplink_drop() {
        let now = Instant::now();
        let mut w = Window::new(now, 1400);
        w.startup = false;
        w.base = Duration::from_millis(75);
        w.min_rtt = w.base;
        w.mean = w.base + Duration::from_millis(24);
        w.round_min = w.mean;
        w.previous_min = w.mean;
        w.cwnd = 128 * w.mtu;
        w.acked = 38 * w.mtu;
        w.lost = 74 * w.mtu;
        w.delivered_rate = 2_400_000.;
        assert!(
            w.feedback
                .set(Feedback {
                    queue_packets: 256,
                    ..Feedback::default()
                })
                .is_ok()
        );
        let mut queued = w.clone();
        queued.finish_round(now + queued.mean);
        assert!(queued.cwnd < w.cwnd / 2);
        let mut clear = w.clone();
        clear.mean = clear.base;
        clear.finish_round(now + clear.base);
        assert!(clear.cwnd > w.cwnd / 2);
        w.acked = 14 * w.mtu;
        w.lost = 24 * w.mtu;
        let before = w.cwnd;
        w.finish_round(now + w.mean);
        assert!(w.cwnd > before / 2);
    }

    #[test]
    fn a_fixed_delay_step_on_a_fast_upload_survives_a_window_cut() {
        let t = Instant::now();
        let mut w = Window::new(t, 1400);
        w.min_rtt = Duration::from_millis(94);
        w.base = Duration::from_millis(95);
        w.low.current_low = w.base;
        w.cwnd = 1_140_000;
        w.startup = false;
        w.peak = w.cwnd;
        w.acked = 820_000;
        w.mean = Duration::from_millis(141);
        w.round_min = Duration::from_micros(140_500);
        w.previous_min = Duration::from_micros(140_600);
        w.previous_flight = Some((1_215_000, w.mean));
        w.delivered_rate = 16_000_000.;
        w.train.rate = 14_000_000.;
        w.train.observations = 20;
        w.train.sampled = t + w.base;
        w.feedback.get_or_init(|| Feedback {
            queue_packets: 256,
            pending: Arc::new(AtomicU64::new(w.cwnd * 2)),
            ..Default::default()
        });
        let mut draining = w.clone();
        draining.previous_min += Duration::from_millis(10);
        let mut slow = w.clone();
        slow.train.rate /= 2.;
        let mut steady = w.clone();
        steady.previous_flight = Some((w.cwnd, w.mean));
        let initial = w.cwnd;
        for p in [&mut w, &mut draining, &mut slow, &mut steady] {
            p.finish_round(t + p.base);
        }
        assert_eq!(w.low.minimum(), Duration::from_micros(140_500));
        assert!(w.cwnd >= initial && !w.startup);
        for p in [draining, slow, steady] {
            assert!(p.cwnd < initial && p.low.minimum() == Duration::from_millis(95));
        }
    }

    #[test]
    fn a_deep_queue_can_disprove_the_old_peak_without_packet_loss() {
        let t = Instant::now();
        let mut w = Window::new(t, 1400);
        w.min_rtt = Duration::from_millis(90);
        w.base = w.min_rtt;
        w.mean = Duration::from_millis(184);
        w.round_min = Duration::from_millis(160);
        w.previous_min = Duration::from_millis(120);
        w.cwnd = 1_770_000;
        w.peak = w.cwnd;
        w.startup = false;
        w.acked = 765_000;
        w.delivered_rate = 21_000_000.;
        w.train.observations = 50;
        w.train.sampled = t + w.base;
        w.train.rate = 8_600_000.;
        w.feedback.get_or_init(|| Feedback {
            queue_packets: 256,
            pending: Arc::new(AtomicU64::new(w.cwnd)),
            ..Default::default()
        });
        let mut fast = w.clone();
        fast.train.rate = 20_000_000.;
        let mut first = w.clone();
        first.previous_min = w.min_rtt;
        let mut stale = w.clone();
        stale.train.sampled = t - w.base;
        for p in [&mut w, &mut fast, &mut first, &mut stale] {
            p.finish_round(t + p.base);
        }
        assert!(w.delivered_rate < 16_000_000. && w.cwnd < 1_500_000);
        for p in [fast, first, stale] {
            assert!(p.delivered_rate > 20_000_000. && p.cwnd > 1_600_000);
        }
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
