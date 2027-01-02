//! One QUIC congestion controller per path. Application scheduling compares
//! arrival times, accounting for work already assigned but not yet delivered.
pub mod direction;
mod downlink;
pub mod link;
pub mod startup;
use crate::{congestion::GameLoad, *};
use link::Link;
use parking_lot::{Mutex, RwLock};
use serde_json::json;
use std::{
    sync::atomic::{AtomicI64, AtomicU64, Ordering::Relaxed},
    time::Instant,
};
use tokio::{sync::Notify, time::sleep};

#[derive(Debug)]
struct Bucket {
    bps: u64,
    next: Instant,
}
impl Bucket {
    fn new(bps: u64) -> Self {
        Self {
            bps,
            next: Instant::now(),
        }
    }
    fn wait(&self, now: Instant, burst: Duration) -> Duration {
        self.next.saturating_duration_since(now + burst)
    }
    fn charge(&mut self, n: usize, now: Instant) {
        self.next = self.next.max(now) + Duration::from_secs_f64(n as f64 * 8. / self.bps as f64);
    }
}

#[derive(Default)]
struct Limits {
    all: Option<Bucket>,
    groups: Vec<Option<Bucket>>,
}

#[derive(Default)]
pub struct Budget {
    pub routes: congestion::Routes,
    limits: Mutex<Limits>,
    pub limited: bool,
}
impl Budget {
    pub fn new(rate: Option<u64>, groups: Vec<Option<u64>>) -> Arc<Self> {
        Arc::new(Self {
            routes: congestion::Routes::default(),
            limited: rate.is_some() || groups.iter().any(Option::is_some),
            limits: Mutex::new(Limits {
                all: rate.map(Bucket::new),
                groups: groups.into_iter().map(|r| r.map(Bucket::new)).collect(),
            }),
        })
    }
    pub fn chunk(&self) -> usize {
        let l = self.limits.lock();
        l.all
            .iter()
            .chain(l.groups.iter().flatten())
            .map(|b| (b.bps / 800) as usize)
            .min()
            .unwrap_or(wire::BLOCK)
            .clamp(1024, wire::BLOCK)
    }
    // A charge is atomic across the shared client/server and the uplink.
    pub fn charge(&self, group: usize, n: usize) -> Duration {
        self.charge_at(
            group,
            n,
            Instant::now(),
            Duration::from_millis(2),
            Duration::ZERO,
        )
    }
    // Debit both directions atomically. A short burst may be forwarded
    // immediately, then at most four milliseconds of future service can
    // be reserved. A full queue never consumes additional credit.
    pub fn reserve_relay(&self, n: usize) -> Option<Instant> {
        let now = Instant::now();
        self.relay_at(n, now)
    }
    fn relay_at(&self, n: usize, now: Instant) -> Option<Instant> {
        // Keep the last half millisecond of admission for short packets.
        // Otherwise one bulk burst can shut out the reverse ACKs and
        // independent interactive flows. All packets still pay full cost.
        let queue = Duration::from_micros(if n <= 512 { 4000 } else { 3500 });
        let wait = self.charge_at(0, n, now, Duration::from_millis(8), queue);
        (wait <= queue).then(|| now + wait)
    }
    fn charge_at(
        &self,
        group: usize,
        n: usize,
        now: Instant,
        burst: Duration,
        queue: Duration,
    ) -> Duration {
        if !self.limited || n == 0 {
            return Duration::ZERO;
        }
        let mut limits = self.limits.lock();
        let Limits { all, groups } = &mut *limits;
        let mut buckets = all
            .iter_mut()
            .chain(groups.get_mut(group).and_then(Option::as_mut));
        let delay = buckets
            .by_ref()
            .map(|b| b.wait(now, burst))
            .max()
            .unwrap_or_default();
        if delay <= queue {
            for b in all
                .iter_mut()
                .chain(groups.get_mut(group).and_then(Option::as_mut))
            {
                b.charge(n, now);
            }
        }
        delay
    }
    pub async fn acquire(&self, group: usize, n: usize) {
        loop {
            let wait = self.charge(group, n);
            if wait.is_zero() {
                return;
            }
            sleep(wait).await;
        }
    }
}

#[derive(Clone, Copy)]
pub struct Estimate {
    pub rtt: Duration,
    pub loss: f64,
    samples: u64,
    lossy_intervals: u8,
    idle_intervals: u8,
    gap_credit: u64,
    recovery_bytes: u64,
    queue: f64,
    rate: f64,
    // Start, round length and delivery counter of the outstanding flight.
    // A probe timeout can increase RTT without proving any progress.
    unanswered: Option<(Instant, Duration, u64)>,
    cwnd: u64,
}
impl Estimate {
    // All TCP flows using a path see the same loss event. Reordering
    // alone may spend one stripe but cannot keep refilling the budget.
    fn account_delivery(&mut self, acked: u64, lost: u64) {
        // Estimate the backlog of one loss burst. A retransmission
        // can itself be lost, so do not sum successive reports.
        self.recovery_bytes = if self.idle_intervals >= 4 {
            lost
        } else {
            self.recovery_bytes.saturating_sub(acked).max(lost)
        };
        self.gap_credit = self.gap_credit.saturating_add(lost).min(wire::BLOCK as u64);
    }

    // The smoothed RTT and loss of an unused connection can stay
    // elevated for many flights. Keep them for path selection, but
    // allow an active sibling to demonstrate that the queue drained.
    fn stale_upload(&self, upload: bool, flight: u64) -> bool {
        upload && flight == 0 && self.idle_intervals >= 4
    }

    fn spend_gap_credit(&mut self, bytes: usize) -> bool {
        let Some(left) = self.gap_credit.checked_sub(bytes as u64) else {
            return false;
        };
        self.gap_credit = left;
        true
    }

    pub fn can_protect_stream(
        &self,
        bytes: usize,
        flight: u64,
        base: impl FnOnce() -> Duration,
    ) -> bool {
        self.loss >= 0.035
            && !self.silent()
            && !self.standing_queue(base())
            && self.queue < 0.005
            && self.cwnd >= 3 * bytes as u64
            // The application flight includes waiting for delivery
            // receipts, which can take several RTTs on a lossy route.
            && flight <= self.cwnd * 3
            && self.rate * self.rtt.as_secs_f64() < self.cwnd as f64 * 0.80
    }
    pub fn standing_queue(&self, floor: Duration) -> bool {
        // A retransmitted handshake inflates the smoothed RTT before
        // there is enough application traffic to demonstrate congestion.
        self.samples >= 48
            && self.queue > 0.008
            && self.rtt.saturating_sub(floor) > Duration::from_millis(12)
    }
    pub fn protection_loss(&self, size: usize) -> f64 {
        // Short interactive bursts can finish before the first useful loss
        // estimate. Protect their first packets until we have feedback.
        // Full-size game messages already have a backup. Imposing three
        // copies per fragment can fill several initial QUIC windows.
        if self.samples < 48 && size <= 384 {
            self.loss.max(0.08)
        } else {
            self.loss
        }
    }
    pub fn silent(&self) -> bool {
        self.no_feedback(2)
    }
    pub fn no_feedback(&self, rounds: u32) -> bool {
        self.unanswered.is_some_and(|(since, round, _)| {
            // A receiver-reported gap can use one observation interval.
            // General loss detection still waits at least two.
            since.elapsed() > (MEASURE_INTERVAL * rounds.min(2)).max(round * rounds)
        })
    }
    pub(crate) fn pending(&mut self, since: Instant, delivered: u64) {
        self.unanswered.get_or_insert((since, self.rtt, delivered));
    }

    fn cost(self, flight: u64, bytes: usize, urgent: bool) -> f64 {
        let rtt = self.rtt.as_secs_f64();
        let stale = self.silent();
        let serialized = (flight as f64 + bytes as f64) / self.rate;
        let backlog = (serialized - rtt).max(0.);
        // Small exchanges can take a second route immediately. Account
        // for the short stagger, rather than an entire recovery RTT.
        let recovery = if urgent {
            0.005 + self.loss * rtt
        } else {
            rtt + 0.025
        };
        let cost = rtt * 0.5 + self.queue + backlog + self.loss * recovery;
        let tie_break = if urgent {
            0.
        } else {
            serialized.min(rtt) * 0.4
        };
        cost + tie_break + if stale { 2. } else { 0. }
    }
}

// QUIC declares a loss after sending the packet, often in another
// measurement interval. Count bytes whose outcome became known together.
// Smooth volumes before dividing so a few late losses at the end of a
// large transfer cannot carry the weight of a whole busy flight.
#[derive(Default)]
struct LossWindow {
    resolved: f64,
    missing: f64,
}

impl LossWindow {
    fn observe(&mut self, acked: u64, lost: u64) -> Option<f64> {
        let total = acked as f64 + lost as f64;
        if total == 0. {
            return None;
        }
        if self.resolved == 0. {
            self.resolved = total;
        }
        let rising = lost as f64 * self.resolved > self.missing * total;
        let gain = if rising { 0.55 } else { 0.2 };
        self.resolved += gain * (total - self.resolved);
        self.missing += gain * (lost as f64 - self.missing);
        Some(self.missing / self.resolved)
    }
}

fn stream_bytes(last: &quinn::ConnectionStats, next: &quinn::ConnectionStats) -> Option<u64> {
    let bytes = next.udp_rx.bytes.saturating_sub(last.udp_rx.bytes);
    (bytes >= 8 * 1024 && next.frame_rx.stream.saturating_sub(last.frame_rx.stream) >= 4)
        .then_some(bytes)
}

// A burst of short requests can fill an interval without exercising
// link capacity. Use the datagram count, not the number of socket reads,
// so receive batching cannot turn it into a bulk sample.
fn received_bulk(last: &quinn::ConnectionStats, next: &quinn::ConnectionStats) -> Option<u64> {
    let bytes = stream_bytes(last, next)?;
    let packets = next.udp_rx.datagrams.saturating_sub(last.udp_rx.datagrams);
    (bytes >= packets * u64::from(next.path.current_mtu) / 2).then_some(bytes)
}

#[derive(Clone, Copy, Debug)]
struct ReceiveFeedback {
    raw: Duration,
    base: Duration,
    queue: Duration,
    blocked: bool,
}

// The sender can exhaust one grant at the end of a busy interval
// without being flow controlled for most of it. Compare DATA_BLOCKED
// with the number of MAX_DATA renewals in the same sample.
fn receive_feedback(
    last: &quinn::ConnectionStats,
    next: &quinn::ConnectionStats,
    raw: Duration,
    base: Duration,
) -> ReceiveFeedback {
    let blocked = next
        .frame_rx
        .data_blocked
        .saturating_sub(last.frame_rx.data_blocked);
    let grants = next
        .frame_tx
        .max_data
        .saturating_sub(last.frame_tx.max_data);
    ReceiveFeedback {
        raw,
        base,
        queue: next.path.rtt.saturating_sub(base),
        blocked: blocked > 0 && blocked >= grants.div_ceil(2),
    }
}

// A cumulative application delivery clock per path. Compare times on
// the peer only. A burst of ACKs cannot make the elapsed time disappear.
#[derive(Default)]
struct Delivery {
    sample: Option<(Instant, u64, u64)>,
    rate: u64,
    busy: Option<(Instant, u64)>,
}
impl Delivery {
    // A pause between transfers invalidates the sample interval but
    // needn't force the next transfer through just one socket. This
    // estimate is only used to decide whether to split work.
    fn recent_flight(&mut self, now: Instant, base: Duration, rate: u64) -> u64 {
        if base > SHORT_RTT {
            return 0;
        }
        let previous = self
            .busy
            .filter(|(at, _)| now.duration_since(*at) < DUPLEX_IDLE)
            .map_or(0, |(_, peak)| peak);
        let peak = if rate > 0 {
            let peak = rate.max(previous * 15 / 16);
            self.busy = Some((now, peak));
            peak
        } else {
            previous
        };
        // Even a local hop can release a millisecond-scale packet train.
        (peak as f64 * base.as_secs_f64().max(0.002)) as u64
    }
    fn sample(&mut self, now: Instant, tick: u64, total: u64, rtt: Duration) -> u64 {
        if tick == 0 {
            return 0;
        }
        let horizon = rtt.max(Duration::from_millis(50));
        let next = Some((now, tick, total));
        let Some((at, first, bytes)) = self.sample else {
            self.sample = next;
            return 0;
        };
        let span = Duration::from_micros(tick.saturating_sub(first));
        if now.saturating_duration_since(at) > horizon * 4 || span > horizon * 4 {
            self.rate = 0;
            self.sample = next;
        } else if span >= horizon {
            let n = total.saturating_sub(bytes);
            let measured = (n as f64 / span.as_secs_f64()) as u64;
            // Age the last peak over several busy flights, not over idle
            // time. A partial interactive write is not a bandwidth sample.
            self.rate = if n >= 64 * 1024 {
                measured.max(self.rate * 7 / 8)
            } else {
                0
            };
            self.sample = next;
        }
        self.rate
    }
}

pub(crate) const DUPLEX_IDLE: Duration = Duration::from_secs(8);
pub const MEASURE_INTERVAL: Duration = Duration::from_millis(50);
pub const SHORT_RTT: Duration = net::ACK_DELAY.saturating_mul(2);
pub const VERY_SHORT_RTT: Duration = Duration::from_millis(3);
pub const SUB_MS_RTT: Duration = Duration::from_micros(750);
// Queue allowance subtracted from recent smoothed minima.
pub const FLOOR_MARGIN: Duration = Duration::from_micros(600);
const SERVICE_IDLE: Duration = Duration::from_secs(30);
const OPENING_BYTES: u64 = 1 << 20;

// The old flight timer can run several times before a delayed ACK
// returns here. Leave LAN bursts and longer shared queues alone.
pub(crate) fn short_ordered_rtt(minimum: Duration) -> bool {
    minimum > VERY_SHORT_RTT && minimum <= net::ACK_DELAY
}

// MAX_DATA cannot be revoked. Leave room for a renewal but avoid
// filling a slow link's queue before the first rate sample.
pub fn initial_grant(base: Duration) -> u32 {
    if base > MEASURE_INTERVAL {
        ((1.5 * base.as_secs_f64() * startup::MAX_RATE as f64) as u32)
            .clamp(8 * wire::BLOCK as u32, net::RECEIVE_WINDOW)
    } else if base > SHORT_RTT {
        net::OPENING_WINDOW
    } else if base <= VERY_SHORT_RTT {
        // Keep the handshake grant through one millisecond. A longer
        // LAN flight can use up to one more grant before the first sample.
        ((base.as_secs_f64() * (192 << 20) as f64) as u32)
            .clamp(net::HANDSHAKE_WINDOW, 2 * net::HANDSHAKE_WINDOW)
    } else {
        16 * wire::BLOCK as u32
    }
}

// Upload traffic can make the peer's first ACKs late enough for the
// gateway to leave slow start while its return window is still tiny.
// Look for a backlogged first download after two busy upload samples.
// A strong uplink is evidence for trying the existing companion, never
// credit to raise either connection's congestion window.
#[derive(Default)]
struct FirstDownload {
    sample: Option<(Instant, u64)>,
    prior_rate: u64,
    upstream: Option<(Instant, u64)>,
    queued: Option<Instant>,
}

impl FirstDownload {
    // If bulk uploads already filled the primary's return queue with
    // acknowledgements, it may have left slow start before the first
    // download. Prefer the unused sender before queuing either opening.
    fn upload_first(&self, uploaded: u64, sent: u64) -> bool {
        self.upstream.is_some() && uploaded >= 8 * wire::BLOCK as u64 && sent < wire::BLOCK as u64
    }

    fn upload_pipe(&self, base: Duration) -> u64 {
        self.upstream
            .map_or(0, |(_, peak)| (peak as f64 * base.as_secs_f64()) as u64)
    }

    fn slow(
        &mut self,
        now: Instant,
        base: Duration,
        uploaded: u64,
        accepted: u64,
        pending: u64,
    ) -> bool {
        let Some((at, total)) = self.sample.replace((now, uploaded)) else {
            return false;
        };
        let dt = now.duration_since(at).as_secs_f64().max(0.001);
        let rate = (uploaded.saturating_sub(total) as f64 / dt) as u64;
        let sustained = self.prior_rate.min(rate);
        // A delayed record can cross a sample boundary. Smooth rises
        // by at most one record and accept a slower sample immediately.
        let rise = rate.saturating_sub(self.prior_rate);
        let record = (wire::BLOCK as f64 / dt) as u64;
        self.prior_rate = rate - (rise / 2).min(record);
        if self
            .upstream
            .is_some_and(|(at, _)| now.duration_since(at) > DUPLEX_IDLE)
        {
            self.upstream = None;
        }
        if sustained > downlink::PAIR_MAX_RATE {
            let peak = self.upstream.map_or(sustained, |(_, r)| r.max(sustained));
            self.upstream = Some((now, peak));
        }
        if pending < 2 * wire::BLOCK as u64 {
            self.queued = None;
            return false;
        }
        let start = *self.queued.get_or_insert(now);
        let pipe = self.upload_pipe(base);
        now.duration_since(start) >= (base * 5).max(Duration::from_millis(150))
            && pipe >= 8 * wire::BLOCK as u64
            && accepted < pipe / 2
    }
}

// Large WebTransport downloads can queue the ACKs for a simultaneous
// upload. Reserve headroom only after actual data receipts have shown
// excess forward delay. Never change QUIC credit.
#[derive(Default)]
struct Duplex {
    peak: u64,
    last_busy: Option<Instant>,
    drained: bool,
}

impl Duplex {
    fn observe(
        &mut self,
        now: Instant,
        base: Duration,
        queue: Option<Duration>,
        rate: u64,
        uploading: bool,
    ) -> u64 {
        if base <= net::ACK_DELAY {
            return 0;
        }
        // Between the paired and startup ceilings a standby has no
        // independent wire clock. Keep its measured service as long as
        // a wire sample so the first resumed writes are still paced.
        let idle = if (downlink::PAIR_MAX_RATE..=startup::MAX_RATE).contains(&self.peak) {
            SERVICE_IDLE
        } else {
            DUPLEX_IDLE
        };
        if self
            .last_busy
            .is_some_and(|at| now.duration_since(at) > idle)
        {
            *self = Self::default();
        }
        let late = queue.is_some_and(|d| d > Duration::from_millis(6));
        if rate > 0 && late {
            self.last_busy = Some(now);
            // When a faster schedule fills the queue again the measured
            // delivery rate is a better ceiling than an earlier peak.
            let ceiling = if self.drained && uploading {
                rate
            } else {
                rate * 11 / 10
            };
            self.peak = self.peak.min(ceiling);
        }
        if self.last_busy.is_none() {
            return 0;
        }
        // An active upload can outlive the last download sample.
        // Expiring mid-flight would let a whole QUIC window queue up
        // before the receiver can report the next delivery rate.
        if uploading {
            self.last_busy = Some(now);
        }
        if !uploading || self.peak == 0 {
            self.peak = self.peak.max(rate);
        } else {
            self.peak += rate.saturating_sub(self.peak) / 8;
        }
        // Drain the first burst before giving bandwidth back to the
        // download. Missing receipts cannot prove that the queue drained.
        if !uploading || rate == 0 || late {
            self.drained = false;
        } else if queue.is_some_and(|d| d <= Duration::from_millis(2)) {
            // Our own pacing limits the samples. Let a busy, drained
            // path probe up gradually instead of fixing its ceiling at
            // the first (possibly partial) delivery interval.
            if self.drained && rate >= self.peak * 9 / 10 {
                self.peak += self.peak / 16;
            }
            self.drained = true;
        }
        let share = if self.drained { 95 } else { 85 };
        self.peak * share / 100
    }
}

struct GamePace {
    at: Instant,
    rate: u64,
    accepted: u64,
    load: GameLoad,
    large_bytes: u64,
    burst: bool,
}
impl GamePace {
    const INITIAL_FLIGHT: u64 = 12_000;
    const PROBE: u64 = 1_400;
    const BLOCK: u64 = crate::stream::GAME_BLOCK as u64;

    // A burst can fill a short uplink before the first RTT or loss signal.
    // Yield once on the shared file clock, then grow on receipts as usual.
    fn observe_datagrams(
        &mut self,
        base: Duration,
        now: Instant,
        bytes: u64,
        accepted: impl FnOnce() -> u64,
    ) {
        let age = now.saturating_duration_since(self.at);
        // Ignore a new signal accumulated while the file was idle. Once a
        // burst is active, sending a single paced block may take several
        // measurement periods. Keep that burst until the traffic subsides.
        let busy = (self.burst || age <= 2 * MEASURE_INTERVAL)
            && bytes.wrapping_sub(self.large_bytes) >= Self::BLOCK;
        if busy && !self.burst {
            let flight_rate = |n: u64| (n as f64 / base.as_secs_f64()) as u64;
            // A route close to the ordinary two-block floor has little
            // spare capacity. On fast routes yield at most four blocks.
            self.rate = if self.rate <= flight_rate(2 * Self::BLOCK + Self::PROBE) {
                self.rate.min(flight_rate(Self::BLOCK / 8))
            } else {
                (self.rate / 3).max(self.rate.saturating_sub(flight_rate(4 * Self::BLOCK)))
            };
            self.burst = true;
            self.at = now;
            self.accepted = accepted();
        } else if age >= MEASURE_INTERVAL {
            self.large_bytes = bytes;
            self.burst = busy;
        }
    }

    // Multiple application sockets can reserve their next blocks before
    // the first QUIC receipt. Raise the pace only on delivered bytes when
    // datagrams and the file are sharing the uplink.
    fn advance(
        &mut self,
        base: Duration,
        now: Instant,
        accepted: u64,
        upload: bool,
        delay: Option<Duration>,
    ) {
        let flight_rate = |bytes: u64| (bytes as f64 / base.as_secs_f64()) as u64;
        let bound = if !upload {
            base / 8
        } else if self.burst {
            net::ACK_DELAY.min(base / 6)
        } else if self.load != GameLoad::Quiet {
            net::ACK_DELAY.min(base / 4)
        } else {
            net::ACK_DELAY
        };
        self.rate = match delay {
            // A busy datagram connection can see the queue before the
            // next stream receipt. Leave room for controls and ACKs.
            _ if upload && self.load == GameLoad::Congested => flight_rate(Self::BLOCK / 8),
            Some(delay) if delay <= bound => {
                let mut step = self.rate / 4;
                let mut limit = startup::MAX_RATE;
                if upload && (self.burst || self.load == GameLoad::Shared) {
                    // Probe half as much while large datagrams are active.
                    let probe = if self.burst {
                        Self::PROBE / 2
                    } else {
                        Self::PROBE
                    };
                    let elapsed = now.duration_since(self.at).as_secs_f64();
                    let delivered =
                        (accepted.saturating_sub(self.accepted) as f64 / elapsed) as u64;
                    step = step.min(flight_rate(if delay > base / 8 {
                        probe
                    } else {
                        2 * probe
                    }));
                    limit = limit.min(
                        delivered
                            .saturating_add(flight_rate(Self::BLOCK))
                            .max(flight_rate(Self::INITIAL_FLIGHT)),
                    );
                }
                let rate = if upload {
                    self.rate.max(flight_rate(Self::BLOCK))
                } else {
                    self.rate
                };
                (rate + step).min(limit)
            }
            _ => {
                let floor = if upload && self.burst {
                    Self::BLOCK / 8
                } else {
                    2 * Self::BLOCK
                };
                (self.rate * 3 / 4).max(flight_rate(floor))
            }
        };
        self.at = now;
        self.accepted = accepted;
    }
}

pub struct Path {
    pub conn: Link,
    pub route: u64,
    pub standby: bool,
    pub queue_packets: u16,
    pub first_download: std::sync::Once,
    pub downloading: Arc<std::sync::atomic::AtomicBool>,
    pub download_rate: Arc<AtomicU64>,
    pub received_bulk_stripe: std::sync::atomic::AtomicBool,
    pub(crate) bulk_writer: tokio::sync::Mutex<()>,
    pub group: usize,
    pub label: String,
    pub window: Arc<AtomicU64>,
    pub flight: Arc<AtomicU64>,
    pub acknowledged: Arc<AtomicU64>,
    pub pace: Arc<AtomicU64>,
    pub peer_rate: Arc<startup::PeerRate>,
    pub service: Arc<AtomicU64>,
    pub other_uploads: Arc<AtomicU64>,
    pub other_openings: Arc<AtomicU64>,
    pub floor_us: Arc<AtomicU64>,
    pub return_offset_us: Arc<AtomicI64>,
    recent_flight: AtomicU64,
    upload_flight: AtomicU64,
    accepted: AtomicU64,
    receiver_us: AtomicU64,
    pub data: Arc<AtomicU64>,
    pub repairs: AtomicU64,
    pub estimate: RwLock<Estimate>,
    direction: direction::Direction,
    startup: startup::Startup,
    udp_empty: usize,
    client: bool,
    udp_active: std::sync::Once,
    ready: Mutex<Instant>,
    game_pace: Mutex<Option<GamePace>>,
    pub(crate) large_datagrams: std::sync::OnceLock<Arc<AtomicU64>>,
}
impl Path {
    pub fn new(
        conn: impl Into<Link>,
        group: usize,
        label: String,
        route: u64,
        standby: bool,
        queue_packets: u16,
    ) -> Arc<Self> {
        let conn = conn.into();
        let rtt = conn
            .quinn()
            .map_or(net::INITIAL_RTT, quinn::Connection::rtt)
            .max(Duration::from_micros(100));
        Arc::new(Self {
            direction: direction::Direction::default(),
            bulk_writer: Default::default(),
            startup: startup::Startup::default(),
            udp_empty: match &conn {
                Link::Direct(s) => s.datagram_send_buffer_space(),
                Link::Caddy(_) => 0,
            },
            client: conn
                .quinn()
                .is_some_and(|c| c.side() == quinn::Side::Client),
            udp_active: std::sync::Once::new(),
            ready: Mutex::new(Instant::now()),
            game_pace: Mutex::default(),
            large_datagrams: Default::default(),
            conn,
            route,
            standby,
            queue_packets,
            first_download: std::sync::Once::new(),
            downloading: Arc::default(),
            download_rate: Arc::default(),
            received_bulk_stripe: false.into(),
            group,
            label,
            window: Arc::new(AtomicU64::new(12000)),
            flight: Arc::default(),
            acknowledged: Arc::default(),
            pace: Arc::default(),
            peer_rate: Arc::default(),
            service: Arc::default(),
            other_uploads: Arc::default(),
            other_openings: Arc::default(),
            floor_us: Arc::default(),
            return_offset_us: Arc::new(AtomicI64::new(i64::MAX)),
            recent_flight: 0.into(),
            upload_flight: 0.into(),
            accepted: 0.into(),
            receiver_us: 0.into(),
            data: Arc::default(),
            repairs: 0.into(),
            estimate: RwLock::new(Estimate {
                rtt,
                loss: 0.,
                samples: 0,
                lossy_intervals: 0,
                idle_intervals: 0,
                gap_credit: wire::BLOCK as u64,
                recovery_bytes: 0,
                queue: 0.,
                rate: 4e6,
                unanswered: None,
                cwnd: 12000,
            }),
        })
    }
    // A striped file can fill the uplink without filling any individual
    // congestion window. Adjust the route once per measurement, even if
    // several application sockets are writing concurrently.
    fn game_rate(&self, paths: &[Arc<Path>], base: Duration, now: Instant) -> u64 {
        let mut clock = self.game_pace.lock();
        let accepted = || paths.iter().map(|p| p.accepted.load(Relaxed)).sum();
        let upload = paths.len() > 1 && self.client;
        let large_bytes = self.large_datagrams.get().map_or(0, |n| n.load(Relaxed));
        let pace = clock.get_or_insert_with(|| GamePace {
            at: now,
            rate: (GamePace::INITIAL_FLIGHT as f64 / base.as_secs_f64()) as u64,
            accepted: accepted(),
            large_bytes,
            burst: false,
            load: GameLoad::Shared,
        });
        if upload {
            pace.observe_datagrams(base, now, large_bytes, accepted);
        }
        if now.saturating_duration_since(pace.at) >= MEASURE_INTERVAL {
            let mut clear = false;
            let mut delay = Duration::ZERO;
            for p in paths {
                let e = *p.estimate.read();
                if e.stale_upload(upload, p.flight.load(Relaxed)) {
                    continue;
                }
                if e.loss >= 0.015 || (upload && e.silent()) {
                    clear = false;
                    break;
                }
                clear = true;
                delay = delay.max(e.rtt.saturating_sub(base));
            }
            pace.advance(base, now, accepted(), upload, clear.then_some(delay));
        }
        pace.rate
    }

    fn sending_rate(&self, other_upload: bool) -> u64 {
        let pace = self.pace.load(Relaxed);
        if pace != 0
            && let Link::Caddy(channel) = &self.conn
            && !other_upload
            && !channel.uploading()
        {
            return channel.solo_rate.load(Relaxed);
        }
        pace
    }

    pub fn received(&self, tick: u64, bytes: usize) {
        self.accepted.fetch_add(bytes as u64, Relaxed);
        self.receiver_us.fetch_max(tick, Relaxed);
    }
    // Only Quinn exposes transport acknowledgements. On Caddy paths use
    // confirmed, uniquely attributed application bytes. These receipts
    // must never be counted as QUIC ACKs.
    fn delivery_progress(&self) -> u64 {
        match &self.conn {
            Link::Direct(_) => self.acknowledged.load(Relaxed),
            Link::Caddy(_) => self.accepted.load(Relaxed),
        }
    }
    // The next measurement can still be a full interval away. Do not
    // repair from a stale silence sample after delivery has resumed.
    pub fn repair_estimate(&self) -> Estimate {
        let mut e = *self.estimate.read();
        if let Some((_, _, before)) = e.unanswered
            && self.delivery_progress() != before
        {
            e.unanswered = None;
        }
        e
    }
    pub fn spend_gap_credit(&self, bytes: usize) -> bool {
        self.estimate.write().spend_gap_credit(bytes)
    }

    pub fn repair_room(&self, bytes: usize, e: Estimate, pressure: bool) -> bool {
        // A healthy leg may already hold its entire scheduling credit.
        // Admit a bounded leading repair ahead of that work. A tail
        // without evidence of a hole only uses spare transport capacity.
        let window = self.window.load(Relaxed);
        let limit = if pressure {
            credit(window, e, true) + (window / 4).clamp(bytes as u64, 256 << 10)
        } else {
            window
        };
        self.flight.load(Relaxed) + bytes as u64 <= limit
    }
    pub fn udp_room(&self, bytes: usize, game: bool) -> bool {
        let rate = self.estimate.read().rate;
        self.udp_queue(bytes, game, rate).is_some()
    }
    fn udp_queue(&self, bytes: usize, game: bool, rate: f64) -> Option<usize> {
        let Link::Direct(s) = &self.conn else {
            return self.conn.active().then_some(0);
        };
        let space = s.datagram_send_buffer_space();
        let queued = self.udp_empty.saturating_sub(space);
        // Keep at most one fragmented message beyond the estimated service
        // budget. QUIC retains the final congestion and MTU checks.
        let limit = rate * if game { 0.002 } else { 0.012 };
        (space >= bytes && queued <= limit as usize + 4608).then_some(queued)
    }
    fn udp_rate(&self, e: Estimate) -> f64 {
        // A quiet path can retain the interactive rate floor while its
        // QUIC window shrinks. Charge each datagram at most one window
        // per RTT when ranking the next send, without delaying this one.
        if self.conn.quinn().is_some() && e.samples >= 48 {
            e.rate.min(e.cwnd.max(1) as f64 / e.rtt.as_secs_f64())
        } else {
            e.rate
        }
    }
    pub fn account_udp(&self, bytes: usize) {
        // Include full-size protection traffic, exclude routine controls.
        if bytes >= crate::stream::GAME_BLOCK / 4
            && let Some(total) = self.large_datagrams.get()
        {
            total.fetch_add(bytes as u64, Relaxed);
        }
        if let Some(conn) = self.conn.quinn() {
            self.udp_active
                .call_once(|| congestion::mark_datagrams(conn));
        }
        let now = Instant::now();
        let rate = self.udp_rate(*self.estimate.read());
        let duration = Duration::from_secs_f64(bytes as f64 / rate);
        let mut ready = self.ready.lock();
        *ready = ((*ready).max(now) + duration).min(now + Duration::from_millis(20));
    }
    pub fn udp_arrival(&self, now: Instant, bytes: usize, game: bool) -> Option<f64> {
        let e = *self.estimate.read();
        let queued = self.udp_queue(bytes, game, e.rate)?;
        let wait = self.ready.lock().saturating_duration_since(now);
        // A full QUIC window can leave messages queued even after the
        // local send clock has caught up. The two waits overlap.
        let backlog = queued as f64 / self.udp_rate(e);
        Some(self.urgent_cost(e, 0, 0) + wait.as_secs_f64().max(backlog))
    }
    pub fn status(&self) -> serde_json::Value {
        let Some(conn) = self.conn.quinn() else {
            return json!({"path":self.label,"remote":self.conn.remote_address(),"route":self.route,
                "transport":"caddy",
                "standby":self.standby,"rtt_us":self.estimate.read().rtt.as_micros(),
                "payload_tx":self.data.load(Relaxed),"accepted_bytes":self.accepted.load(Relaxed)});
        };
        let s = conn.stats();
        let e = *self.estimate.read();
        json!({"path":self.label,"uplink":self.group,"route":self.route,"remote":self.conn.remote_address(),"standby":self.standby,
            "outbound_extra_us":self.extra_us(),"rtt_us":e.rtt.as_micros(),"base_us":self.conn.min_rtt().as_micros(),
            "loss":e.loss,"queue_us":(e.queue*1e6) as u64,"flight":self.flight.load(Relaxed),
            "startup_bps":self.startup.rate()*8,"delivery_bps":self.service.load(Relaxed)*8,"accepted_bytes":self.accepted.load(Relaxed),
            "controller":congestion::snapshot(conn.congestion_state()),
            "cwnd":s.path.cwnd,"sent_packets":s.path.sent_packets,"lost_packets":s.path.lost_packets,
            "tx_bytes":s.udp_tx.bytes,"rx_bytes":s.udp_rx.bytes,"tx_batches":s.udp_tx.ios,"rx_batches":s.udp_rx.ios,
            "payload_tx":self.data.load(Relaxed),"protection_tx":self.repairs.load(Relaxed)})
    }
    // The external stack owns the transport window. Limit assignment using peer
    // delivery reports and real path probes, without inventing QUIC ACKs.
    async fn measure_records(&self, paths: &Paths, started: Instant) {
        let Link::Caddy(channel) = &self.conn else {
            return;
        };
        let mut losses = LossWindow::default();
        let mut last_lost = 0;
        let mut delivery = Delivery::default();
        let mut opening = FirstDownload::default();
        let mut probe = None;
        let mut confirmed = 0;
        let mut downlink = downlink::Downlink::default();
        let mut interval = tokio::time::interval(MEASURE_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            let now = Instant::now();
            let accepted = self.accepted.load(Relaxed);
            let progress = accepted != confirmed;
            if probe.is_none_or(|at| now.duration_since(at) >= Duration::from_millis(500)) {
                // Caddy can still accept writes after the return leg fails.
                // A missed probe only counts when data has also stopped
                // arriving. Reuse the normal path repair and standby logic.
                let stalled = probe.filter(|_| !progress && self.data.load(Relaxed) != 0);
                self.probe_direction(started, stalled);
                probe = Some(now);
                confirmed = accepted;
            }
            let stats = *channel.packet_stats.lock();
            let (sent, lost) = (stats.sent, stats.lost);
            let mut e = self.estimate.write();
            let packets = sent.saturating_sub(e.samples);
            let missing = lost.saturating_sub(last_lost);
            e.samples = sent;
            e.cwnd = stats.cwnd;
            // Use the handshake measurement until the first direction reply.
            // Keep the forwarding delay floor independent of transport RTT.
            if stats.rtt_us > 0 && channel.min_us.load(Relaxed) == u64::MAX {
                e.rtt = Duration::from_micros(stats.rtt_us);
            }
            last_lost = lost;
            if let Some(fraction) = losses.observe(packets.saturating_sub(missing), missing) {
                e.loss = fraction;
            }
            if progress {
                e.unanswered = None;
            }
            let rate = delivery.sample(now, self.receiver_us.load(Relaxed), accepted, e.rtt);
            self.service.store(rate, Relaxed);
            if rate > 0 {
                e.rate = rate as f64;
            }
            let window = ((e.rate * e.rtt.as_secs_f64()) as u64).clamp(64 << 10, 4 << 20);
            self.window.store(window, Relaxed);
            drop(e);
            if self.queue_packets > 0 {
                let base = self.conn.min_rtt();
                self.recent_flight
                    .store(delivery.recent_flight(now, base, rate), Relaxed);
                // Late receipts alone must not displace a sender that
                // already completed a substantial flight of writes.
                let sent = self.data.load(Relaxed);
                if !self.standby
                    && sent < OPENING_BYTES
                    && accepted < OPENING_BYTES
                    && base > net::ACK_DELAY
                    && channel.min_us.load(Relaxed) != u64::MAX
                    && !channel.slow_return.load(Relaxed)
                {
                    let uploaded = channel.uploaded.load(Relaxed);
                    let slow =
                        opening.slow(now, base, uploaded, accepted, self.flight.load(Relaxed));
                    if (slow || opening.upload_first(uploaded, sent))
                        && companions(&paths.0.read()).is_some()
                    {
                        channel.slow_return.store(true, Relaxed);
                    }
                }
                let uploading = channel.uploading()
                    || (self.standby
                        && companions(&paths.0.read())
                            .and_then(slow_sender)
                            .is_some_and(|c| c.uploading()));
                if base > net::ACK_DELAY {
                    let offset = self.return_offset_us.swap(i64::MAX, Relaxed);
                    let delay = self.return_queue_us(now, offset, base);
                    channel.return_queue_us.store(delay, Relaxed);
                }
                downlink.update(self, paths, channel, now, rate, uploading);
            }
        }
    }
    // After an upload-first handoff, standby MAX_DATA can still queue
    // behind primary uploads. On these routes only the downlink moves.
    fn uploading(&self, paths: &Paths, floor: Duration) -> bool {
        self.flight.load(Relaxed) >= wire::BLOCK as u64
            || (self.standby
                && floor > SHORT_RTT
                && companions(&paths.0.read())
                    .is_some_and(|[primary, _]| primary.flight.load(Relaxed) >= wire::BLOCK as u64))
    }
    fn sibling_uploads(&self, paths: &Paths) -> (u64, u64) {
        paths
            .0
            .read()
            .iter()
            .filter(|p| {
                p.group == self.group
                    && !std::ptr::eq(p.as_ref(), self)
                    && p.flight.load(Relaxed) >= wire::BLOCK as u64
            })
            .fold((0u64, 0), |(rate, opening), p| {
                let delivered = p.service.load(Relaxed);
                (
                    rate.saturating_add(delivered),
                    opening + u64::from(delivered == 0),
                )
            })
    }
    fn record_download(&self, paths: &Paths, mut active: bool, mut rate: u64) {
        // A download on the standby also queues ACKs for the primary
        // upload. Only the primary combines samples, so each connection
        // contributes its own wire bytes exactly once.
        if !self.standby
            && let Some([_, other]) = companions(&paths.0.read())
        {
            active |= other.downloading.load(Relaxed);
            rate = rate.saturating_add(other.download_rate.load(Relaxed));
        }
        self.download_rate.store(rate, Relaxed);
        self.downloading.store(active, Relaxed);
    }
    pub async fn measure(&self, routes: &congestion::Routes, paths: &Paths, started: Instant) {
        let Some(conn) = self.conn.quinn() else {
            return self.measure_records(paths, started).await;
        };
        let mut last = conn.stats();
        let mut delivery = Delivery::default();
        let mut datagrams = self.data.load(Relaxed);
        let mut acknowledged = self.acknowledged.load(Relaxed);
        let mut time = Instant::now();
        let mut meter = startup::Meter::default();
        let mut receive = downlink::ReceiveWindow::default();
        if self.queue_packets != 0 {
            let grant = receive.open(self.conn.min_rtt(), paths.striped());
            if grant > net::HANDSHAKE_WINDOW {
                conn.set_receive_window(grant.into());
            }
        }
        let (mut grant_start, mut grant_stats) = (time, last);
        let mut loss = LossWindow::default();
        let mut interval = tokio::time::interval(MEASURE_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            let now = Instant::now();
            let next = conn.stats();
            let interval_secs = now.duration_since(time).as_secs_f64().max(0.001);
            let rate = delivery.sample(
                now,
                self.receiver_us.load(Relaxed),
                self.accepted.load(Relaxed),
                next.path.rtt,
            );
            self.service.store(rate, Relaxed);
            let raw = self.conn.min_rtt();
            let floor = if self.queue_packets > 0 && raw <= SHORT_RTT {
                raw.max(Duration::from_micros(self.floor_us.load(Relaxed)))
            } else {
                raw
            };
            let bulk = received_bulk(&last, &next);
            let mut wire_bytes = bulk;
            if self.queue_packets > 0 {
                if raw > MEASURE_INTERVAL {
                    let (rate, openings) = self.sibling_uploads(paths);
                    self.other_uploads.store(rate, Relaxed);
                    self.other_openings.store(openings, Relaxed);
                }
                // Cache the current pipe without the idle peak or the 2 ms
                // burst allowance. Querying Quinn per stripe locks its driver.
                self.upload_flight
                    .store((rate as f64 * raw.as_secs_f64()) as u64, Relaxed);
                let flight = delivery.recent_flight(now, floor, rate);
                self.recent_flight.store(flight, Relaxed);
                // Let a clean, fast first burst request credit early. Keep
                // partial flights out of the sustained delivery estimate.
                if let Some(n) = bulk
                    && floor > MEASURE_INTERVAL
                    && next.path.rtt.saturating_sub(floor) < net::ACK_DELAY / 2
                    && n >= 3 * wire::BLOCK as u64
                    && let Some(window) = receive.probe(floor, n, now.duration_since(time))
                {
                    conn.set_receive_window(window.into());
                }
                // Count blocked reports and renewals over the same flight.
                // A late timer tick should not cost a whole extra interval.
                let elapsed = now.duration_since(grant_start);
                if floor <= MEASURE_INTERVAL || elapsed + net::ACK_DELAY / 2 >= floor {
                    let delivered = if grant_start == time {
                        bulk
                    } else {
                        received_bulk(&grant_stats, &next)
                    };
                    if let Some(n) = delivered {
                        let uploading = self.uploading(paths, floor);
                        // An upload can delay every renewal on a short link.
                        // Don't grow download credit to cover that queue.
                        let floor = if uploading && raw <= net::ACK_DELAY {
                            raw
                        } else if raw <= VERY_SHORT_RTT {
                            floor.min(raw + 2 * FLOOR_MARGIN)
                        } else {
                            floor
                        };
                        let mut feedback = receive_feedback(&grant_stats, &next, raw, floor);
                        if floor > MEASURE_INTERVAL && !uploading {
                            let fast = n as f64 > elapsed.as_secs_f64() * startup::MAX_RATE as f64;
                            feedback.observe_low(
                                Duration::from_micros(self.floor_us.load(Relaxed)),
                                fast || receive.opening(),
                            );
                        }
                        if let Some(window) =
                            receive.sample(feedback, n, elapsed.as_secs_f64().max(0.001), uploading)
                        {
                            conn.set_receive_window(window.into());
                        }
                    }
                    grant_start = now;
                    grant_stats = next;
                }
                // ACKs for a bulk upload can queue behind the download
                // even when the two use different sockets on one route.
                let stripe = self.received_bulk_stripe.swap(false, Relaxed);
                // Count busy UDP intervals containing a complete bulk stripe
                // even when upload ACKs depress the average datagram size.
                // Preserve the stricter rule for window and route decisions.
                if stripe && floor > MEASURE_INTERVAL && bulk.is_none() {
                    wire_bytes = stream_bytes(&last, &next);
                }
                let rate = (bulk.unwrap_or_default() as f64 / interval_secs) as u64;
                self.record_download(paths, stripe || bulk.is_some(), rate);
            } else {
                // Count the reverse stream on this connection only.
                // The next quiet sample clears the observation.
                self.download_rate.store(
                    (bulk.unwrap_or_default() as f64 / interval_secs) as u64,
                    Relaxed,
                );
            }
            self.report(&mut meter, wire_bytes, now.duration_since(time), paths);
            if let Some(rx) = bulk {
                routes.receiving(self, now, rx as f64 / interval_secs);
            }
            if self.client && self.udp_active.is_completed() {
                // Count only original payload on the datagram socket.
                // A handshake or MTU probe is not active gameplay.
                let sent = self.data.load(Relaxed);
                if sent.wrapping_sub(datagrams) >= GamePace::BLOCK
                    && (next.path.lost_bytes != last.path.lost_bytes
                        || next.path.rtt.saturating_sub(raw) > raw / 4)
                {
                    routes.note_datagram_pressure(self, now);
                }
                datagrams = sent;
            } else if self.client
                && self.queue_packets == 0
                && let Some(pace) = self.game_pace.lock().as_mut()
                && now.saturating_duration_since(pace.at) <= 2 * MEASURE_INTERVAL
            {
                // A paced upload can fill a route without filling any
                // single socket. Don't budget backups as if it were idle.
                pace.load = routes.game_upload(self, now, pace.rate);
            }
            let mut e = self.estimate.write();
            // Peer probes and repeated ACK ranges can still arrive
            // during a one-way outage. Count newly acknowledged bytes.
            let delivered = self.acknowledged.load(Relaxed);
            let good = delivered.wrapping_sub(acknowledged);
            acknowledged = delivered;
            if good != 0 {
                e.unanswered = None;
            } else if next.frame_tx.datagram != last.frame_tx.datagram
                || next.frame_tx.stream != last.frame_tx.stream
                || next.frame_tx.ping != last.frame_tx.ping
                || self.flight.load(Relaxed) > 0
            {
                e.pending(time, delivered);
            }
            let rtt = next.path.rtt.max(Duration::from_micros(100));
            let queue = rtt.saturating_sub(floor).as_secs_f64();
            e.rtt = rtt;
            e.cwnd = next.path.cwnd;
            e.queue = e.queue * 0.6 + queue * 0.4;
            let n = next
                .path
                .sent_packets
                .saturating_sub(last.path.sent_packets);
            e.samples += n;
            let missing = next.path.lost_bytes.saturating_sub(last.path.lost_bytes);
            e.account_delivery(good, missing);
            e.idle_intervals = if missing == 0 && next.frame_tx.stream == last.frame_tx.stream {
                e.idle_intervals.saturating_add(1)
            } else {
                0
            };
            if let Some(fraction) = loss.observe(good, missing) {
                e.loss = fraction;
                e.lossy_intervals = if missing as f64 >= 0.035 * (good as f64 + missing as f64) {
                    e.lossy_intervals.saturating_add(1)
                } else {
                    0
                };
            }
            let sample = good as f64 / interval_secs;
            let ceiling = next.path.cwnd as f64 / rtt.as_secs_f64();
            if good > 16000 {
                e.rate = (0.75 * e.rate + 0.25 * sample)
                    .max(sample)
                    .min(ceiling * 1.25)
                    .max(64000.);
            } else if n > 0 {
                e.rate = e.rate.min(ceiling.max(256000.));
            }
            last = next;
            time = now;
        }
    }
}

// One path has one QUIC window, irrespective of the number of application
// sockets. Reserve before assigning the offset to a path. A wire ACK or
// cancellation releases this credit independently of flow storage.
pub struct Flight<'a> {
    pub path: Arc<Path>,
    pub release: Option<Instant>,
    pub short_record: bool,
    bytes: u64,
    capacity: &'a Notify,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Wait {
    Capacity,
    Progress,
    Paced(Instant),
}

impl<'a> Flight<'a> {
    pub fn len(&self) -> usize {
        self.bytes as usize
    }
    pub fn extra(path: Arc<Path>, bytes: usize, capacity: &'a Notify) -> Self {
        path.flight.fetch_add(bytes as u64, Relaxed);
        Self {
            path,
            bytes: bytes as u64,
            release: None,
            short_record: false,
            capacity,
        }
    }
}

impl Drop for Flight<'_> {
    fn drop(&mut self) {
        self.path.flight.fetch_sub(self.bytes, Relaxed);
        // One released stripe can ordinarily satisfy one blocked
        // writer. Window growth separately wakes the full set.
        self.capacity.notify_one();
    }
}

// Before receipts arrive a Caddy write can leave the Rust queue while
// its bytes are still on the wire. Share the first flight only between
// independent routes with similar propagation times.
fn split_opening(paths: &[Arc<Path>], fastest: Duration) -> bool {
    fastest > MEASURE_INTERVAL
        && paths.iter().enumerate().all(|(i, p)| {
            !p.standby
                && p.queue_packets > 0
                && matches!(p.conn, Link::Caddy(_))
                && p.accepted.load(Relaxed) < wire::BLOCK as u64
                && p.estimate.read().rtt <= fastest + fastest / 3 + net::ACK_DELAY
                && paths[..i].iter().all(|q| q.route != p.route)
        })
}

fn credit(window: u64, estimate: Estimate, striped: bool) -> u64 {
    // A loss burst can collapse the transport window in under one RTT.
    // Do not put several more flights on a leg that is already behind.
    // For scattered loss on a clear path leave room for delayed receipts.
    if striped {
        let slack = if estimate.lossy_intervals >= 3 && estimate.queue < 0.003 {
            (window * 3).min(2 << 20)
        } else {
            (window / 2).min(1024 * 1024)
        };
        return window + slack;
    }
    let loss = estimate.loss;
    // A delivery receipt includes reassembly time. Leave one flight for
    // feedback and a bounded allowance for native retransmissions.
    window * 2 + (window as f64 * (loss * 35.).min(3.)) as u64
}

// A larger stripe participates in bulk scheduling, even when startup
// pacing splits it below the normal 8 KiB quantum.
pub const INTERACTIVE_MAX: usize = 2048;

// Keep a tiny remainder with its bulk stripe. On its own it would
// bypass the bulk clock as an interactive message.
fn with_tail(available: usize, target: usize) -> usize {
    if available <= target + INTERACTIVE_MAX {
        available
    } else {
        target
    }
}

// The application waits for each whole stripe. Aim for one ACK interval
// when the path has a rate bound. Otherwise fill the available slots.
fn stripe_size(available: usize, window: u64, rate_bound: Option<f64>) -> usize {
    let mut quantum = window as usize / 2;
    if let Some(rate) = rate_bound {
        // Amortize record headers on a slow route while keeping at
        // least four independent records in a sufficiently large flight.
        let interval = (rate * crate::net::ACK_DELAY.as_secs_f64()) as usize;
        quantum = quantum.min(interval.max((window as usize / 4).min(16 * 1024)));
    }
    let quantum = quantum.next_multiple_of(4096).max(8192);
    with_tail(available, quantum)
}

// Path attachment order is independent of the two roles.
fn siblings(paths: &[Arc<Path>]) -> Option<[&Path; 2]> {
    let [a, b] = paths else { return None };
    if a.route != b.route || a.standby == b.standby {
        return None;
    }
    Some(if a.standby { [b, a] } else { [a, b] })
}

fn companions(paths: &[Arc<Path>]) -> Option<[&Path; 2]> {
    siblings(paths).filter(|[a, b]| a.queue_packets != 0 && b.queue_packets != 0)
}

// Both connections are already established on the same route. Limit
// the lead over the in-order cursor while sharing a WebTransport
// download. Writes can finish before the peer receives their data.
fn companion_limit([primary, other]: [&Path; 2]) -> Option<u64> {
    // Use the delivery clock for both windows. A spare socket is
    // useful for downloads as soon as a complete record can be in
    // flight. On uploads, size the burst against the gateway's queue.
    // Share earlier when a download is also delaying upload ACKs.
    let left = primary.recent_flight.load(Relaxed);
    let right = other.recent_flight.load(Relaxed);
    let flight = left.saturating_add(right);
    let gateway = matches!(primary.conn, Link::Caddy(_));
    // Upload ACKs can wait behind a simultaneous download. Use the
    // already connected sibling only while the primary has exhausted
    // its striped credit. Leave room for short requests on the sibling.
    if !gateway && primary.downloading.load(Relaxed) {
        let window = primary.window.load(Relaxed);
        // A fresh sender can already fill the uplink. Only add the
        // sibling after a measured delivery flight outgrows the window.
        if window <= 2 * wire::BLOCK as u64
            && primary.upload_flight.load(Relaxed) > window.max(wire::BLOCK as u64)
            && other.flight.load(Relaxed) < wire::BLOCK as u64
            && primary.flight.load(Relaxed) >= window * 3 / 2
        {
            let base = primary.conn.min_rtt();
            if base > MEASURE_INTERVAL
                && base.abs_diff(other.conn.min_rtt()) <= base / 8
                && primary.service.load(Relaxed) > startup::MAX_RATE
            {
                return Some(16);
            }
        }
    }
    if let (Link::Caddy(channel), Link::Caddy(spare)) = (&primary.conn, &other.conn) {
        let base = primary.conn.min_rtt();
        // Two short connections can fill the same access queue.
        // Require delivery of four records per ACK interval before
        // sharing work. A confirmed gap still permits early repair.
        const SHARE_RATE: u64 =
            4 * wire::BLOCK as u64 * 1_000_000 / net::ACK_DELAY.as_micros() as u64;
        if base <= SHORT_RTT
            && primary.service.load(Relaxed) + other.service.load(Relaxed) < SHARE_RATE
            && !channel.gap_with_loss()
        {
            return None;
        }
        if base > SHORT_RTT {
            let skew = base.abs_diff(other.conn.min_rtt());
            if primary.startup.rate() != 0
                || channel.min_us.load(Relaxed) == u64::MAX
                || spare.min_us.load(Relaxed) == u64::MAX
                || skew > base / 4
            {
                return None;
            }
            let block = wire::BLOCK as u64;
            // The standby owns a record until the peer confirms delivery,
            // even when the gateway has already accepted the entire write.
            let pending = spare.reserved.load(Relaxed).max(other.flight.load(Relaxed));
            let accepted = primary.accepted.load(Relaxed);
            if accepted >= OPENING_BYTES {
                // A single receive queue can fill before a large flight
                // completes. Give the established sibling up to a quarter
                // of a measured flight, bounded to eight records.
                let rate = primary.service.load(Relaxed);
                if base <= MEASURE_INTERVAL && skew <= base / 8 && rate >= SHARE_RATE {
                    let pipe = (rate as f64 * base.as_secs_f64()) as u64;
                    if pipe >= OPENING_BYTES
                        && pending < (pipe / 4).min(8 * block)
                        && other.estimate.read().loss == 0.
                    {
                        return Some(128);
                    }
                }
                // Otherwise reserve the standby for a genuine stall.
                // Reordering alone is common with parallel streams.
                if !channel.gap_with_loss() || primary.window.load(Relaxed) < 4 * block {
                    return None;
                }
                if base <= MEASURE_INTERVAL {
                    // Budget three quarters of a confirmed flight, up to six
                    // records. Leave one opportunity on a slower path.
                    return (rate > startup::MAX_RATE
                        && pending
                            < ((rate as f64 * base.as_secs_f64() * 0.75) as u64)
                                .clamp(block, 6 * block))
                    .then_some(32);
                }
                return Some(128);
            }
            if skew > base / 8 {
                return None;
            }
            // These two connections share a bottleneck. Let one ACK
            // clock learn its capacity. Only a primary cut can put a
            // record on the standby before the first receipts arrive.
            return (primary.estimate.read().loss > 0.
                && other.estimate.read().loss == 0.
                && pending < block)
                .then_some(32);
        }
    }
    let queue = if gateway
        && primary.conn.min_rtt() <= VERY_SHORT_RTT
        && other.conn.min_rtt() <= VERY_SHORT_RTT
    {
        // A single sender with a sub-record flight can saturate its
        // driver after an upload. Let the peer use both established
        // connections at the half-record mark on short routes.
        // If both paths are carrying bulk data, a partial renewal
        // should not immediately put the second connection back to sleep.
        if left.min(right) >= wire::BLOCK as u64 / 16 {
            wire::BLOCK as u64 / 4
        } else {
            wire::BLOCK as u64 / 2
        }
    } else if gateway {
        wire::BLOCK as u64
    } else if primary.downloading.load(Relaxed) || other.downloading.load(Relaxed) {
        // An upload can be stuck below one record while ACKs wait
        // behind a download. On very short paths a second socket with
        // a full record of credit can already help.
        if (1..=VERY_SHORT_RTT.as_micros() as u64).contains(&primary.floor_us.load(Relaxed)) {
            wire::BLOCK as u64
        } else {
            u64::from(primary.queue_packets) * 500
        }
    } else {
        u64::from(primary.queue_packets) * 1500
    };
    // Two fresh windows can fill a low-rate LAN queue. Wait for the
    // regular delivery sample or two MiB of confirmed progress there.
    // On longer routes both windows still need a chance to start.
    let opening = gateway
        && primary.startup.rate() == 0
        && if primary.conn.min_rtt() <= VERY_SHORT_RTT {
            flight == 0 && primary.accepted.load(Relaxed) >= 2 * OPENING_BYTES
        } else {
            flight == 0
                || primary
                    .accepted
                    .load(Relaxed)
                    .min(other.accepted.load(Relaxed))
                    < 4 * OPENING_BYTES
        };
    // After a pause the delivery sample can expire while the standby
    // still has a full queue of transport credit. Let the two upload
    // sockets compete without changing either congestion window.
    let resume = !gateway && other.window.load(Relaxed) > queue;
    // A partial record consumes a whole sequence number. On a large
    // download a gap can hold back the delivery cursor for several
    // flights. Never exceed the receiver's selective receipt capacity.
    let lead = if gateway && flight > 32 * wire::BLOCK as u64 {
        crate::stream::SELECTIVE as u64
    } else {
        128
    };
    ((flight > queue || opening || resume)
        && [primary, other].iter().all(|p| match &p.conn {
            Link::Caddy(_) => p.conn.min_rtt() <= SHORT_RTT,
            Link::Direct(_) => p.estimate.read().rtt <= SHORT_RTT * 2,
        }))
    .then_some(lead)
}

// Move only new bulk download records. Existing writes and the upload
// stay on their connection. Both the pacing estimator and the actual
// sender must see the primary's upload.
fn slow_sender([primary, _]: [&Path; 2]) -> Option<&crate::server::caddy::Channel> {
    let Link::Caddy(channel) = &primary.conn else {
        return None;
    };
    // Pending primary writes can complete during a switch. Once their
    // receipts catch up the standby no longer has sole priority.
    (channel.slow_return.load(Relaxed) && primary.accepted.load(Relaxed) < OPENING_BYTES)
        .then_some(channel)
}

#[derive(Default)]
pub struct Paths(pub RwLock<Vec<Arc<Path>>>);
impl Paths {
    pub fn striped(&self) -> bool {
        // A silent WebTransport entrance stops taking bulk stripes
        // before its session is retired. Let the surviving sender hear
        // the receive rate while it carries the whole download.
        self.0
            .read()
            .iter()
            .filter(|p| !p.standby && (p.queue_packets == 0 || !p.estimate.read().silent()))
            .nth(1)
            .is_some()
    }

    // For a latency-sensitive datagram, only use a second connection
    // when a bulk write can be blocking one of the two senders. Never
    // wait for the path list or send an extra copy on a different route.
    pub fn busy_companion(&self, path: &Arc<Path>) -> Option<Arc<Path>> {
        let paths = self.0.try_read()?;
        let pair = companions(&paths)?;
        if pair
            .iter()
            .all(|p| p.flight.load(Relaxed) < wire::BLOCK as u64)
        {
            return None;
        }
        let index = paths.iter().position(|p| Arc::ptr_eq(p, path))?;
        Some(paths[1 - index].clone())
    }

    pub fn assign_small<'a>(
        &self,
        bytes: usize,
        ordered: bool,
        capacity: &'a Notify,
    ) -> std::result::Result<Flight<'a>, Wait> {
        // A delay step can leave several flights waiting inside Quinn on
        // one leg. Bound new ordered writes by the live window. Keep a
        // second flight for delayed ACKs. Repairs and FIN never wait here.
        self.select(bytes, true, &[], |p| {
            if ordered
                && bytes > 0
                && p.conn.webtransport_client()
                && p.flight.load(Relaxed) >= 2 * p.window.load(Relaxed)
                && short_ordered_rtt(p.conn.min_rtt())
            {
                return false;
            }
            // Session::attach retires disconnected paths. Avoid locking
            // both QUIC drivers just to rank two busy file paths.
            p.queue_packets > 0 || p.conn.active()
        })
        .map(|p| Flight::extra(p, bytes, capacity))
        .ok_or(Wait::Capacity)
    }

    pub fn assign<'a>(
        &self,
        bytes: usize,
        finishing: bool,
        ahead: u64,
        game: bool,
        capacity: &'a Notify,
    ) -> std::result::Result<Flight<'a>, Wait> {
        if bytes <= INTERACTIVE_MAX {
            return self.assign_small(bytes, false, capacity);
        }
        let paths = self.0.read();
        let pair = companions(&paths);
        let shared_clock = pair.and_then(downlink::shared);
        let lead = shared_clock
            .map(|_| 16)
            .or_else(|| pair.and_then(companion_limit));
        let share = lead.is_some();
        let slow = pair.and_then(slow_sender);
        let prefer_standby = slow.is_some() && !share;
        let shared_sender = share && matches!(paths[0].conn, Link::Caddy(_));
        if shared_sender && lead.is_some_and(|limit| ahead >= limit) {
            return Err(Wait::Progress);
        }
        let shared_window = shared_sender
            && shared_clock.is_none()
            && pair.is_some_and(|[primary, _]| primary.conn.min_rtt() > SHORT_RTT);
        let striped = share || paths.iter().filter(|p| !p.standby).nth(1).is_some();
        // A companion socket on the same path cannot go around a
        // congested queue. Give the primary time for local recovery.
        let rounds = if striped { 2 } else { 4 };
        let independent = striped && !share && !game;
        // After an outage, fresh ACKs can belong to old retransmissions.
        // Use a responding sibling until the remaining burst fits in
        // the live window. Idle samples release the hold even when
        // the window has not yet reached two small stripes.
        let available = |p: &Path, e: Estimate| {
            let draining = independent
                && e.loss >= 0.25
                && e.idle_intervals < 4
                && p.window.load(Relaxed) < e.recovery_bytes.max(downlink::PACED_BLOCK as u64);
            !draining && !e.no_feedback(rounds)
        };
        // Session::attach removes the path when its readers end. Probing
        // close_reason here would lock every QUIC driver twice per stripe.
        // A racing close is handled by the write and the repair ledger.
        let lowest_rtt_path = paths
            .iter()
            .filter(|p| p.standby == prefer_standby || share)
            .filter_map(|p| {
                let e = *p.estimate.read();
                available(p, e).then_some((e.rtt, p))
            })
            .min_by_key(|(rtt, _)| *rtt);
        let fastest = lowest_rtt_path.map(|(rtt, _)| rtt);
        let opening = striped && !share && fastest.is_some_and(|t| split_opening(&paths, t));
        let short_upload = share && !shared_sender && fastest.is_some_and(|t| t <= net::ACK_DELAY);
        let duplex = short_upload && pair.is_some_and(|[p, _]| p.downloading.load(Relaxed));
        let reserved = if game {
            Self::game_routes(&paths)
        } else {
            None
        };
        let (path, _, used, size, mut pace) = paths
            .iter()
            .filter_map(|p| {
                if fastest.is_some() && p.standby != prefer_standby && !share {
                    return None;
                }
                let mut e = *p.estimate.read();
                let flight = p.flight.load(Relaxed);
                let window = p.window.load(Relaxed);
                // Avoid feeding time spent behind our own writes back into
                // a larger staging window. Leave four records of headroom
                // beyond the measured propagation pipe on each sibling.
                let window = if shared_sender {
                    let pipe = (e.rate * p.conn.min_rtt().as_secs_f64()) as u64;
                    window.min(pipe + 4 * wire::BLOCK as u64)
                } else {
                    window
                };
                // Delivery on a high-latency leg can strand many earlier
                // fast-path arrivals. Give it shorter stripes and less
                // work beyond one transport flight.
                let distant =
                    fastest.is_some_and(|t| e.rtt > t + (t / 3).max(Duration::from_millis(8)));
                // Once EOF is staged, avoid making the last bytes wait
                // for a much longer route to complete another flight.
                if distant && finishing {
                    return None;
                }
                // An overloaded leg can hold up several full flights
                // from a healthy sibling. Leave its probes running and
                // resume striping as soon as the queue drains or the
                // faster routes stop answering. Do not idle a longer
                // route that delivers more than the low-latency one.
                let delivered = p.service.load(Relaxed);
                if distant
                    && independent
                    && e.samples >= 48
                    && e.queue > (e.rtt.as_secs_f64() / 4.).max(0.008)
                    && lowest_rtt_path.is_some_and(|(t, other)| {
                        e.rtt > t * 2 && delivered < other.service.load(Relaxed)
                    })
                {
                    return None;
                }
                let mut limit = if distant {
                    window * 5 / 4
                } else {
                    credit(window, e, striped)
                };
                // An upload receipt measures a full round and at least
                // one block. A slow entrance may have a much larger
                // transport window than it can actually deliver.
                let delivered = delivered as f64;
                let long_upload = striped
                    && !share
                    && p.queue_packets > 0
                    && p.conn.quinn().is_some()
                    && e.rtt > MEASURE_INTERVAL;
                let slow_leg =
                    long_upload && delivered > 0. && delivered <= startup::MAX_RATE as f64;
                if slow_leg && e.queue >= net::ACK_DELAY.as_secs_f64() {
                    let pipe = (delivered * e.rtt.as_secs_f64()) as u64;
                    limit = limit.min(pipe * 5 / 4 + downlink::PACED_BLOCK as u64);
                }
                // On measured long paths, a cut can leave most of a
                // flight inside quic-go. Keep one record ready on the
                // affected sender while its companion can still progress.
                let outstanding = if shared_window && let Link::Caddy(c) = &p.conn {
                    c.reserved.load(Relaxed).saturating_sub(flight)
                } else {
                    0
                };
                if shared_window && e.loss > 0. && e.cwnd != 0 {
                    limit = limit.min(e.cwnd.saturating_sub(outstanding) + wire::BLOCK as u64);
                }
                if !striped
                    && p.queue_packets > 0
                    && matches!(p.conn, Link::Caddy(_))
                    && p.conn.min_rtt() > net::ACK_DELAY
                {
                    // A successful Write already fed the QUIC sender. Only
                    // stage enough to keep its next packet train busy.
                    let queued = (e.rate * net::ACK_DELAY.as_secs_f64()) as u64;
                    limit = limit.min(queued + 4 * wire::BLOCK as u64);
                }
                // A full upload queue can starve MAX_DATA for the download.
                // Keep one record plus a partial renewal beyond the pipe.
                if duplex {
                    let pipe = p.upload_flight.load(Relaxed);
                    if pipe != 0 {
                        limit = limit.min(pipe + 3 * wire::BLOCK as u64 / 2);
                    }
                }
                // Full-duplex uploads need room for acknowledgements, but
                // staging several additional windows after a loss can hold
                // the next request on the same TCP socket behind them.
                if !striped && p.queue_packets > 0 && p.downloading.load(Relaxed) {
                    let base = p.conn.min_rtt();
                    if base > net::ACK_DELAY && base <= SHORT_RTT {
                        limit = limit.min(window.max(2 * wire::BLOCK as u64));
                    }
                }
                // Time reserved before a paced write also consumes credit.
                // Avoid stacking several flights on the same wakeup.
                let mut clock = shared_clock.map_or_else(
                    || p.sending_rate(p.standby && slow.is_some_and(|c| c.uploading())),
                    |(_, rate)| rate,
                );
                let narrow = p.queue_packets > 0
                    && matches!(p.conn, Link::Caddy(_))
                    && clock <= startup::MAX_RATE;
                if narrow && clock == 0 {
                    // Account for startup spacing before admitting the first
                    // flight. A later clamp cannot unqueue those reservations.
                    clock = p.cold_pace() * 83 / 100;
                }
                if clock != 0 {
                    let rounds = if shared_clock.is_some() {
                        0.25
                    } else if narrow {
                        0.75
                    } else {
                        2.
                    };
                    limit =
                        limit.min((clock as f64 * e.rtt.as_secs_f64() * rounds).max(8192.) as u64);
                }
                if flight >= limit || (fastest.is_some() && !available(p, e)) {
                    return None;
                }
                // During startup the live window can grow several times before
                // the next periodic delivery sample. Use its ACK clock now.
                let pace = window as f64 / e.rtt.as_secs_f64();
                e.rate = if delivered > 0. {
                    delivered.clamp(pace * 0.5, pace * 1.25)
                } else {
                    e.rate.clamp(pace * 0.8, pace * 1.25)
                };
                // Splitting an unpaced write across streams adds a receipt
                // and makes the first flight look application-limited.
                // Paced, striped and short paths still use their own clocks.
                let size = if p.queue_packets > 0
                    && matches!(p.conn, Link::Caddy(_))
                    && window >= wire::BLOCK as u64
                    && if p.conn.min_rtt() <= SHORT_RTT {
                        delivered > startup::MAX_RATE as f64
                    } else {
                        !striped && clock == 0 && p.startup.rate() == 0
                    } {
                    bytes
                } else {
                    // A whole record on a slower leg can hold up later
                    // data from every entrance. Before the first full
                    // receipt only adjust stripe size, not admission.
                    let opening_leg =
                        long_upload && delivered == 0. && e.rate <= startup::MAX_RATE as f64;
                    stripe_size(
                        bytes,
                        if distant { window / 4 } else { window },
                        (!striped || slow_leg || opening_leg).then_some(e.rate),
                    )
                };
                // Limit the first block to quarter-block stripes to let the
                // scheduler revisit all available paths before the next round.
                let size = if opening {
                    with_tail(size, downlink::PACED_BLOCK)
                } else {
                    size
                };
                let cost = if opening {
                    let pending = flight + p.data.load(Relaxed);
                    let fill = (pending + size as u64) as f64 / wire::BLOCK as f64;
                    let extra = if pending >= (wire::BLOCK - INTERACTIVE_MAX) as u64 {
                        1.
                    } else {
                        0.
                    };
                    e.rtt.as_secs_f64() * (0.5 + 0.5 * fill + extra + e.loss) + e.queue
                } else if shared_window {
                    // Prefer the lighter queue on a shared route.
                    // Copies don't earn a receipt on either path. Bound
                    // their influence to one window on long-lived sessions.
                    let window = e.cwnd.max(wire::BLOCK as u64);
                    (flight + outstanding.min(window)) as f64 / window as f64
                } else if shared_sender || short_upload {
                    flight as f64
                } else {
                    e.cost(flight, size, false)
                };
                // Leave the quickest direction to active game traffic when
                // several other entrances can carry the stream. A penalty
                // lets bulk use it again if the alternatives fall behind.
                let cost = if reserved.is_some_and(|routes| routes.contains(&p.route)) {
                    cost + e.rtt.as_secs_f64() / 2.
                } else {
                    cost
                };
                Some((p, cost, flight, size, clock))
            })
            .min_by(|a, b| a.1.total_cmp(&b.1))
            .ok_or(Wait::Capacity)?;
        let gateway_clock = pace != 0 && matches!(path.conn, Link::Caddy(_));
        if pace == 0 {
            pace = path.cold_pace();
        }
        // If the train yielded no usable sample a slow handshake
        // still warns that the pacer burst may fill this link.
        // Space the initial stripes on a single path. The live
        // transport clock supersedes this hint within a few flights.
        if pace == 0 && !striped && path.delivery_progress() < 64 * 1024 {
            let rtt = path.estimate.read().rtt;
            let floor = path.conn.min_rtt();
            let spread = rtt.saturating_sub(floor);
            // Use the same delayed-ACK allowance as the first wire
            // flight, only for uploads to a queue-reporting gateway.
            let delayed_ack =
                path.queue_packets > 0 && floor > net::ACK_DELAY && path.conn.quinn().is_some();
            let allowance = if delayed_ack {
                2 * net::ACK_DELAY
            } else {
                net::ACK_DELAY
            };
            if spread > allowance {
                let packet = path.conn.max_datagram_size();
                let rate = congestion::initial_rate(packet as u64, spread, delayed_ack);
                pace = rate.max(path.window.load(Relaxed) as f64 / rtt.as_secs_f64()) as u64;
            }
        }
        // Keep record serialization short on a narrow gateway. A shared
        // slot lets the next connection packetize while this one drains.
        let mut short_record = false;
        let size = if gateway_clock && pace <= startup::MAX_RATE {
            let block = if shared_clock.is_some() {
                downlink::PACED_BLOCK
            } else {
                downlink::record_size(pace)
            };
            short_record = block < downlink::PACED_BLOCK;
            with_tail(size, block)
        } else if pace != 0 && !gateway_clock {
            let packet = path.conn.max_datagram_size().saturating_sub(24);
            let run = 3 * packet.max(1024);
            with_tail(size, run)
        } else {
            size
        };
        let mut owner = shared_clock.map_or(path.as_ref(), |(primary, _)| primary);
        let mut upload = None;
        if game && let Some((primary, base)) = Self::short_game_route(&paths) {
            owner = primary;
            let limit = primary.game_rate(&paths, base, Instant::now());
            if pace == 0 || pace > limit {
                pace = limit;
            }
            if paths.len() > 1 && primary.client {
                upload = Some(base);
            }
        }
        // Reserve a clock slot and byte credit together. Two sockets may
        // race for the same final stripe. A paced wait owns neither.
        let reserve = || {
            path.flight
                .compare_exchange(used, used + size as u64, Relaxed, Relaxed)
                .map_err(|_| Wait::Capacity)
        };
        let release = if pace == 0 {
            reserve()?;
            None
        } else {
            let now = Instant::now();
            let horizon = now + 2 * path.estimate.read().rtt;
            let mut ready = owner.ready.lock();
            // Clamping a whole upload backlog to the same deadline turns
            // it into a burst. Queue half a flight and renew halfway through.
            if let Some(base) = upload
                && *ready > now + base / 2
            {
                return Err(Wait::Paced(*ready - base / 4));
            }
            reserve()?;
            let slot = (*ready).clamp(now, horizon);
            *ready = slot + Duration::from_secs_f64(size as f64 / pace as f64);
            Some(slot)
        };
        Ok(Flight {
            release,
            short_record,
            path: path.clone(),
            bytes: size as u64,
            capacity,
        })
    }
    // The game datagram session has separate transport queues. Keep the
    // shortest route and, where possible, its backup clear of stream bursts.
    // Leave at least two independent routes at normal cost.
    fn game_routes(paths: &[Arc<Path>]) -> Option<[u64; 2]> {
        if paths.len() < 3 || !Self::independent(paths) {
            return None;
        }
        let first = paths.iter().min_by_key(|p| p.conn.min_rtt())?;
        let second = if paths.len() >= 4 {
            paths
                .iter()
                .filter(|p| p.route != first.route)
                .min_by_key(|p| p.conn.min_rtt())?
        } else {
            first
        };
        Some([first.route, second.route])
    }
    fn independent(paths: &[Arc<Path>]) -> bool {
        paths
            .iter()
            .enumerate()
            .all(|(i, p)| !p.standby && paths[..i].iter().all(|q| q.route != p.route))
    }
    // Companion sockets share the physical route. Give them one clock
    // and one measured flight, not a separate allowance per socket.
    fn short_game_route(paths: &[Arc<Path>]) -> Option<(&Path, Duration)> {
        let first = paths.first()?;
        if paths.iter().any(|p| p.route != first.route) {
            return None;
        }
        let base = paths
            .iter()
            .map(|p| p.conn.min_rtt())
            .filter(|&rtt| rtt <= MEASURE_INTERVAL)
            .max()?;
        (base > net::ACK_DELAY).then_some((first, base))
    }

    // Only healthy bulk routes can grant a loan. When game traffic
    // has a reserved path, a loss on one file route must not cancel
    // the other route's independent delivery credit.
    pub fn game_window(&self, shared: bool) -> Option<usize> {
        let paths = self.0.read();
        if paths.is_empty() {
            return None;
        }
        if let Some((primary, base)) = Self::short_game_route(&paths) {
            let upload = paths.len() > 1 && primary.client;
            let mut healthy = false;
            for p in paths.iter() {
                // A single low handshake sample may precede a full ACK.
                // Require a sibling to corroborate even that correction.
                let own = p.conn.min_rtt();
                let floor = own.max(base.min(own + net::ACK_DELAY));
                let e = *p.estimate.read();
                if e.silent() {
                    return None;
                }
                if e.stale_upload(upload, p.flight.load(Relaxed)) {
                    continue;
                }
                let tolerance = if upload && !shared {
                    (floor / 4).max(net::ACK_DELAY)
                } else {
                    floor / 4
                };
                if e.loss >= 0.015 || e.rtt > floor + tolerance {
                    return None;
                }
                healthy = true;
            }
            if !healthy {
                return None;
            }
            let flight = (base.as_secs_f64() * startup::MAX_RATE as f64).round() as usize;
            return Some(flight.min(2 * wire::BLOCK));
        }
        let reserved = Self::game_routes(&paths);
        let multiple = reserved.is_some()
            || (paths.len() == 2
                && Self::independent(&paths)
                && paths.iter().all(|p| matches!(p.conn, Link::Caddy(_))));
        let mut window = None;
        for p in paths.iter() {
            if reserved.is_some_and(|routes| routes.contains(&p.route)) {
                continue;
            }
            let e = *p.estimate.read();
            let base = p.conn.min_rtt();
            if base <= MEASURE_INTERVAL || e.rtt > base + base / 4 || e.loss >= 0.015 || e.silent()
            {
                if reserved.is_some() {
                    continue;
                }
                return None;
            }
            // Leave at least half of each measured transport window for
            // other traffic. Parallel sockets on one route add no credit.
            let allowance = if reserved.is_some() {
                (base / 12).min(net::ACK_DELAY).as_secs_f64()
            } else {
                0.004
            };
            let available = window.get_or_insert(0);
            if multiple && (!shared || reserved.is_some()) && e.queue < allowance {
                *available += (e.cwnd / 2).min(2 * wire::BLOCK as u64) as usize;
            }
        }
        window
    }

    pub fn datagram(&self, bytes: usize, game: bool, except: &[usize]) -> Option<Arc<Path>> {
        let now = Instant::now();
        self.0
            .read()
            .iter()
            .filter(|p| !except.contains(&p.conn.stable_id()) && p.conn.active())
            .filter_map(|p| Some((p, p.udp_arrival(now, bytes, game)?)))
            .min_by(|a, b| a.1.total_cmp(&b.1))
            .map(|(p, _)| p.clone())
    }
    pub fn choose(&self, bytes: usize, urgent: bool, except: &[&Path]) -> Option<Arc<Path>> {
        self.select(bytes, urgent, except, |p| p.conn.active())
    }
    fn select(
        &self,
        bytes: usize,
        urgent: bool,
        except: &[&Path],
        available: impl Fn(&Path) -> bool,
    ) -> Option<Arc<Path>> {
        let paths = self.0.read();
        let eligible = |p: &Path| !except.iter().any(|used| std::ptr::eq(*used, p));
        // One direct route can have a second socket to protect small
        // exchanges. Do not let two bulk controllers fill the same queue.
        let primary = !urgent
            && paths.iter().any(|p| {
                !p.standby && eligible(p) && !p.estimate.read().silent() && p.conn.active()
            });
        paths
            .iter()
            .filter(|p| !p.standby || !primary)
            .filter(|p| eligible(p) && available(p))
            .map(|p| {
                let shared = except.iter().any(|prior| prior.route == p.route);
                let e = *p.estimate.read();
                let flight = p.flight.load(Relaxed);
                let mut cost = if urgent {
                    p.urgent_cost(e, flight, bytes)
                } else {
                    e.cost(flight, bytes, false)
                };
                if urgent && let Link::Caddy(channel) = &p.conn {
                    let pending = channel.ordered_pending.load(Relaxed);
                    if pending > 0 && e.cwnd > 0 {
                        // Within a window prefer the less occupied path on a
                        // close call. Each excess window costs another RTT.
                        let fill = pending as f64 / e.cwnd as f64;
                        cost += e.rtt.as_secs_f64() * ((fill - 1.0).max(0.0) + fill.min(1.0) / 8.0);
                    }
                }
                if shared {
                    cost += e.rtt.as_secs_f64().max(0.020);
                }
                (p, cost)
            })
            .min_by(|a, b| a.1.total_cmp(&b.1))
            .map(|(p, _)| p.clone())
    }
    pub fn status(&self) -> Vec<serde_json::Value> {
        self.0.read().iter().map(|p| p.status()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_file_path(route: u64, ms: u64, packets: u16) -> Arc<Path> {
        let ingress =
            crate::server::caddy::Ingress::new("127.0.0.1:443".parse().unwrap(), |_| true, None);
        ingress.channel.min_us.store(ms * 1000, Relaxed);
        let p = Path::new(
            ingress.channel.clone(),
            0,
            "test".into(),
            route,
            false,
            packets,
        );
        p.estimate.write().rtt = Duration::from_millis(ms);
        p.window.store(256 << 10, Relaxed);
        p
    }

    #[test]
    fn only_busy_siblings_use_the_same_uplink_budget() {
        let path = test_file_path(1, 100, 256);
        let sibling = test_file_path(2, 100, 256);
        let mut separate = test_file_path(3, 100, 256);
        Arc::get_mut(&mut separate).unwrap().group = 1;
        for p in [&path, &sibling, &separate] {
            p.service.store(5_000_000, Relaxed);
            p.flight.store(512 << 10, Relaxed);
        }
        let paths = Paths::default();
        paths
            .0
            .write()
            .extend([path.clone(), sibling.clone(), separate.clone()]);
        assert_eq!(path.sibling_uploads(&paths), (5_000_000, 0));
        assert_eq!(separate.sibling_uploads(&paths), (0, 0));
        sibling.service.store(0, Relaxed);
        assert_eq!(path.sibling_uploads(&paths), (0, 1));
        assert_eq!(separate.sibling_uploads(&paths), (0, 0));
        sibling.flight.store(0, Relaxed);
        assert_eq!(path.sibling_uploads(&paths), (0, 0));
    }

    #[test]
    fn a_queued_distant_route_yields_only_while_a_faster_route_responds() {
        let paths = Paths::default();
        let capacity = Notify::new();
        let fast = test_file_path(1, 22, 256);
        let slow = test_file_path(2, 56, 256);
        fast.service.store(8_000_000, Relaxed);
        slow.service.store(2_000_000, Relaxed);
        paths.0.write().extend([fast.clone(), slow.clone()]);
        let assign = || paths.assign(wire::BLOCK, false, 0, false, &capacity);
        // A long propagation delay alone is no reason to lose capacity.
        fast.flight.store(512 << 10, Relaxed);
        assert_eq!(assign().unwrap().path.route, 2);
        {
            let mut e = slow.estimate.write();
            e.samples = 120;
            e.rtt = Duration::from_millis(126);
            e.queue = 0.070;
        }
        assert!(matches!(assign(), Err(Wait::Capacity)));
        // A longer route can carry most of an upload. Do not idle it
        // because a lower-rate route answers its small requests faster.
        slow.service.store(12_000_000, Relaxed);
        assert_eq!(assign().unwrap().path.route, 2);
        slow.service.store(2_000_000, Relaxed);
        fast.flight.store(0, Relaxed);
        assert_eq!(assign().unwrap().path.route, 1);
        fast.estimate
            .write()
            .pending(Instant::now() - Duration::from_secs(1), 0);
        assert_eq!(assign().unwrap().path.route, 2);
        fast.estimate.write().unanswered = None;
        fast.flight.store(512 << 10, Relaxed);
        slow.estimate.write().queue = 0.002;
        assert_eq!(assign().unwrap().path.route, 2);
    }

    #[test]
    fn a_collapsed_file_route_must_drain_before_taking_new_stripes() {
        let paths = Paths::default();
        let capacity = Notify::new();
        let first = test_file_path(1, 50, 0);
        let second = test_file_path(2, 100, 0);
        paths.0.write().extend([first.clone(), second.clone()]);
        let assign = || paths.assign(wire::BLOCK, false, 0, false, &capacity);
        first.window.store(6 << 10, Relaxed);
        first.estimate.write().loss = 0.6;
        second.flight.store(512 << 10, Relaxed);
        assert!(matches!(assign(), Err(Wait::Capacity)));
        first.estimate.write().idle_intervals = 4;
        assert_eq!(assign().unwrap().path.route, 1);
        first.estimate.write().idle_intervals = 0;
        first.window.store(32 << 10, Relaxed);
        assert_eq!(assign().unwrap().path.route, 1);
        // A handful of ACKs can reopen the window while the rest of
        // the old flight is still ahead of any new application data.
        first.estimate.write().account_delivery(0, 1 << 20);
        first.window.store(160 << 10, Relaxed);
        assert!(matches!(assign(), Err(Wait::Capacity)));
        first.estimate.write().idle_intervals = 4;
        assert_eq!(assign().unwrap().path.route, 1);
        first.estimate.write().idle_intervals = 0;
        first.estimate.write().account_delivery(512 << 10, 0);
        assert!(matches!(assign(), Err(Wait::Capacity)));
        first.estimate.write().account_delivery(384 << 10, 0);
        assert_eq!(assign().unwrap().path.route, 1);
        first.window.store(6 << 10, Relaxed);
        second
            .estimate
            .write()
            .pending(Instant::now() - Duration::from_secs(1), 0);
        assert_eq!(assign().unwrap().path.route, 1);
    }

    #[test]
    fn opening_stripes_count_writes_that_are_waiting_for_a_receipt() {
        let paths = Paths::default();
        let capacity = Notify::new();
        let first = test_file_path(0, 90, 256);
        let base = first.estimate.read().rtt;
        assert!(!split_opening(
            &[first.clone(), test_file_path(0, 90, 256)],
            base
        ));
        assert!(split_opening(
            &[first.clone(), test_file_path(1, 124, 256)],
            base
        ));
        assert!(!split_opening(
            &[first.clone(), test_file_path(1, 160, 256)],
            base
        ));
        paths.0.write().extend([
            first.clone(),
            test_file_path(1, 96, 256),
            test_file_path(2, 106, 256),
            test_file_path(3, 112, 256),
        ]);
        // The writer releases its staging credit after every write. No
        // application receipt has had time to make a round trip yet.
        for _ in 0..16 {
            let grant = paths
                .assign(wire::BLOCK, false, 0, false, &capacity)
                .unwrap();
            assert_eq!(grant.len(), downlink::PACED_BLOCK);
            grant.path.data.fetch_add(grant.len() as u64, Relaxed);
        }
        for p in paths.0.read().iter() {
            assert_eq!(p.data.load(Relaxed), wire::BLOCK as u64);
        }
        first.received(1, wire::BLOCK);
        assert!(!split_opening(&paths.0.read(), base));
        assert!(
            paths
                .assign(wire::BLOCK, false, 0, false, &capacity)
                .unwrap()
                .len()
                > downlink::PACED_BLOCK
        );
    }

    #[test]
    fn only_the_primary_counts_downloads_on_its_companion() {
        let open = |standby| {
            let ingress = crate::server::caddy::Ingress::new(
                "127.0.0.1:443".parse().unwrap(),
                |_| true,
                None,
            );
            Path::new(ingress.channel.clone(), 0, "test".into(), 0, standby, 256)
        };
        let primary = open(false);
        let standby = open(true);
        let paths = Paths::default();
        paths.0.write().extend([standby.clone(), primary.clone()]);
        for _ in 0..2 {
            standby.record_download(&paths, true, 2_000_000);
            primary.record_download(&paths, true, 1_500_000);
            assert_eq!(primary.download_rate.load(Relaxed), 3_500_000);
            assert_eq!(standby.download_rate.load(Relaxed), 2_000_000);
        }
        primary.record_download(&paths, false, 0);
        assert!(primary.downloading.load(Relaxed));
        assert_eq!(primary.download_rate.load(Relaxed), 2_000_000);
        paths.0.write().remove(0);
        primary.record_download(&paths, false, 0);
        assert!(!primary.downloading.load(Relaxed));
        assert_eq!(primary.download_rate.load(Relaxed), 0);
    }

    #[tokio::test]
    async fn caddy_handshake_rtt_yields_to_direction_measurements() {
        let ingress =
            crate::server::caddy::Ingress::new("127.0.0.1:443".parse().unwrap(), |_| true, None);
        let channel = &ingress.channel;
        let path = Path::new(channel.clone(), 0, "test".into(), 0, false, 0);
        let paths = Paths::default();
        ingress.packet_stats(0, 0, 38_400, 128_000, 1136);
        let check = async {
            while path.estimate.read().cwnd != 38_400 {
                sleep(Duration::from_millis(1)).await;
            }
            assert_eq!(path.estimate.read().rtt, Duration::from_millis(128));
            assert_eq!(channel.min_us.load(Relaxed), u64::MAX);
            channel.min_us.store(115_000, Relaxed);
            path.estimate.write().rtt = Duration::from_millis(119);
            ingress.packet_stats(12, 0, 48_000, 103_000, 1136);
            while path.estimate.read().cwnd != 48_000 {
                sleep(Duration::from_millis(1)).await;
            }
            assert_eq!(path.estimate.read().rtt, Duration::from_millis(119));
        };
        tokio::select! {
            _ = path.measure_records(&paths, Instant::now()) => panic!("measurement stopped"),
            _ = check => (),
            _ = sleep(Duration::from_secs(2)) => panic!("no transport samples"),
        }
    }

    #[test]
    fn short_game_companions_share_one_loan_and_one_bulk_clock() {
        use crate::server::caddy::Ingress;
        let paths = Paths::default();
        let open = |route, us| {
            let ingress = Ingress::new("127.0.0.1:443".parse().unwrap(), |_| true, None);
            ingress.channel.min_us.store(us, Relaxed);
            let p = Path::new(ingress.channel.clone(), 0, "test".into(), route, false, 0);
            p.estimate.write().rtt = Duration::from_millis(39);
            paths.0.write().push(p.clone());
            (ingress, p)
        };
        let (_a, first) = open(1, 29_000);
        assert_eq!(paths.game_window(false), None);
        let (_b, other) = open(1, 36_000);
        assert_eq!(paths.game_window(false), Some(108_000));
        assert_eq!(paths.game_window(true), Some(108_000));

        let capacity = Notify::new();
        let assign = |n| paths.assign(n, false, 0, true, &capacity).unwrap();
        assert!(assign(128).release.is_none());
        let start = *other.ready.lock();
        first.flight.store(u64::MAX / 2, Relaxed);
        let written = assign(4096);
        assert!(Arc::ptr_eq(&written.path, &other));
        assert_eq!(*other.ready.lock(), start);
        assert!(*first.ready.lock() > written.release.unwrap());
        drop(written);
        first.flight.store(0, Relaxed);
        let base = Duration::from_millis(36);
        let at = first.game_pace.lock().as_ref().unwrap().at + MEASURE_INTERVAL;
        let pace = |now| first.game_rate(&paths.0.read(), base, now);
        let raised = pace(at);
        assert!(raised > (12_000. / base.as_secs_f64()) as u64);
        assert_eq!(pace(at), raised);
        first.estimate.write().rtt = Duration::from_millis(46);
        assert_eq!(pace(at + MEASURE_INTERVAL), raised * 3 / 4);
        assert_eq!(paths.game_window(false), None);
        first.estimate.write().rtt = base;
        first.estimate.write().loss = 0.015;
        assert_eq!(paths.game_window(false), None);
        let mut loss = *first.estimate.read();
        loss.idle_intervals = 3;
        assert!(!loss.stale_upload(true, 0));
        loss.idle_intervals = 4;
        assert!(loss.stale_upload(true, 0));
        assert!(!loss.stale_upload(true, 1));
        assert!(!loss.stale_upload(false, 0));
        first.estimate.write().loss = 0.;
        let (_c, _) = open(2, 36_000);
        assert_eq!(paths.game_window(false), None);
    }

    #[test]
    fn game_upload_waits_without_reserving_another_flight() {
        use crate::server::caddy::Ingress;
        let paths = Paths::default();
        let mut sockets = Vec::new();
        for _ in 0..2 {
            let ingress = Ingress::new("127.0.0.1:443".parse().unwrap(), |_| true, None);
            ingress.channel.min_us.store(32_000, Relaxed);
            let mut p = Path::new(ingress.channel.clone(), 0, "test".into(), 1, false, 0);
            // Exercise the client scheduler with a deterministic RTT.
            Arc::get_mut(&mut p).unwrap().client = true;
            p.estimate.write().rtt = Duration::from_millis(32);
            paths.0.write().push(p);
            sockets.push(ingress);
        }
        let primary = paths.0.read()[0].clone();
        let reserved = Instant::now() + Duration::from_secs(1);
        *primary.ready.lock() = reserved;
        let capacity = Notify::new();
        let assign = || paths.assign(crate::stream::GAME_BLOCK, false, 0, true, &capacity);
        assert!(
            matches!(assign(), Err(Wait::Paced(at)) if at == reserved-Duration::from_millis(8))
        );
        assert_eq!(*primary.ready.lock(), reserved);
        assert!(paths.0.read().iter().all(|p| p.flight.load(Relaxed) == 0));
        *primary.ready.lock() = Instant::now();
        let granted = assign().unwrap();
        assert_eq!(
            granted.path.flight.load(Relaxed),
            crate::stream::GAME_BLOCK as u64
        );
    }

    #[test]
    fn game_upload_yields_once_to_a_large_datagram_burst() {
        use crate::server::caddy::Ingress;
        let ingress = Ingress::new("127.0.0.1:443".parse().unwrap(), |_| true, None);
        let udp = Path::new(ingress.channel.clone(), 0, "game".into(), 0, false, 0);
        let bytes: Arc<AtomicU64> = Arc::default();
        udp.large_datagrams.set(bytes.clone()).unwrap();
        for _ in 0..40 {
            udp.account_udp(128);
        }
        assert_eq!(bytes.load(Relaxed), 0);
        let base = Duration::from_millis(32);
        let now = Instant::now();
        let mut pace = GamePace {
            at: now,
            rate: 1_000_000,
            accepted: 42,
            load: GameLoad::Shared,
            large_bytes: 0,
            burst: false,
        };
        for i in 1..=8 {
            udp.account_udp(1200);
            pace.observe_datagrams(
                base,
                now + Duration::from_millis(i),
                bytes.load(Relaxed),
                || i,
            );
            assert_eq!(pace.rate, if i < 4 { 1_000_000 } else { 488_000 });
        }
        assert_eq!(pace.accepted, 4);
        let next = pace.at + MEASURE_INTERVAL;
        pace.observe_datagrams(base, next, bytes.load(Relaxed), || unreachable!());
        pace.advance(base, next, 32_004, true, Some(Duration::ZERO));
        assert_eq!(pace.rate, 488_000 + 43_750);
        pace.observe_datagrams(
            base,
            next + MEASURE_INTERVAL,
            bytes.load(Relaxed),
            || unreachable!(),
        );
        assert!(!pace.burst);

        // Do not charge a new upload for packets sent long before it.
        pace.rate = 256_000;
        let resume = next + 3 * MEASURE_INTERVAL;
        pace.observe_datagrams(base, resume, 20_000, || unreachable!());
        assert!(!pace.burst);
        assert_eq!(pace.rate, 256_000);
        pace.advance(base, resume, 64_004, true, None);
        pace.observe_datagrams(base, resume + base, 24_096, || 64_004);
        assert_eq!(pace.rate, 16_000);
        let slow = pace.at + 8 * base;
        pace.observe_datagrams(base, slow, 48_000, || unreachable!());
        assert!(pace.burst);
        pace.advance(base, slow, 68_100, true, None);
        assert_eq!(pace.rate, 16_000);
    }

    #[test]
    fn game_upload_clocks_follow_receipts_during_play() {
        let base = Duration::from_millis(32);
        let now = Instant::now();
        let mut pace = GamePace {
            at: now,
            rate: 1_000_000,
            accepted: 10_000,
            load: GameLoad::Shared,
            large_bytes: 0,
            burst: false,
        };
        let next = now + MEASURE_INTERVAL;
        // Twenty kilobytes in 50 ms plus room for one 4 KiB stripe.
        pace.advance(base, next, 30000, true, Some(Duration::ZERO));
        assert_eq!(pace.rate, 528000);
        pace.advance(
            base,
            next + MEASURE_INTERVAL,
            60000,
            true,
            Some(Duration::from_millis(5)),
        );
        assert_eq!(pace.rate, 571750);
        pace.load = GameLoad::Quiet;
        pace.advance(
            base,
            next + 2 * MEASURE_INTERVAL,
            90000,
            true,
            Some(Duration::ZERO),
        );
        assert_eq!(pace.rate, 714687);
        pace.advance(base, next + 3 * MEASURE_INTERVAL, 100000, true, None);
        assert_eq!(pace.rate, 536015);
        // Removing a companion can make the aggregate counter fall.
        pace.load = GameLoad::Shared;
        pace.advance(
            base,
            next + 4 * MEASURE_INTERVAL,
            0,
            true,
            Some(Duration::ZERO),
        );
        assert_eq!(pace.rate, 375000);
        pace.load = GameLoad::Congested;
        pace.advance(
            base,
            next + 5 * MEASURE_INTERVAL,
            0,
            true,
            Some(Duration::ZERO),
        );
        assert_eq!(pace.rate, 16_000);
        pace.load = GameLoad::Quiet;
        pace.advance(base, next + 6 * MEASURE_INTERVAL, 0, true, None);
        assert_eq!(pace.rate, 256000);
    }

    #[test]
    fn game_download_credit_needs_independent_healthy_routes() {
        let paths = Paths::default();
        let open = |route| {
            let ingress = crate::server::caddy::Ingress::new(
                "127.0.0.1:443".parse().unwrap(),
                |_| true,
                None,
            );
            ingress.channel.min_us.store(80_000, Relaxed);
            let p = Path::new(ingress.channel.clone(), 0, "test".into(), route, false, 0);
            let mut e = p.estimate.write();
            e.rtt = Duration::from_millis(80);
            e.cwnd = 192 << 10;
            drop(e);
            p
        };
        assert_eq!(paths.game_window(false), None);
        paths.0.write().push(open(1));
        assert_eq!(paths.game_window(false), Some(0));
        paths.0.write().push(open(1));
        assert_eq!(paths.game_window(false), Some(0));
        let second = open(2);
        paths.0.write()[1] = second.clone();
        assert_eq!(paths.game_window(false), Some(192 << 10));
        assert_eq!(paths.game_window(true), Some(0));
        second.estimate.write().queue = 0.006;
        assert_eq!(paths.game_window(false), Some(96 << 10));
        second.estimate.write().loss = 0.02;
        assert_eq!(paths.game_window(false), None);
        paths.0.write().push(open(2));
        assert_eq!(Paths::game_routes(&paths.0.read()), None);
        paths.0.write()[2] = open(3);
        let capacity = Notify::new();
        let assign = || paths.assign(4096, false, 0, true, &capacity).unwrap();
        assert_ne!(assign().path.route, 1);
        paths.0.write().push(open(4));
        assert_eq!(Paths::game_routes(&paths.0.read()), Some([1, 2]));
        assert!(assign().path.route > 2);
        assert_eq!(paths.game_window(false), Some(192 << 10));
        paths.0.read()[2].estimate.write().loss = 0.02;
        assert_eq!(paths.game_window(true), Some(96 << 10));
        paths.0.read()[3].estimate.write().loss = 0.02;
        assert_eq!(paths.game_window(false), None);
        for p in &paths.0.read()[1..] {
            p.flight.store(u64::MAX, Relaxed);
        }
        assert_eq!(assign().path.route, 1);
    }

    #[test]
    fn a_long_gateway_pair_compares_work_in_transport_windows() {
        let open = |standby, cwnd| {
            let ingress = crate::server::caddy::Ingress::new(
                "127.0.0.1:443".parse().unwrap(),
                |_| true,
                None,
            );
            ingress.channel.min_us.store(80_000, Relaxed);
            let path = Path::new(ingress.channel.clone(), 0, "test".into(), 0, standby, 256);
            path.estimate.write().rtt = Duration::from_millis(80);
            path.estimate.write().cwnd = cwnd;
            path.window.store(512 << 10, Relaxed);
            (ingress, path)
        };
        let block = wire::BLOCK as u64;
        let (a, primary) = open(false, 2 * block);
        let (_b, spare) = open(true, 8 * block);
        let paths = Paths::default();
        paths.0.write().extend([primary.clone(), spare.clone()]);
        let capacity = Notify::new();
        let assign = || {
            paths
                .assign(wire::BLOCK, false, 0, false, &capacity)
                .unwrap()
        };
        primary.estimate.write().loss = 0.01;
        spare.flight.store(block / 2, Relaxed);
        assert!(Arc::ptr_eq(&assign().path, &primary));
        // A completed gateway write still occupies the slower socket.
        a.channel.reserved.store(block, Relaxed);
        assert!(Arc::ptr_eq(&assign().path, &spare));
        a.channel.reserved.store(0, Relaxed);
        assert!(Arc::ptr_eq(&assign().path, &primary));
        // Never add work to a full standby even after a primary cut.
        // The next receipt can release it for another repair.
        a.channel.reserved.store(2 * block, Relaxed);
        spare.estimate.write().cwnd = 4 * block;
        spare.flight.store(10 * block, Relaxed);
        assert!(Arc::ptr_eq(&assign().path, &primary));
        primary.flight.store(block, Relaxed);
        assert!(Arc::ptr_eq(&assign().path, &primary));
        spare.flight.store(0, Relaxed);
        assert!(Arc::ptr_eq(&assign().path, &spare));
    }

    #[test]
    fn prefer_an_unused_sender_only_after_sustained_bulk_uploads() {
        let mut start = FirstDownload::default();
        let now = Instant::now();
        let tick = Duration::from_millis(50);
        let block = wire::BLOCK as u64;
        start.slow(now, tick, 0, 0, 0);
        start.slow(now + tick, tick, 8 * block, 0, 0);
        assert!(!start.upload_first(8 * block, 0)); // one burst
        start.slow(now + tick * 2, tick, 10 * block, 0, 0);
        assert!(start.upload_first(10 * block, 0));
        assert!(!start.upload_first(10 * block, block));
        start.slow(now + Duration::from_secs(9), tick, 10 * block, 0, 0);
        assert!(!start.upload_first(10 * block, 0));
    }

    #[test]
    fn two_late_records_do_not_move_the_first_download() {
        let mut opening = FirstDownload::default();
        let start = Instant::now();
        let tick = Duration::from_millis(50);
        let base = Duration::from_millis(90);
        let block = wire::BLOCK as u64;
        for (i, total) in [8, 8, 8, 9, 10].into_iter().enumerate() {
            opening.slow(start + tick * i as u32, base, total * block, 0, 0);
        }
        assert!(!opening.upload_first(10 * block, 0));
        for i in 5..=7 {
            opening.slow(start + tick * i, base, (6 + u64::from(i)) * block, 0, 0);
        }
        assert!(opening.upload_first(13 * block, 0));
    }

    #[test]
    fn slow_opening_needs_a_sustained_upload_and_continuous_download_demand() {
        let mut start = FirstDownload::default();
        let now = Instant::now();
        let sample = Duration::from_millis(50);
        let base = Duration::from_millis(80);
        let pending = 2 * wire::BLOCK as u64;
        let mut check =
            |step, up, down, queue| start.slow(now + sample * step, base, up, down, queue);
        assert!(!check(0, 0, 0, 0));
        assert!(!check(1, 600_000, 0, pending));
        assert!(!check(9, 600_000, 0, pending)); // one burst
        assert!(!check(10, 1_200_000, 0, 0));
        assert!(!check(11, 1_800_000, 0, pending));
        assert!(!check(18, 1_800_000, 100_000, pending)); // less than five RTTs
        assert!(check(19, 1_800_000, 120_000, pending));
        assert!(!check(20, 1_800_000, 120_000, 0));
        assert!(!check(30, 1_800_000, 120_000, pending)); // new demand
        assert!(!check(180, 1_800_000, 120_000, pending)); // expired
        assert!(!check(181, 2_400_000, 130_000, pending));
        assert!(!check(182, 3_000_000, 500_000, pending)); // caught up
    }

    #[test]
    fn duplex_pacing_needs_a_delayed_bulk_receipt_and_expires() {
        let mut d = Duplex::default();
        let now = Instant::now();
        let wan = Duration::from_millis(40);
        let late = Some(Duration::from_millis(20));
        let rate = 50_000_000;
        assert_eq!(d.observe(now, net::ACK_DELAY, late, rate, true), 0);
        let opening = late.map(|d| d.saturating_sub(downlink::record_time(0, startup::MAX_RATE)));
        assert_eq!(d.observe(now, wan, opening, startup::MAX_RATE, true), 0);
        assert_eq!(
            d.observe(now, wan, Some(Duration::from_millis(2)), rate, true),
            0
        );
        let busy = d.observe(now, wan, late, rate, false);
        assert!(busy > 0 && busy < rate);
        assert_eq!(d.observe(now + wan, wan, None, 0, false), busy);
        let slower = d.observe(now + wan * 2, wan, late, rate / 2, false);
        assert!(slower > 0 && slower < busy);
        assert_eq!(
            d.observe(now + Duration::from_secs(9), wan, None, rate, false),
            0
        );
    }

    #[test]
    fn measured_return_paces_a_resumed_flight_until_service_expires() {
        let now = Instant::now();
        let base = Duration::from_millis(50);
        let late = Some(Duration::from_millis(20));
        for (rate, retained) in [
            (downlink::PAIR_MAX_RATE - 1, false),
            (downlink::PAIR_MAX_RATE, true),
            (startup::MAX_RATE, true),
            (startup::MAX_RATE + 1, false),
        ] {
            let mut d = Duplex::default();
            let pace = d.observe(now, base, late, rate, false);
            assert!(pace > 0);
            let pause = now + Duration::from_secs(10);
            assert_eq!(
                d.observe(pause, base, None, 0, false),
                if retained { pace } else { 0 }
            );
            assert_eq!(
                d.observe(now + Duration::from_secs(31), base, None, 0, false),
                0
            );
        }
    }

    #[test]
    fn an_upload_bridges_the_gap_until_new_download_receipts_arrive() {
        let mut d = Duplex::default();
        let now = Instant::now();
        let base = Duration::from_millis(80);
        let pace = d.observe(
            now,
            base,
            Some(Duration::from_millis(20)),
            12_000_000,
            false,
        );
        assert!(pace > 0);
        let upload = now + Duration::from_millis(7900);
        assert_eq!(d.observe(upload, base, None, 0, true), pace);
        assert_eq!(d.observe(upload + base * 2, base, None, 0, true), pace);
        assert_eq!(
            d.observe(upload + Duration::from_secs(9), base, None, 0, true),
            0
        );
    }

    #[test]
    fn duplex_reclaims_bandwidth_only_after_the_queue_drains() {
        let mut d = Duplex::default();
        let now = Instant::now();
        let base = Duration::from_millis(30);
        let mut sample = |lag: Option<u64>| {
            d.observe(now, base, lag.map(Duration::from_millis), 60_000_000, true)
        };
        let busy = sample(Some(12));
        assert_eq!(sample(None), busy);
        assert_eq!(sample(Some(5)), busy);
        let drained = sample(Some(2));
        assert!(drained > busy && drained < 60_000_000);
        assert_eq!(sample(Some(5)), drained);
        assert_eq!(sample(Some(12)), busy);
    }

    #[test]
    fn short_tcp_exchanges_do_not_suppress_udp_protection() {
        let mut last = quinn::ConnectionStats::default();
        last.udp_rx.datagrams = 500;
        last.udp_rx.bytes = 80_000;
        let mut next = last;
        next.path.current_mtu = 1400;
        next.frame_rx.stream = 12;
        next.udp_rx.bytes += 12_000;
        next.udp_rx.ios += 2;
        next.udp_rx.datagrams += 75;
        assert_eq!(stream_bytes(&last, &next), Some(12_000));
        assert_eq!(received_bulk(&last, &next), None);
        next.udp_rx.datagrams = last.udp_rx.datagrams + 10;
        assert_eq!(received_bulk(&last, &next), Some(12_000));
        next.frame_rx.stream = 0;
        assert_eq!(received_bulk(&last, &next), None);
        assert_eq!(stream_bytes(&last, &next), None);
    }

    #[test]
    fn flow_control_signal_needs_frequent_blocked_reports() {
        let mut last = quinn::ConnectionStats::default();
        last.frame_rx.data_blocked = 17;
        last.frame_tx.max_data = 20;
        let mut next = last;
        let base = Duration::from_millis(5);
        next.path.rtt = base + Duration::from_millis(1);
        assert!(!receive_feedback(&last, &next, base, base).blocked);
        next.frame_tx.max_data += 5;
        next.frame_rx.data_blocked += 2;
        assert!(!receive_feedback(&last, &next, base, base).blocked);
        next.frame_rx.data_blocked += 1;
        let feedback = receive_feedback(&last, &next, base, base);
        assert!(feedback.blocked);
        assert_eq!(feedback.queue, Duration::from_millis(1));
    }

    #[test]
    fn late_losses_are_weighted_by_resolved_bytes_across_idle_intervals() {
        let mut loss = LossWindow::default();
        assert_eq!(loss.observe(0, 0), None);
        assert_eq!(loss.observe(1_200_000, 0), Some(0.));
        // A thousand packets were delivered. Four are declared lost after
        // the source stops. This cannot be interpreted as a failed path.
        let tail = loss.observe(0, 4 * 1200).unwrap();
        assert!(tail > 0. && tail < 0.005);
        assert_eq!(loss.observe(0, 0), None);
        let mut high = tail;
        for _ in 0..6 {
            high = loss.observe(960_000, 240_000).unwrap();
        }
        assert!((0.19..=0.20).contains(&high));
        let mut clean = high;
        for _ in 0..20 {
            clean = loss.observe(1_200_000, 0).unwrap();
        }
        assert!(clean < 0.003);
    }
    #[test]
    fn reverse_bunching_does_not_inflate_forward_delivery() {
        let mut d = Delivery::default();
        let t = Instant::now();
        let rtt = Duration::from_millis(70);
        assert_eq!(d.sample(t, 10000, 0, rtt), 0);
        assert_eq!(
            d.sample(t + Duration::from_millis(1), 110000, 2_000_000, rtt),
            20_000_000
        );
        assert_eq!(
            d.sample(t + Duration::from_millis(101), 110000, 2_000_000, rtt),
            20_000_000
        );
        assert_eq!(
            d.sample(t + Duration::from_millis(301), 110000, 2_000_000, rtt),
            0
        );
    }
    #[test]
    fn short_flight_survives_a_pause_and_expires_without_fresh_service() {
        let mut delivery = Delivery::default();
        let now = Instant::now();
        let base = Duration::from_millis(5);
        let rate = 250_000_000;
        let flight = delivery.recent_flight(now, base, rate);
        assert!(flight > 256 * 1500);
        assert_eq!(
            delivery.recent_flight(now + Duration::from_secs(1), base, 0),
            flight
        );
        assert_eq!(delivery.recent_flight(now + DUPLEX_IDLE, base, 0), 0);
        assert_eq!(
            delivery.recent_flight(now + DUPLEX_IDLE, net::INITIAL_RTT, rate),
            0
        );
        assert!(
            delivery.recent_flight(now + DUPLEX_IDLE, Duration::from_millis(1), 125_000_000)
                < 256 * 1500
        );
    }

    #[test]
    fn paced_startup_does_not_split_off_an_interactive_tail() {
        let run = 3 * (1136 - 24);
        assert_eq!(with_tail(run + 2048, run), run + 2048);
        assert_eq!(with_tail(run + 2049, run), run);
        assert!(run > INTERACTIVE_MAX);
    }

    #[test]
    fn a_slow_single_route_can_commit_before_a_large_window_drains() {
        let block = crate::wire::BLOCK;
        let window = 4 * block as u64;
        let slow = stripe_size(block, window, Some(1_000_000.));
        assert!(slow < block && slow > INTERACTIVE_MAX);
        assert_eq!(stripe_size(block, window, None), block);
        assert_eq!(stripe_size(block, window, Some(20_000_000.)), block);
        assert_eq!(
            stripe_size(slow + 100, window, Some(1_000_000.)),
            slow + 100
        );
    }

    #[test]
    fn relay_burst_is_debited_against_future_admission() {
        let budget = Budget::new(Some(8_000_000), vec![]);
        let start = Instant::now();
        let ms = Duration::from_millis;
        for _ in 0..9 {
            assert_eq!(budget.relay_at(1000, start), Some(start));
        }
        for i in 1..=3 {
            assert_eq!(budget.relay_at(1000, start), Some(start + ms(i)));
        }
        assert_eq!(budget.relay_at(1000, start), None);
        assert_eq!(budget.relay_at(1000, start + ms(1)), Some(start + ms(4)));
        // Deferred bytes count against the same budget as local traffic.
        assert_eq!(
            budget.charge_at(0, 1000, start, ms(2), Duration::ZERO),
            ms(11)
        );
    }
    #[test]
    fn bulk_admission_leaves_room_for_short_packets_on_the_same_budget() {
        let budget = Budget::new(Some(80_000_000), vec![]);
        let start = Instant::now();
        // 1250 bytes serialize in 125 us. The next packet would start at
        // 3625 us of queueing, beyond the bulk cutoff.
        for _ in 0..93 {
            assert!(budget.relay_at(1250, start).is_some());
        }
        assert_eq!(budget.relay_at(1250, start), None);
        for i in 0..8 {
            assert_eq!(
                budget.relay_at(500, start),
                Some(start + Duration::from_micros(3625 + i * 50))
            );
        }
        assert_eq!(budget.relay_at(64, start), None);
        assert_eq!(budget.relay_at(1250, start), None);
        assert_eq!(
            budget.relay_at(1250, start + Duration::from_millis(1)),
            Some(start + Duration::from_micros(4025))
        );
    }
    #[test]
    fn outstanding_flight_keeps_its_deadline_until_fresh_delivery() {
        let mut path = Estimate {
            rtt: Duration::from_millis(70),
            loss: 0.,
            samples: 60,
            lossy_intervals: 0,
            idle_intervals: 0,
            gap_credit: 0,
            recovery_bytes: 0,
            queue: 0.,
            rate: 8e6,
            unanswered: None,
            cwnd: 512 << 10,
        };
        path.pending(Instant::now() - Duration::from_millis(180), 0);
        path.rtt = Duration::from_millis(234);
        path.pending(Instant::now(), 0);
        assert!(path.silent());
        path.unanswered = None;
        path.pending(Instant::now() - Duration::from_millis(180), 0);
        assert!(!path.silent());
    }

    #[test]
    fn gap_repair_cannot_multiply_a_single_loss_across_flows() {
        let mut e = Estimate {
            rtt: Duration::from_millis(70),
            loss: 0.,
            samples: 0,
            lossy_intervals: 0,
            idle_intervals: 0,
            gap_credit: wire::BLOCK as u64,
            recovery_bytes: 0,
            queue: 0.,
            rate: 8e6,
            unanswered: None,
            cwnd: 512 << 10,
        };
        assert!(e.spend_gap_credit(wire::BLOCK));
        e.account_delivery(0, 0);
        assert!(!e.spend_gap_credit(1));
        e.account_delivery(0, 1200);
        assert!(!e.spend_gap_credit(8192));
        e.account_delivery(0, 8192 - 1200);
        assert!(e.spend_gap_credit(8192));
        assert!(!e.spend_gap_credit(1));
        e.account_delivery(0, u64::MAX);
        assert!(e.spend_gap_credit(wire::BLOCK));
        assert!(!e.spend_gap_credit(1));
    }

    #[test]
    fn sporadic_loss_cannot_multiply_the_striped_window() {
        let mut e = Estimate {
            rtt: Duration::from_millis(70),
            loss: 0.15,
            samples: 500,
            lossy_intervals: 1,
            idle_intervals: 0,
            gap_credit: 0,
            recovery_bytes: 0,
            queue: 0.,
            rate: 8e6,
            unanswered: None,
            cwnd: 512 << 10,
        };
        let regular = credit(e.cwnd, e, true);
        assert!(regular < e.cwnd * 2);
        e.lossy_intervals = 3;
        assert!(credit(e.cwnd, e, true) > regular);
        e.queue = 0.012;
        assert_eq!(credit(e.cwnd, e, true), regular);
    }

    #[test]
    fn queue_changes_arrival_order() {
        let fast = Estimate {
            rtt: Duration::from_millis(10),
            queue: 0.,
            loss: 0.,
            samples: 0,
            lossy_intervals: 0,
            idle_intervals: 0,
            gap_credit: 0,
            recovery_bytes: 0,
            rate: 1e6,
            unanswered: None,
            cwnd: 12000,
        };
        let slow = Estimate {
            rtt: Duration::from_millis(30),
            ..fast
        };
        assert!(fast.cost(0, 256, true) < slow.cost(0, 256, true));
        assert!(fast.cost(100000, 256, true) > slow.cost(0, 256, true));
        assert!(fast.protection_loss(256) > 0.);
        assert_eq!(fast.protection_loss(1024), 0.);
        let steady = Estimate {
            samples: 100,
            ..fast
        };
        assert_eq!(steady.protection_loss(256), 0.);
        let inflated = Estimate {
            rtt: Duration::from_millis(75),
            queue: 0.03,
            ..fast
        };
        let floor = Duration::from_millis(40);
        assert!(!inflated.standing_queue(floor));
        assert!(
            Estimate {
                samples: 64,
                ..inflated
            }
            .standing_queue(floor)
        );
    }
    #[test]
    fn blocked_group_does_not_debit_all() {
        let b = Budget::new(Some(8000000), vec![Some(8000), None]);
        assert!(b.charge(0, 1024).is_zero());
        assert!(!b.charge(0, 1024).is_zero());
        assert!(b.charge(1, 1024).is_zero());
    }
}
