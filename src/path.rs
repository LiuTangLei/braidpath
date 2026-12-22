//! One QUIC congestion controller per path. Application scheduling compares
//! arrival times, accounting for work already assigned but not yet delivered.
pub mod direction;
pub mod startup;
use crate::*;
use parking_lot::{Mutex, RwLock};
use quinn::Connection;
use serde_json::json;
use std::{
    sync::atomic::{AtomicU64, Ordering::Relaxed},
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
    gap_credit: u64,
    queue: f64,
    rate: f64,
    // Start and round length of the outstanding flight. A later probe
    // timeout can increase QUIC's RTT without proving any new progress.
    unanswered: Option<(Instant, Duration)>,
    cwnd: u64,
}
impl Estimate {
    // All TCP flows using a path see the same loss event. Reordering
    // alone may spend one stripe but cannot keep refilling the budget.
    fn account_loss(&mut self, lost: u64) {
        self.gap_credit = self.gap_credit.saturating_add(lost).min(wire::BLOCK as u64);
    }

    fn spend_gap_credit(&mut self, bytes: usize) -> bool {
        let Some(left) = self.gap_credit.checked_sub(bytes as u64) else {
            return false;
        };
        self.gap_credit = left;
        true
    }

    pub fn can_protect_stream(&self, bytes: usize, flight: u64, base: Duration) -> bool {
        self.loss >= 0.035
            && !self.silent()
            && !self.standing_queue(base)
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
    pub fn protection_loss(&self, size: usize, game: bool) -> f64 {
        // Short interactive bursts can finish before the first useful loss
        // estimate. Protect their first packets until we have feedback.
        if self.samples < 48 && (game || size <= 384) {
            self.loss.max(0.08)
        } else {
            self.loss
        }
    }
    pub fn silent(&self) -> bool {
        self.no_feedback(2)
    }
    pub fn no_feedback(&self, rounds: u32) -> bool {
        self.unanswered.is_some_and(|(since, round)| {
            since.elapsed() > Duration::from_millis(100).max(round * rounds)
        })
    }
    fn pending(&mut self, since: Instant) {
        self.unanswered.get_or_insert((since, self.rtt));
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

// A burst of short requests can fill an interval without exercising
// link capacity. Use the datagram count, not the number of socket reads,
// so receive batching cannot turn it into a bulk sample.
fn received_bulk(last: &quinn::ConnectionStats, next: &quinn::ConnectionStats) -> Option<u64> {
    let bytes = next.udp_rx.bytes.saturating_sub(last.udp_rx.bytes);
    let packets = next.udp_rx.datagrams.saturating_sub(last.udp_rx.datagrams);
    (bytes >= 8 * 1024
        && bytes >= packets * u64::from(next.path.current_mtu) / 2
        && next.frame_rx.stream.saturating_sub(last.frame_rx.stream) >= 4)
        .then_some(bytes)
}

// A cumulative application delivery clock per path. Compare times on
// the peer only. A burst of ACKs cannot make the elapsed time disappear.
#[derive(Default)]
struct Delivery {
    sample: Option<(Instant, u64, u64)>,
    rate: u64,
}
impl Delivery {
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

pub struct Path {
    pub conn: Connection,
    pub route: u64,
    pub standby: bool,
    pub group: usize,
    pub label: String,
    pub window: Arc<AtomicU64>,
    pub flight: Arc<AtomicU64>,
    pub acknowledged: Arc<AtomicU64>,
    pub pace: Arc<AtomicU64>,
    pub peer_rate: Arc<startup::PeerRate>,
    pub service: Arc<AtomicU64>,
    accepted: AtomicU64,
    receiver_us: AtomicU64,
    pub data: AtomicU64,
    pub repairs: AtomicU64,
    pub estimate: RwLock<Estimate>,
    direction: direction::Direction,
    startup: startup::Startup,
    udp_empty: usize,
    udp_active: std::sync::Once,
    ready: Mutex<Instant>,
}
impl Path {
    pub fn new(
        conn: Connection,
        group: usize,
        label: String,
        route: u64,
        standby: bool,
    ) -> Arc<Self> {
        let rtt = conn.rtt().max(Duration::from_micros(100));
        Arc::new(Self {
            direction: direction::Direction::default(),
            startup: startup::Startup::default(),
            udp_empty: conn.datagram_send_buffer_space(),
            udp_active: std::sync::Once::new(),
            ready: Mutex::new(Instant::now()),
            conn,
            route,
            standby,
            group,
            label,
            window: Arc::new(AtomicU64::new(12000)),
            flight: Arc::default(),
            acknowledged: Arc::default(),
            pace: Arc::default(),
            peer_rate: Arc::default(),
            service: Arc::default(),
            accepted: 0.into(),
            receiver_us: 0.into(),
            data: 0.into(),
            repairs: 0.into(),
            estimate: RwLock::new(Estimate {
                rtt,
                loss: 0.,
                samples: 0,
                lossy_intervals: 0,
                gap_credit: wire::BLOCK as u64,
                queue: 0.,
                rate: 4e6,
                unanswered: None,
                cwnd: 12000,
            }),
        })
    }
    pub fn received(&self, tick: u64, bytes: usize) {
        self.accepted.fetch_add(bytes as u64, Relaxed);
        self.receiver_us.fetch_max(tick, Relaxed);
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
        let space = self.conn.datagram_send_buffer_space();
        let queued = self.udp_empty.saturating_sub(space);
        // Keep at most one fragmented message beyond the estimated service
        // budget. QUIC retains the final congestion and MTU checks.
        let limit = self.estimate.read().rate * if game { 0.002 } else { 0.012 };
        space >= bytes && queued <= limit as usize + 4608
    }
    pub fn account_udp(&self, bytes: usize) {
        self.udp_active
            .call_once(|| congestion::mark_datagrams(&self.conn));
        let now = Instant::now();
        let duration = Duration::from_secs_f64(bytes as f64 / self.estimate.read().rate);
        let mut ready = self.ready.lock();
        *ready = ((*ready).max(now) + duration).min(now + Duration::from_millis(20));
    }
    pub fn udp_arrival(&self, now: Instant) -> f64 {
        let e = *self.estimate.read();
        let wait = self.ready.lock().saturating_duration_since(now);
        self.urgent_cost(e, 0, 0) + wait.as_secs_f64()
    }
    pub fn status(&self) -> serde_json::Value {
        let s = self.conn.stats();
        let e = *self.estimate.read();
        json!({"path":self.label,"uplink":self.group,"route":self.route,"remote":self.conn.remote_address(),"standby":self.standby,
            "outbound_extra_us":self.extra_us(),"rtt_us":e.rtt.as_micros(),"base_us":self.conn.min_rtt().as_micros(),
            "loss":e.loss,"queue_us":(e.queue*1e6) as u64,"flight":self.flight.load(Relaxed),
            "startup_bps":self.startup.rate()*8,"delivery_bps":self.service.load(Relaxed)*8,"accepted_bytes":self.accepted.load(Relaxed),
            "controller":congestion::snapshot(self.conn.congestion_state()),
            "cwnd":s.path.cwnd,"sent_packets":s.path.sent_packets,"lost_packets":s.path.lost_packets,
            "tx_bytes":s.udp_tx.bytes,"rx_bytes":s.udp_rx.bytes,"tx_batches":s.udp_tx.ios,"rx_batches":s.udp_rx.ios,
            "payload_tx":self.data.load(Relaxed),"protection_tx":self.repairs.load(Relaxed)})
    }
    pub async fn measure(&self, routes: &congestion::Routes, paths: &Paths) {
        let mut last = self.conn.stats();
        let mut delivery = Delivery::default();
        let mut acknowledged = self.acknowledged.load(Relaxed);
        let mut time = Instant::now();
        let mut meter = startup::Meter::default();
        let mut loss = LossWindow::default();
        let mut interval = tokio::time::interval(Duration::from_millis(50));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            let now = Instant::now();
            let next = self.conn.stats();
            let interval_secs = now.duration_since(time).as_secs_f64().max(0.001);
            let rate = delivery.sample(
                now,
                self.receiver_us.load(Relaxed),
                self.accepted.load(Relaxed),
                next.path.rtt,
            );
            self.service.store(rate, Relaxed);
            let bulk = received_bulk(&last, &next);
            self.report(&mut meter, bulk, now.duration_since(time), paths);
            if let Some(rx) = bulk {
                routes.receiving(self, now, rx as f64 / interval_secs);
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
                e.pending(time);
            }
            let rtt = next.path.rtt.max(Duration::from_micros(100));
            let floor = self.conn.min_rtt();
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
            e.account_loss(missing);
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
    bytes: u64,
    capacity: &'a Notify,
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

// On a single path the application waits for each whole stripe. Aim for
// one ACK interval of service per stripe. Striped transfers instead need
// enough bytes per sequence slot to keep every active path in flight.
fn stripe_size(available: usize, window: u64, single_rate: Option<f64>) -> usize {
    let mut quantum = window as usize / 2;
    if let Some(rate) = single_rate {
        // Amortize record headers on a slow route while keeping at
        // least four independent records in a sufficiently large flight.
        let interval = (rate * crate::net::ACK_DELAY.as_secs_f64()) as usize;
        quantum = quantum.min(interval.max((window as usize / 4).min(16 * 1024)));
    }
    let quantum = quantum.next_multiple_of(4096).max(8192);
    if available <= quantum + 2048 {
        available
    } else {
        quantum
    }
}

#[derive(Default)]
pub struct Paths(pub RwLock<Vec<Arc<Path>>>);
impl Paths {
    pub fn striped(&self) -> bool {
        self.0.read().iter().filter(|p| !p.standby).nth(1).is_some()
    }
    pub fn assign<'a>(
        &self,
        bytes: usize,
        finishing: bool,
        capacity: &'a Notify,
    ) -> Option<Flight<'a>> {
        if bytes <= 2048 {
            return self
                .choose(bytes, true, &[])
                .map(|p| Flight::extra(p, bytes, capacity));
        }
        let paths = self.0.read();
        let striped = paths.iter().filter(|p| !p.standby).nth(1).is_some();
        // A companion socket on the same path cannot go around a
        // congested queue. Give the primary time for local recovery.
        let rounds = if striped { 2 } else { 4 };
        let fastest = paths
            .iter()
            .filter(|p| !p.standby && p.conn.close_reason().is_none())
            .filter_map(|p| {
                let e = *p.estimate.read();
                (!e.no_feedback(rounds)).then_some(e.rtt)
            })
            .min();
        let (path, _, used, size) = paths
            .iter()
            .filter_map(|p| {
                if (fastest.is_some() && p.standby) || p.conn.close_reason().is_some() {
                    return None;
                }
                let mut e = *p.estimate.read();
                let flight = p.flight.load(Relaxed);
                let window = p.window.load(Relaxed);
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
                let mut limit = if distant {
                    window * 5 / 4
                } else {
                    credit(window, e, striped)
                };
                // Time reserved before a paced write also consumes credit.
                // Avoid stacking several flights on the same wakeup.
                let pace = p.pace.load(Relaxed);
                if pace != 0 {
                    limit = limit.min((pace as f64 * e.rtt.as_secs_f64() * 2.).max(8192.) as u64);
                }
                if flight >= limit || (fastest.is_some() && e.no_feedback(rounds)) {
                    return None;
                }
                // During startup the live window can grow several times before
                // the next periodic delivery sample. Use its ACK clock now.
                let pace = window as f64 / e.rtt.as_secs_f64();
                let delivered = p.service.load(Relaxed) as f64;
                e.rate = if delivered > 0. {
                    delivered.clamp(pace * 0.5, pace * 1.25)
                } else {
                    e.rate.clamp(pace * 0.8, pace * 1.25)
                };
                let size = stripe_size(
                    bytes,
                    if distant { window / 4 } else { window },
                    (!striped).then_some(e.rate),
                );
                Some((p, e.cost(flight, size, false), flight, size))
            })
            .min_by(|a, b| a.1.total_cmp(&b.1))?;
        let mut pace = path.pace.load(Relaxed);
        if pace == 0 {
            pace = path.cold_pace();
        }
        // If the train yielded no usable sample a slow handshake
        // still warns that the pacer burst may fill this link.
        // Space the initial stripes on a single path. The live
        // transport clock supersedes this hint within a few flights.
        if pace == 0 && !striped && path.acknowledged.load(Relaxed) < 64 * 1024 {
            let rtt = path.estimate.read().rtt;
            let spread = rtt.saturating_sub(path.conn.min_rtt());
            if spread > crate::net::ACK_DELAY {
                let packet = path.conn.max_datagram_size().unwrap_or(1150);
                let rate = congestion::initial_rate(packet as u64, spread);
                pace = rate.max(path.window.load(Relaxed) as f64 / rtt.as_secs_f64()) as u64;
            }
        }
        let size = if pace != 0 {
            let packet = path
                .conn
                .max_datagram_size()
                .unwrap_or(1150)
                .saturating_sub(24);
            // A tiny remainder would bypass the bulk clock as if it
            // were an isolated interactive write.
            let run = 3 * packet.max(1024);
            if size <= run + 2048 { size } else { run }
        } else {
            size
        };
        // Independent socket tasks may race for the final stripe. At most
        // one stripe may extend past the current byte limit.
        path.flight
            .compare_exchange(used, used + size as u64, Relaxed, Relaxed)
            .ok()?;
        let release = (pace != 0).then(|| {
            let now = Instant::now();
            let horizon = now + 2 * path.estimate.read().rtt;
            let mut ready = path.ready.lock();
            let slot = (*ready).clamp(now, horizon);
            *ready = slot + Duration::from_secs_f64(size as f64 / pace as f64);
            slot
        });
        Some(Flight {
            release,
            path: path.clone(),
            bytes: size as u64,
            capacity,
        })
    }
    pub fn datagram(&self, bytes: usize, game: bool, except: &[usize]) -> Option<Arc<Path>> {
        let now = Instant::now();
        self.0
            .read()
            .iter()
            .filter(|p| {
                !except.contains(&p.conn.stable_id())
                    && p.udp_room(bytes, game)
                    && p.conn.close_reason().is_none()
            })
            .map(|p| (p, p.udp_arrival(now)))
            .min_by(|a, b| a.1.total_cmp(&b.1))
            .map(|(p, _)| p.clone())
    }
    pub fn choose(&self, bytes: usize, urgent: bool, except: &[&Path]) -> Option<Arc<Path>> {
        let paths = self.0.read();
        let eligible = |p: &Path| !except.iter().any(|used| std::ptr::eq(*used, p));
        // One direct route can have a second socket to protect small
        // exchanges. Do not let two bulk controllers fill the same queue.
        let primary = !urgent
            && paths.iter().any(|p| {
                !p.standby
                    && eligible(p)
                    && !p.estimate.read().silent()
                    && p.conn.close_reason().is_none()
            });
        paths
            .iter()
            .filter(|p| !p.standby || !primary)
            .filter(|p| eligible(p) && p.conn.close_reason().is_none())
            .map(|p| {
                let shared = except.iter().any(|prior| prior.route == p.route);
                let e = *p.estimate.read();
                let flight = p.flight.load(Relaxed);
                let mut cost = if urgent {
                    p.urgent_cost(e, flight, bytes)
                } else {
                    e.cost(flight, bytes, false)
                };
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
        assert_eq!(received_bulk(&last, &next), None);
        next.udp_rx.datagrams = last.udp_rx.datagrams + 10;
        assert_eq!(received_bulk(&last, &next), Some(12_000));
        next.frame_rx.stream = 0;
        assert_eq!(received_bulk(&last, &next), None);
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
    fn a_slow_single_route_can_commit_before_a_large_window_drains() {
        let block = crate::wire::BLOCK;
        let window = 4 * block as u64;
        let slow = stripe_size(block, window, Some(1_000_000.));
        assert!(slow < block && slow > 2048);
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
            gap_credit: 0,
            queue: 0.,
            rate: 8e6,
            unanswered: None,
            cwnd: 512 << 10,
        };
        path.pending(Instant::now() - Duration::from_millis(180));
        path.rtt = Duration::from_millis(234);
        path.pending(Instant::now());
        assert!(path.silent());
        path.unanswered = None;
        path.pending(Instant::now() - Duration::from_millis(180));
        assert!(!path.silent());
    }

    #[test]
    fn gap_repair_cannot_multiply_a_single_loss_across_flows() {
        let mut e = Estimate {
            rtt: Duration::from_millis(70),
            loss: 0.,
            samples: 0,
            lossy_intervals: 0,
            gap_credit: wire::BLOCK as u64,
            queue: 0.,
            rate: 8e6,
            unanswered: None,
            cwnd: 512 << 10,
        };
        assert!(e.spend_gap_credit(wire::BLOCK));
        e.account_loss(0);
        assert!(!e.spend_gap_credit(1));
        e.account_loss(1200);
        assert!(!e.spend_gap_credit(8192));
        e.account_loss(8192 - 1200);
        assert!(e.spend_gap_credit(8192));
        assert!(!e.spend_gap_credit(1));
        e.account_loss(u64::MAX);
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
            gap_credit: 0,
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
            gap_credit: 0,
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
        assert!(fast.protection_loss(256, false) > 0.);
        assert_eq!(fast.protection_loss(1024, false), 0.);
        let steady = Estimate {
            samples: 100,
            ..fast
        };
        assert_eq!(steady.protection_loss(256, false), 0.);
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
