//! One QUIC congestion controller per path. Application scheduling compares
//! arrival times, accounting for work already assigned but not yet delivered.
use crate::*;
use parking_lot::{Mutex, RwLock};
use quinn::Connection;
use serde_json::json;
use std::{
    sync::atomic::{AtomicU64, Ordering::Relaxed},
    time::Instant,
};
use tokio::time::sleep;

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
    fn wait(&self, now: Instant) -> Duration {
        self.next
            .saturating_duration_since(now + Duration::from_millis(2))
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
    limits: Mutex<Limits>,
    pub limited: bool,
}
impl Budget {
    pub fn new(rate: Option<u64>, groups: Vec<Option<u64>>) -> Arc<Self> {
        Arc::new(Self {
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
        if !self.limited || n == 0 {
            return Duration::ZERO;
        }
        let mut limits = self.limits.lock();
        let now = Instant::now();
        let Limits { all, groups } = &mut *limits;
        let mut buckets = all
            .iter_mut()
            .chain(groups.get_mut(group).and_then(Option::as_mut));
        let delay = buckets
            .by_ref()
            .map(|b| b.wait(now))
            .max()
            .unwrap_or_default();
        if delay.is_zero() {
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
    queue: f64,
    rate: f64,
    last_rx: Instant,
    cwnd: u64,
}
impl Estimate {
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
        self.last_rx.elapsed() > Duration::from_millis(110).max(self.rtt * 3)
    }

    fn cost(self, flight: u64, bytes: usize, urgent: bool) -> f64 {
        let rtt = self.rtt.as_secs_f64();
        let stale = self.silent();
        let serialized = (flight as f64 + bytes as f64) / self.rate;
        let backlog = (serialized - rtt).max(0.);
        let cost = rtt * 0.5 + self.queue + backlog + self.loss * (rtt + 0.025);
        let tie_break = if urgent {
            0.
        } else {
            serialized.min(rtt) * 0.4
        };
        cost + tie_break + if stale { 2. } else { 0. }
    }
}

pub struct Path {
    pub conn: Connection,
    pub group: usize,
    pub label: String,
    pub flight: AtomicU64,
    pub data: AtomicU64,
    pub repairs: AtomicU64,
    pub estimate: RwLock<Estimate>,
    udp_empty: usize,
    ready: Mutex<Instant>,
}
impl Path {
    pub fn new(conn: Connection, group: usize, label: String) -> Arc<Self> {
        let rtt = conn.rtt().max(Duration::from_micros(100));
        Arc::new(Self {
            udp_empty: conn.datagram_send_buffer_space(),
            ready: Mutex::new(Instant::now()),
            conn,
            group,
            label,
            flight: 0.into(),
            data: 0.into(),
            repairs: 0.into(),
            estimate: RwLock::new(Estimate {
                rtt,
                loss: 0.,
                samples: 0,
                queue: 0.,
                rate: 4e6,
                last_rx: Instant::now(),
                cwnd: 12000,
            }),
        })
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
        let now = Instant::now();
        let duration = Duration::from_secs_f64(bytes as f64 / self.estimate.read().rate);
        let mut ready = self.ready.lock();
        *ready = ((*ready).max(now) + duration).min(now + Duration::from_millis(20));
    }
    fn udp_arrival(&self, now: Instant) -> f64 {
        let e = *self.estimate.read();
        let wait = self.ready.lock().saturating_duration_since(now);
        e.cost(0, 0, true) + wait.as_secs_f64()
    }
    pub fn status(&self) -> serde_json::Value {
        let s = self.conn.stats();
        let e = *self.estimate.read();
        json!({"path":self.label,"uplink":self.group,"remote":self.conn.remote_address(),
            "rtt_us":e.rtt.as_micros(),"base_us":self.conn.min_rtt().as_micros(),
            "loss":e.loss,"queue_us":(e.queue*1e6) as u64,"flight":self.flight.load(Relaxed),
            "controller":congestion::snapshot(self.conn.congestion_state()),
            "cwnd":s.path.cwnd,"sent_packets":s.path.sent_packets,"lost_packets":s.path.lost_packets,
            "tx_bytes":s.udp_tx.bytes,"rx_bytes":s.udp_rx.bytes,"tx_batches":s.udp_tx.ios,"rx_batches":s.udp_rx.ios,
            "payload_tx":self.data.load(Relaxed),"protection_tx":self.repairs.load(Relaxed)})
    }
    pub async fn measure(&self) {
        let mut last = self.conn.stats();
        let mut time = Instant::now();
        let mut pending = 0u64;
        let mut lost = 0u64;
        let mut interval = tokio::time::interval(Duration::from_millis(50));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            let now = Instant::now();
            let next = self.conn.stats();
            let mut e = self.estimate.write();
            if next.udp_rx.datagrams != last.udp_rx.datagrams {
                e.last_rx = now;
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
            let dropped = next
                .path
                .lost_packets
                .saturating_sub(last.path.lost_packets);
            pending += n;
            e.samples += n;
            lost += dropped;
            if pending >= 24 || (pending >= 4 && lost > 0) {
                let current = (lost as f64 / pending as f64).min(1.);
                // React quickly to a burst and decay only on fresh evidence.
                let alpha = if current > e.loss { 0.55 } else { 0.2 };
                e.loss += alpha * (current - e.loss);
                pending = 0;
                lost = 0;
            }
            let tx = next.udp_tx.bytes.saturating_sub(last.udp_tx.bytes);
            let good = tx.saturating_sub(next.path.lost_bytes.saturating_sub(last.path.lost_bytes));
            let sample = good as f64 / now.duration_since(time).as_secs_f64().max(0.001);
            let ceiling = next.path.cwnd as f64 / rtt.as_secs_f64();
            if tx > 16000 {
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

#[derive(Default)]
pub struct Paths(pub RwLock<Vec<Arc<Path>>>);
impl Paths {
    pub fn pipeline(&self, chunk: usize, game: bool) -> usize {
        // Bound both userspace queueing and the amount a failed path strands.
        self.0
            .read()
            .iter()
            .map(|p| {
                let e = p.estimate.read();
                (if game {
                    e.cwnd as usize
                } else {
                    // Keep spare credit for native loss recovery. Selective
                    // receipts also have a bounded reassembly window.
                    (e.cwnd as f64 * (2. + (e.loss * 35.).min(3.))) as usize
                }) + chunk * 2
            })
            .sum::<usize>()
            .max(chunk)
    }
    pub fn datagram(&self, bytes: usize, game: bool, except: Option<usize>) -> Option<Arc<Path>> {
        let now = Instant::now();
        self.0
            .read()
            .iter()
            .filter(|p| {
                Some(p.conn.stable_id()) != except
                    && p.udp_room(bytes, game)
                    && p.conn.close_reason().is_none()
            })
            .min_by(|a, b| a.udp_arrival(now).total_cmp(&b.udp_arrival(now)))
            .cloned()
    }
    pub fn choose(&self, bytes: usize, urgent: bool, except: Option<usize>) -> Option<Arc<Path>> {
        let paths = self.0.read();
        paths
            .iter()
            .filter(|p| Some(p.conn.stable_id()) != except && p.conn.close_reason().is_none())
            .min_by(|a, b| {
                let cost = |p: &Path| {
                    p.estimate
                        .read()
                        .cost(p.flight.load(Relaxed), bytes, urgent)
                };
                cost(a).total_cmp(&cost(b))
            })
            .cloned()
    }
    pub fn status(&self) -> Vec<serde_json::Value> {
        self.0.read().iter().map(|p| p.status()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn queue_changes_arrival_order() {
        let fast = Estimate {
            rtt: Duration::from_millis(10),
            queue: 0.,
            loss: 0.,
            samples: 0,
            rate: 1e6,
            last_rx: Instant::now(),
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
