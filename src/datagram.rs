//! Unordered delivery. Fragment first, protect the resulting symbols, and
//! release a message as soon as its last missing fragment arrives on any path.
use crate::*;
use crate::{
    fec::{self, Decoder, Encoder, PART},
    path::Path,
    session::Session,
};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use parking_lot::Mutex;
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    net::SocketAddr,
    sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed},
    time::Instant,
};
use tokio::{net::UdpSocket, sync::mpsc, time::sleep_until};

pub const MAX_UDP: usize = 4096;
const MAX_MESSAGE: usize = MAX_UDP + 262;
const FRAGMENTS: usize = MAX_MESSAGE.div_ceil(PART);
const EXPIRY: Duration = Duration::from_secs(90);
const MAX_FLOWS: usize = 1024;

pub struct Message {
    flow: u64,
    data: Bytes,
    start: Instant,
    sparse: bool,
}

impl Message {
    fn deadline(&self, game: bool) -> Instant {
        self.start + Duration::from_millis(if game { 8 } else { 25 })
    }
    fn fragment(&self, id: u64, index: usize, count: usize, code: Option<(u64, u8)>) -> Bytes {
        let bytes = &self.data[index * PART..((index + 1) * PART).min(self.data.len())];
        let mut frame = if let Some((group, slot)) = code {
            fec::header(group, slot, 0, 20 + bytes.len())
        } else {
            // An uncoded message never enters the erasure block decoder.
            let mut buf = BytesMut::with_capacity(21 + bytes.len());
            buf.put_u8(3);
            buf
        };
        frame.put_u16(bytes.len() as u16);
        frame.put_u64(id);
        frame.put_u8(index as u8);
        frame.put_u8(count as u8);
        frame.put_u64(self.flow);
        frame.extend_from_slice(bytes);
        frame.freeze()
    }
}

// Dense small-packet streams can hit a packet-rate limit well before
// the byte limit. Carry recent bodies inside the next original instead
// of emitting a separate packet for each equation. History contains only
// the original body, never previously bundled data.
#[derive(Default)]
struct Recent {
    next_backup: Option<Instant>,
    bodies: VecDeque<(Instant, Bytes)>,
    pair: Encoder,
    first: Option<Instant>,
}
impl Recent {
    // An ACK or receive batch can compress two otherwise spaced arrivals.
    // Charge both intervals and never let unused time accumulate past two.
    fn allow_backup(&mut self, now: Instant, spacing: Duration) -> bool {
        let next = self.next_backup.unwrap_or(now).max(now);
        if next > now + spacing {
            return false;
        }
        self.next_backup = Some(next + spacing);
        true
    }

    // A busy narrow route can afford a repair symbol for two messages
    // more readily than a full extra copy of each. Originals still
    // leave immediately. Carry the equation in the next datagram only
    // if both originals are fresh, without a timer or a third packet.
    fn protect(&mut self, now: Instant, body: &[u8], groups: &AtomicU64) -> Bytes {
        let mut previous = None;
        if self
            .first
            .is_some_and(|t| now.saturating_duration_since(t) >= Duration::from_millis(25))
        {
            self.pair = Encoder::default();
        } else if self.pair.used == 2 {
            self.pair.close(|p| previous = Some(p));
        }
        if self.pair.used == 0 {
            self.pair.group = groups.fetch_add(1, Relaxed);
            self.first = Some(now);
        }
        let mut original = fec::header(self.pair.group, self.pair.used, 0, body.len());
        original.extend_from_slice(body);
        self.pair.push(body, 1);
        let Some(p) = previous else {
            return original.freeze();
        };
        let mut out = BytesMut::with_capacity(3 + p.len() + original.len());
        out.put_u8(4);
        out.put_u16(p.len() as u16);
        out.extend_from_slice(&p);
        out.extend_from_slice(&original);
        out.freeze()
    }
    fn pack(&mut self, now: Instant, original: Bytes, depth: u8) -> Bytes {
        let mut total = original.len();
        let mut used = 0;
        for (then, body) in self.bodies.iter().take(depth as usize) {
            if now.saturating_duration_since(*then) >= Duration::from_millis(20)
                || total + body.len() > PART + 21
            {
                break;
            }
            total += body.len();
            used += 1;
        }
        let frame = if used == 0 {
            original.clone()
        } else {
            let mut out = BytesMut::with_capacity(total);
            out.put_u8(3);
            for (_, body) in self.bodies.iter().take(used).rev() {
                out.extend_from_slice(body);
            }
            out.extend_from_slice(&original[1..]);
            out.freeze()
        };
        if self.bodies.len() == 2 {
            self.bodies.pop_back();
        }
        self.bodies.push_front((now, original.slice(1..)));
        frame
    }
}

fn unpack(mut bodies: Bytes, mut deliver: impl FnMut(Bytes)) {
    for _ in 0..3 {
        if bodies.len() < 20 {
            break;
        }
        let size = 20 + u16::from_be_bytes([bodies[0], bodies[1]]) as usize;
        if size > bodies.len() {
            break;
        }
        deliver(bodies.split_to(size));
    }
}

pub enum Outgoing {
    Message(Message),
    Spare(CopyFrame),
}

enum Destination {
    Local(Arc<UdpSocket>, SocketAddr),
    Connected(Arc<UdpSocket>, Bytes),
}

struct Inbox {
    tx: mpsc::Sender<Bytes>,
    destination: Option<Destination>,
    last: Instant,
}

impl Inbox {
    fn deliver(&mut self, packet: Bytes) -> bool {
        // The mapping is already known. Avoid a task wakeup for the
        // common writable case, retaining the bounded queue for backpressure.
        if self.tx.capacity() == self.tx.max_capacity()
            && let Some(target) = &self.destination
        {
            let sent = match target {
                Destination::Local(socket, addr) => socket.try_send_to(&packet, *addr),
                Destination::Connected(socket, key) => {
                    let Some(payload) = packet.strip_prefix(key.as_ref()) else {
                        return false;
                    };
                    if payload.len() > MAX_UDP {
                        return false;
                    }
                    socket.try_send(payload)
                }
            };
            if sent.is_ok() {
                self.last = Instant::now();
                return true;
            }
        }
        self.tx.try_send(packet).is_ok()
    }
}

pub struct Port {
    sequence: AtomicU64,
    groups: AtomicU64,
    pub last_incoming: AtomicUsize,
    recent: Mutex<Recent>,
    tx: mpsc::Sender<Outgoing>,
    incoming: mpsc::Sender<Bytes>,
    messages: Mutex<Messages>,
    routes: Mutex<HashMap<u64, Inbox>>,
}
impl Port {
    pub fn new(tx: mpsc::Sender<Outgoing>, incoming: mpsc::Sender<Bytes>) -> Self {
        Self {
            sequence: 1.into(),
            groups: 0.into(),
            last_incoming: 0.into(),
            recent: Mutex::default(),
            tx,
            incoming,
            messages: Mutex::default(),
            routes: Mutex::default(),
        }
    }
    pub fn serial(&self) -> u64 {
        self.sequence.load(Relaxed)
    }
    pub fn len(&self) -> usize {
        self.routes.lock().len()
    }
    pub fn subscribe(&self, id: u64) -> Result<mpsc::Receiver<Bytes>> {
        self.register(id, None)
    }
    pub fn local(
        &self,
        id: u64,
        socket: Arc<UdpSocket>,
        peer: SocketAddr,
    ) -> Result<mpsc::Receiver<Bytes>> {
        self.register(id, Some(Destination::Local(socket, peer)))
    }
    fn register(&self, id: u64, destination: Option<Destination>) -> Result<mpsc::Receiver<Bytes>> {
        let mut routes = self.routes.lock();
        ensure!(
            routes.len() < MAX_FLOWS && !routes.contains_key(&id),
            "UDP flow limit"
        );
        let (tx, rx) = mpsc::channel(128);
        routes.insert(
            id,
            Inbox {
                tx,
                destination,
                last: Instant::now(),
            },
        );
        Ok(rx)
    }
    pub fn remove(&self, id: u64) {
        self.routes.lock().remove(&id);
    }
}

#[derive(Default)]
struct Assembly {
    flow: u64,
    size: usize,
    parts: [Option<Bytes>; FRAGMENTS],
    total: usize,
    done: bool,
}
#[derive(Default)]
struct Messages {
    highest: u64,
    items: BTreeMap<u64, Assembly>,
}
impl Messages {
    fn push(&mut self, mut part: Bytes) -> Option<(u64, Bytes)> {
        if part.len() < 20 {
            return None;
        }
        let size = part.get_u16() as usize;
        let id = part.get_u64();
        let index = part.get_u8() as usize;
        let count = part.get_u8() as usize;
        let flow = part.get_u64();
        if size > part.len()
            || size > PART
            || count > FRAGMENTS
            || index >= count
            || (index + 1 < count && size != PART)
            || id < self.highest.saturating_sub(2047)
        {
            return None;
        }
        part.truncate(size);
        if id > self.highest {
            self.highest = id;
            while self
                .items
                .first_key_value()
                .is_some_and(|(&key, _)| key < id.saturating_sub(2047))
            {
                self.items.pop_first();
            }
        }
        let msg = self.items.entry(id).or_insert_with(|| Assembly {
            flow,
            total: count,
            ..Default::default()
        });
        if msg.done || count != msg.total || flow != msg.flow || msg.parts[index].is_some() {
            return None;
        }
        if count == 1 {
            msg.done = true;
            return Some((flow, part));
        }
        msg.size += part.len();
        msg.parts[index] = Some(part);
        if msg.size > MAX_MESSAGE || msg.parts[..count].iter().any(Option::is_none) {
            return None;
        }
        msg.done = true;
        let mut body = BytesMut::with_capacity(msg.size);
        for p in &mut msg.parts[..count] {
            body.extend_from_slice(&p.take().unwrap());
        }
        Some((flow, body.freeze()))
    }
}

fn policy(loss: f64) -> (u8, u8) {
    if loss >= 0.10 {
        (4, 2)
    } else if loss >= 0.035 {
        (8, 2)
    } else if loss >= 0.002 {
        (10, 1)
    } else {
        (12, 0)
    }
}
fn copies(loss: f64, congested: bool, size: usize) -> usize {
    if congested {
        1
    } else if loss >= 0.16 && size <= 384 {
        4
    } else if loss >= 0.07 {
        3
    } else if loss >= 0.015 {
        2
    } else {
        1
    }
}
fn submit(s: &Session, p: &Path, frame: Bytes, repair: bool) -> bool {
    let n = frame.len();
    // Original fragments share a whole-message reservation. Optional
    // protection must fit the remaining budget without delaying originals.
    if repair && !s.budget.charge(p.group, n).is_zero() {
        return false;
    }
    emit(p, frame, if repair { 0 } else { n })
}
fn emit(p: &Path, frame: Bytes, original: usize) -> bool {
    let n = frame.len();
    if p.conn.send_datagram(frame).is_err() {
        return false;
    }
    p.account_udp(n);
    if original > 0 {
        p.data.fetch_add(original as u64, Relaxed);
    }
    if n > original {
        p.repairs.fetch_add((n - original) as u64, Relaxed);
    }
    true
}
// Keep the common one-fragment, unpaced case on the socket task. Only
// the queue owner mutates erasure blocks or schedules timed protection.
impl Session {
    pub fn send_datagram(&self, flow: u64, data: Bytes, start: Instant) -> bool {
        let len = data.len();
        if len > MAX_MESSAGE {
            return false;
        }
        let mut msg = Message {
            flow,
            data,
            start,
            sparse: false,
        };
        if len <= PART
            && !self.budget.limited
            && let Some(path) = self.paths.datagram(len + 21, self.game, &[])
        {
            let health = *path.estimate.read();
            let loss = health.protection_loss(len, self.game);
            let busy = if len <= 384 {
                path.queued_outbound(health)
            } else {
                health.standing_queue(path.conn.min_rtt())
            };
            // Bound speculative copies by the number of messages per
            // flight. A stream of small packets can fill a packet-limited
            // queue even if it occupies very little bandwidth.
            let spacing =
                (health.rtt / 24).clamp(Duration::from_micros(2500), Duration::from_millis(10));
            let sparse = len <= 384 && self.dgrams.recent.lock().allow_backup(start, spacing);
            msg.sparse = sparse && !self.game;
            let dense = !self.game && len <= 384 && !msg.sparse;
            let alternate = if self.game || (msg.sparse && !busy) {
                alternative(self, &path, len + 21, &[])
            } else {
                None
            };
            let shared = alternate.as_ref().is_some_and(|p| p.route == path.route);
            let narrow = !self.game
                && len <= 384
                && (shared || alternate.is_none())
                && self.budget.routes.narrow(&path, start);
            let direct = if self.game {
                (len <= 384 || copies(loss, busy, len) == 1) && alternate.is_some()
            } else {
                narrow || dense || policy(loss).1 == 0 || alternate.is_some()
            };
            if direct {
                // On a narrow route, prefer a healthy companion that
                // just carried the request. Its ACK can ride on this reply
                // without another packet in the shared queue.
                let path = if narrow && self.services.is_some() {
                    let incoming = self.dgrams.last_incoming.load(Relaxed);
                    self.paths
                        .0
                        .read()
                        .iter()
                        .find(|p| {
                            p.conn.stable_id() == incoming
                                && p.route == path.route
                                && p.conn.close_reason().is_none()
                                && p.udp_room(len + 21, false)
                                && {
                                    let e = *p.estimate.read();
                                    // The request socket can look slower
                                    // precisely because it had no reply
                                    // on which to piggyback its last ACK.
                                    !e.silent() && e.rtt <= health.rtt + net::DATAGRAM_ACK_DELAY
                                }
                        })
                        .cloned()
                        .unwrap_or(path)
                } else {
                    path
                };
                let frame = msg.fragment(self.dgrams.sequence.fetch_add(1, Relaxed), 0, 1, None);
                let deadline = msg.deadline(self.game);
                if Instant::now() >= deadline {
                    return false;
                }
                // A single congested uplink does not benefit from sending
                // two full datagrams back to back on different source ports.
                let original = frame.len();
                let mut output = frame.clone();
                if !self.game && len <= 384 && (!shared || narrow) {
                    // Copies on one route can be lost together, before the
                    // first ACK even reports a change in capacity. Spread
                    // those copies over time when messages keep arriving.
                    let depth = if narrow {
                        u8::from(busy || loss >= 0.01)
                    } else {
                        policy(loss).1
                    };
                    let mut recent = self.dgrams.recent.lock();
                    let packed = if narrow && depth > 0 && loss < 0.18 {
                        recent.protect(start, &frame[1..], &self.dgrams.groups)
                    } else {
                        recent.pack(start, frame.clone(), depth)
                    };
                    if path.udp_room(packed.len(), false) {
                        output = packed;
                    }
                }
                if !emit(&path, output, original) {
                    return false;
                }
                if let Some(alt) = alternate.filter(|_| !narrow) {
                    self.interactive_copies([path, alt], frame, &msg, sparse, loss, busy);
                }
                return true;
            }
        }
        self.dgrams.tx.try_send(Outgoing::Message(msg)).is_ok()
    }
    // Multiple sockets on the same route can lose every immediate copy
    // together. Carry recent bodies on one already scheduled backup, never
    // on the first packet and never recursively on the following copies.
    fn companion(&self, p: &Path, msg: &Message, frame: &Bytes) -> Bytes {
        let packed = self.dgrams.recent.lock().pack(msg.start, frame.clone(), 2);
        if p.udp_room(packed.len(), self.game) {
            packed
        } else {
            frame.clone()
        }
    }

    fn interactive_copies(
        &self,
        [path, alt]: [Arc<Path>; 2],
        frame: Bytes,
        msg: &Message,
        sparse: bool,
        loss: f64,
        busy: bool,
    ) {
        let deadline = msg.deadline(self.game);
        let send = |p: &Path, packet: Bytes| {
            if Instant::now() >= deadline || !submit(self, p, packet, true) {
                self.count.expired.fetch_add(1, Relaxed);
            }
        };
        if path.route == alt.route && !busy && msg.data.len() <= 384 {
            send(&alt, self.companion(&alt, msg, &frame));
        } else {
            send(&alt, frame.clone());
        }
        if busy || msg.data.len() > 384 {
            return;
        }
        let loss = loss.max(alt.estimate.read().loss);
        let protect = loss >= 0.035;
        if !self.game && !protect && path.route == alt.route {
            return;
        }
        // Use an independent third entrance for isolated exchanges.
        // Extra sockets on the same route are reserved for game or loss.
        let third = alternative(self, &path, frame.len(), &[&alt])
            .filter(|p| self.game || protect || (p.route != path.route && p.route != alt.route));
        if let Some(p) = &third {
            send(p, frame.clone());
        }
        if (self.game && sparse) || protect {
            let schedule = |spare, delay| {
                let copy = CopyFrame {
                    due: msg.start + Duration::from_micros(delay),
                    deadline,
                    route: CopyRoute::Selected(spare),
                    data: frame.clone(),
                };
                if self.dgrams.tx.try_send(Outgoing::Spare(copy)).is_err() {
                    self.count.expired.fetch_add(1, Relaxed);
                }
            };
            // Immediate copies provide route diversity. If the spare
            // takes longer than the stagger just to traverse its extra
            // distance, protect the fastest outbound leg again instead.
            let fourth = third
                .as_ref()
                .and_then(|p| alternative(self, &path, frame.len(), &[&alt, p]));
            if self.game
                && let Some(p) = &fourth
                && (protect || p.route != path.route)
            {
                send(p, frame.clone());
            }
            let spare = fourth.filter(|p| match p.extra_us().zip(path.extra_us()) {
                Some((extra, first)) => extra <= first + 1300,
                None => true,
            });
            schedule(spare.unwrap_or(path), 1300);
            if (self.game && protect) || loss >= 0.09 {
                schedule(alt, 2700);
            }
        }
    }
}

fn alternative(s: &Session, best: &Path, len: usize, sent: &[&Path]) -> Option<Arc<Path>> {
    let now = Instant::now();
    let rtt = best.estimate.read().rtt;
    let peer = best.conn.remote_address().ip();
    // Two different UDP tuples can still lead to the same relay.
    // Prefer a different entrance/uplink for both requests and replies.
    s.paths
        .0
        .read()
        .iter()
        .filter(|other| {
            if std::ptr::eq(other.as_ref(), best)
                || sent.iter().any(|p| std::ptr::eq(other.as_ref(), *p))
                || !other.udp_room(len, s.game)
                || other.conn.close_reason().is_some()
            {
                return false;
            }
            let estimate = *other.estimate.read();
            !estimate.silent()
                && (other.close_in_direction(best)
                    || peer == other.conn.remote_address().ip()
                    || (other.conn.min_rtt() <= rtt + Duration::from_millis(20)
                        && estimate.rtt <= rtt * 2))
        })
        .map(|p| {
            let shared = p.route == best.route || sent.iter().any(|other| p.route == other.route);
            (p, shared, p.udp_arrival(now))
        })
        .min_by(|a, b| a.1.cmp(&b.1).then_with(|| a.2.total_cmp(&b.2)))
        .map(|(p, _, _)| p.clone())
}

enum CopyRoute {
    Choose(Option<Arc<Path>>),
    Selected(Arc<Path>),
}
pub struct CopyFrame {
    due: Instant,
    deadline: Instant,
    route: CopyRoute,
    data: Bytes,
}

struct Sender<'a> {
    s: &'a Session,
    enc: Encoder,
    close: Option<Instant>,
    k: u8,
    strength: u8,
    last: usize,
    copies: [VecDeque<CopyFrame>; 5],
}
impl Sender<'_> {
    fn next(&self) -> Option<Instant> {
        self.copies
            .iter()
            .filter_map(|q| q.front().map(|c| c.due))
            .chain(self.close)
            .min()
    }
    fn tick(&mut self) {
        let now = Instant::now();
        if self.close.is_some_and(|d| d <= now) {
            self.flush();
        }
        for queue in &mut self.copies {
            while queue.front().is_some_and(|v| v.due <= now) {
                let c = queue.pop_front().unwrap();
                if now >= c.deadline {
                    self.s.count.expired.fetch_add(1, Relaxed);
                    continue;
                }
                let choice = match c.route {
                    CopyRoute::Selected(p) => p.udp_room(c.data.len(), true).then_some(p),
                    CopyRoute::Choose(avoid) => avoid
                        .and_then(|p| alternative(self.s, &p, c.data.len(), &[]))
                        .or_else(|| self.s.paths.datagram(c.data.len(), self.s.game, &[])),
                };
                if !choice.is_some_and(|p| submit(self.s, &p, c.data, true)) {
                    self.s.count.expired.fetch_add(1, Relaxed);
                }
            }
        }
    }
    fn flush(&mut self) {
        let mut skip = Some(self.last);
        let lone = self.enc.used == 1 && self.strength == 2;
        self.enc.close(|f| {
            if let Some(path) = self
                .s
                .paths
                .datagram(f.len(), false, skip.as_slice())
                .or_else(|| self.s.paths.datagram(f.len(), false, &[]))
            {
                skip = Some(path.conn.stable_id());
                // A one-symbol block has only one independent equation.
                // Space its second transmission so one burst cannot erase both.
                if lone && self.copies[0].len() < 512 {
                    let now = Instant::now();
                    self.copies[0].push_back(CopyFrame {
                        due: now + Duration::from_millis(3),
                        deadline: now + Duration::from_millis(10),
                        route: CopyRoute::Choose(Some(path.clone())),
                        data: f.clone(),
                    });
                }
                if !submit(self.s, &path, f, true) {
                    self.s.count.expired.fetch_add(1, Relaxed);
                }
            }
        });
        self.close = None;
    }
    async fn reserve(&mut self, bytes: usize, deadline: Instant) -> Option<Arc<Path>> {
        // Charging pieces individually could send an unusable prefix every
        // time one message is larger than the configured burst.
        loop {
            if Instant::now() >= deadline {
                return None;
            }
            let Some(p) = self.s.paths.datagram(bytes, self.s.game, &[]) else {
                // A full QUIC queue during startup is often transient. Keep
                // originals in the bounded application queue until admission
                // or expiry. Real-time traffic never waits for this backlog.
                if self.s.game || self.s.paths.0.read().is_empty() {
                    return None;
                }
                let wake = (Instant::now() + Duration::from_millis(1)).min(deadline);
                sleep_until(wake.into()).await;
                self.tick();
                continue;
            };
            let mut wait = self.s.budget.charge(p.group, bytes);
            if wait.is_zero() {
                return Some(p);
            }
            if let Some(other) = self
                .s
                .paths
                .datagram(bytes, self.s.game, &[p.conn.stable_id()])
                && other.group != p.group
            {
                wait = wait.min(self.s.budget.charge(other.group, bytes));
                if wait.is_zero() {
                    return Some(other);
                }
            }
            let wake = Instant::now() + wait;
            if wake >= deadline {
                return None;
            }
            sleep_until(wake.into()).await;
            self.tick();
        }
    }
    async fn send(&mut self, msg: Message) {
        let game = self.s.game;
        let deadline = msg.deadline(game);
        if Instant::now() >= deadline {
            self.s.count.expired.fetch_add(1, Relaxed);
            return;
        }
        let count = msg.data.len().div_ceil(PART).max(1);
        let charge = msg.data.len() + count * (if game { 21 } else { fec::HEADER + 20 });
        let Some(reserved) = self.reserve(charge, deadline).await else {
            self.s.count.expired.fetch_add(1, Relaxed);
            return;
        };
        let id = self.s.dgrams.sequence.fetch_add(1, Relaxed);
        for i in 0..count {
            let bytes = &msg.data[i * PART..((i + 1) * PART).min(msg.data.len())];
            let p = if i == 0 || self.s.budget.limited {
                reserved.clone()
            } else {
                self.s
                    .paths
                    .datagram(bytes.len() + fec::HEADER + 20, game, &[])
                    .unwrap_or_else(|| reserved.clone())
            };
            let health = *p.estimate.read();
            let loss = health.protection_loss(msg.data.len(), game);
            if self.enc.used == 0 {
                (self.k, self.strength) = if game { (12, 0) } else { policy(loss) };
                if self.strength > 0 {
                    self.enc.group = self.s.dgrams.groups.fetch_add(1, Relaxed);
                    self.close = Some((Instant::now() + Duration::from_millis(3)).min(deadline));
                }
            }
            let code = (self.strength > 0).then_some((self.enc.group, self.enc.used));
            let frame = msg.fragment(id, i, count, code);
            if Instant::now() >= deadline || !submit(self.s, &p, frame.clone(), false) {
                self.s.count.expired.fetch_add(1, Relaxed);
                return;
            }
            if code.is_some() {
                self.enc.push(&frame[fec::HEADER..], self.strength);
            }
            self.last = p.conn.stable_id();
            if game {
                let diverse = alternative(self.s, &p, frame.len(), &[]).is_some();
                let busy = health.standing_queue(p.conn.min_rtt());
                let n = copies(loss, busy, msg.data.len());
                let first = if diverse { 0 } else { 1100 };
                let delays = if n == 4 {
                    [first, 2700, 4400, 6000]
                } else {
                    [first, 3100, 5600, 0]
                };
                for (j, delay) in delays[..n].iter().enumerate() {
                    if self.copies[j].len() < 512 {
                        let data = if j == 0
                            && !diverse
                            && !busy
                            && !self.s.budget.limited
                            && msg.data.len() <= 384
                        {
                            self.s.companion(&p, &msg, &frame)
                        } else {
                            frame.clone()
                        };
                        self.copies[j].push_back(CopyFrame {
                            due: msg.start + Duration::from_micros(*delay),
                            deadline,
                            route: CopyRoute::Choose((j % 2 == 0).then(|| p.clone())),
                            data,
                        });
                    }
                }
            }
            if self.enc.used == self.k
                || (msg.sparse
                    && code.is_some()
                    && alternative(self.s, &p, frame.len(), &[]).is_some())
            {
                self.flush();
            }
        }
    }
}

pub async fn transmit(s: &Session, mut rx: mpsc::Receiver<Outgoing>) {
    let mut sender = Sender {
        s,
        enc: Encoder::default(),
        close: None,
        k: 0,
        strength: 0,
        last: 0,
        copies: Default::default(),
    };
    loop {
        sender.tick();
        let wake = sender.next();
        tokio::select! {
            biased;
            msg = rx.recv() => match msg {
                Some(Outgoing::Message(msg)) => sender.send(msg).await,
                Some(Outgoing::Spare(copy)) => {
                    if sender.copies[4].len() < 512 {
                        let queue = &mut sender.copies[4];
                        let i = queue.partition_point(|c| c.due <= copy.due);
                        queue.insert(i, copy);
                    } else {
                        s.count.expired.fetch_add(1, Relaxed);
                    }
                }
                None => break,
            },
            _ = async { sleep_until(wake.unwrap().into()).await }, if wake.is_some() => {}
        }
    }
}

// Uncoded interactive frames can enter the flow queue in the QUIC reader
// itself. Serialize deduplication and creation of a new UDP mapping across
// paths, including parity recovered by the independent FEC worker.
impl Session {
    pub fn receive_datagram(self: &Arc<Self>, data: Bytes) {
        if data.first() == Some(&3) && (21..=21 + PART).contains(&data.len()) {
            let mut messages = self.dgrams.messages.lock();
            unpack(data.slice(1..), |part| {
                dispatch(self, &mut messages, part, false)
            });
        } else if matches!(data.first(), Some(1 | 4))
            && data.len() <= fec::HEADER + PART + 20
            && self.dgrams.incoming.try_send(data).is_err()
        {
            self.count.expired.fetch_add(1, Relaxed);
        }
    }
}

fn dispatch(s: &Arc<Session>, messages: &mut Messages, body: Bytes, recovered: bool) {
    if recovered {
        s.count.recovered.fetch_add(1, Relaxed);
    }
    if let Some((flow, packet)) = messages.push(body) {
        if let Some(inbox) = s.dgrams.routes.lock().get_mut(&flow) {
            if inbox.deliver(packet) {
                s.count.delivered.fetch_add(1, Relaxed);
            } else {
                s.count.expired.fetch_add(1, Relaxed);
            }
            return;
        }
        if s.services.is_some()
            && let Ok(rx) = s.dgrams.subscribe(flow)
        {
            let s = s.clone();
            tokio::spawn(async move {
                tokio::select! {
                    _ = s.stop.cancelled() => {},
                    result = serve(&s, flow, packet, rx) => {
                        if result.is_err() {
                            s.count.rejected.fetch_add(1, Relaxed);
                        }
                    }
                }
                s.dgrams.remove(flow);
            });
        } else {
            s.count.rejected.fetch_add(1, Relaxed);
        }
    }
}

fn decode(decoder: &mut Decoder, mut data: Bytes, mut emit: impl FnMut(Bytes, bool)) {
    if data.first() == Some(&4) {
        if data.len() < 3 {
            return;
        }
        data.advance(1);
        let n = data.get_u16() as usize;
        if n <= fec::HEADER || n + fec::HEADER >= data.len() {
            return;
        }
        decoder.receive(data.split_to(n), &mut emit);
    }
    decoder.receive(data, emit);
}

pub async fn receive(s: &Arc<Session>, mut rx: mpsc::Receiver<Bytes>) {
    let mut decoder = Decoder::default();
    while let Some(data) = rx.recv().await {
        decode(&mut decoder, data, |body, recovered| {
            dispatch(s, &mut s.dgrams.messages.lock(), body, recovered)
        });
    }
}

// Each destination gets its own connected socket, including SOCKS UDP.
// A later packet cannot change the destination behind an existing mapping.
async fn serve(s: &Session, flow: u64, first: Bytes, mut rx: mpsc::Receiver<Bytes>) -> Result<()> {
    let services = s.services.as_ref().unwrap();
    let (socket, prefix) = match first.first() {
        Some(0) => {
            let addr = services.target.context("no fixed UDP service")?;
            let udp = UdpSocket::bind(net::wildcard(addr)).await?;
            udp.connect(addr).await?;
            (udp, 1)
        }
        Some(1) if s.game => {
            let (addr, len) = socks::parse(&first[1..])?;
            (
                timeout(Duration::from_secs(5), socks::connect_udp(services, addr)).await??,
                1 + len,
            )
        }
        _ => bail!("bad UDP target"),
    };
    let key = first.slice(..prefix);
    ensure!(first.len() - prefix <= MAX_UDP, "oversized UDP");
    socket.send(&first[prefix..]).await?;
    s.count.delivered.fetch_add(1, Relaxed);
    let socket = Arc::new(socket);
    if let Some(inbox) = s.dgrams.routes.lock().get_mut(&flow) {
        inbox.destination = Some(Destination::Connected(socket.clone(), key.clone()));
    }
    let mut buf = [0; MAX_UDP + 1];
    let mut idle = EXPIRY;
    loop {
        tokio::select! {
            d = rx.recv() => {
                let Some(d) = d else { break };
                ensure!(d.starts_with(&key) && d.len() - prefix <= MAX_UDP, "UDP mapping changed");
                socket.send(&d[prefix..]).await?;
            }
            n = socket.recv(&mut buf) => {
                let n = n?;
                let start = Instant::now();
                if n > MAX_UDP || !s.send_datagram(flow, Bytes::copy_from_slice(&buf[..n]), start) {
                    s.count.expired.fetch_add(1, Relaxed);
                }
            }
            _ = tokio::time::sleep(idle) => {
                // One-way traffic through a writable socket does not
                // wake this task. Check the last direct write on expiry.
                let routes = s.dgrams.routes.lock();
                let Some(inbox) = routes.get(&flow) else { break };
                idle = EXPIRY.saturating_sub(inbox.last.elapsed());
                if idle.is_zero() { break; }
                continue;
            },
        }
        idle = EXPIRY;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_bunched_messages_spend_two_protection_intervals() {
        let t = Instant::now();
        let spacing = Duration::from_millis(4);
        let mut r = Recent::default();
        for now in [t, t + Duration::from_secs(1)] {
            assert!(r.allow_backup(now, spacing));
            assert!(r.allow_backup(now, spacing));
            assert!(!r.allow_backup(now + spacing / 2, spacing));
            assert!(r.allow_backup(now + spacing, spacing));
            assert!(!r.allow_backup(now + spacing, spacing));
        }
    }

    #[test]
    fn piggybacked_parity_recovers_either_loss_and_expires() {
        let groups = AtomicU64::new(0);
        let mut r = Recent::default();
        let t = Instant::now();
        let frames: Vec<_> = [0, 9, 18, 27, 43]
            .into_iter()
            .enumerate()
            .map(|(i, ms)| {
                let mut body = vec![i as u8; 36 + i];
                body[..2].copy_from_slice(&(16 + i as u16).to_be_bytes());
                r.protect(t + Duration::from_millis(ms), &body, &groups)
            })
            .collect();
        assert_eq!(frames[2][0], 4);
        assert_eq!(frames[4][0], 1);
        assert_eq!(groups.load(Relaxed), 3);
        for lost in 0..2 {
            let mut seen = vec![];
            let mut decoder = Decoder::default();
            for i in [2, 1 - lost, 2] {
                decode(&mut decoder, frames[i].clone(), |body, recovered| {
                    let id = body[2] as usize;
                    assert_eq!(recovered, id == lost);
                    assert!(body[2..36 + id].iter().all(|&v| v as usize == id));
                    seen.push(id);
                });
            }
            seen.sort();
            assert_eq!(seen, vec![0, 1, 2]);
        }
        for n in 0..=3 {
            decode(
                &mut Decoder::default(),
                frames[2].slice(..n),
                |_, _| panic!(),
            );
        }
    }
    #[tokio::test]
    async fn direct_writes_are_bound_to_the_registered_endpoint() {
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        socket.connect(target.local_addr().unwrap()).await.unwrap();
        socket.writable().await.unwrap();
        let (tx, mut rx) = mpsc::channel(2);
        let mut inbox = Inbox {
            tx,
            destination: Some(Destination::Connected(socket, Bytes::from_static(b"addr"))),
            last: Instant::now(),
        };
        assert!(!inbox.deliver(Bytes::from_static(b"other")));
        assert!(!inbox.deliver(Bytes::from_static(b"ad")));
        assert!(inbox.deliver(Bytes::from_static(b"addrping")));
        let mut buf = [0; 16];
        let n = timeout(Duration::from_secs(1), target.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"ping");
        assert!(rx.try_recv().is_err());
        inbox.tx.try_send(Bytes::from_static(b"addrfirst")).unwrap();
        assert!(inbox.deliver(Bytes::from_static(b"addrnext")));
        assert_eq!(rx.try_recv().unwrap(), &b"addrfirst"[..]);
        assert_eq!(rx.try_recv().unwrap(), &b"addrnext"[..]);
    }

    #[tokio::test]
    async fn direct_replicas_and_recovered_frames_deliver_once() {
        let session = Session::new(rand::random(), true, None, path::Budget::new(None, vec![]));
        let mut rx = session.dgrams.subscribe(7).unwrap();
        let message = Message {
            flow: 7,
            data: Bytes::from_static(b"move"),
            start: Instant::now(),
            sparse: true,
        };
        for id in 1..=2 {
            let frame = message.fragment(id, 0, 1, None);
            let recovery = || {
                dispatch(
                    &session,
                    &mut session.dgrams.messages.lock(),
                    frame.slice(1..),
                    true,
                )
            };
            if id == 1 {
                recovery();
            }
            session.receive_datagram(frame.clone());
            session.receive_datagram(frame.clone());
            if id == 2 {
                recovery();
            }
            assert_eq!(rx.try_recv().unwrap(), message.data);
            assert!(rx.try_recv().is_err());
        }
        assert_eq!(session.count.delivered.load(Relaxed), 2);
        session.stop.cancel();
    }
    #[test]
    fn protection_tracks_loss() {
        assert_eq!(policy(0.), (12, 0));
        assert_eq!(policy(0.16), (4, 2));
        assert!(copies(0.15, false, 128) > copies(0.001, false, 128));
        assert_eq!(copies(0.20, false, 128), 4);
        assert_eq!(copies(0.20, false, 1024), 3);
        assert_eq!(copies(0.15, true, 128), 1);
    }
    #[test]
    fn packed_history_recovers_two_missing_messages_and_never_grows_recursively() {
        let start = Instant::now();
        let mut history = Recent::default();
        let mut packets = Vec::new();
        for id in 1..=4 {
            let now = start + Duration::from_millis(id * 3);
            let message = Message {
                flow: 9,
                data: Bytes::from(vec![id as u8; 128]),
                start: now,
                sparse: false,
            };
            packets.push(history.pack(now, message.fragment(id, 0, 1, None), 2));
        }
        assert_eq!(packets[3].len(), 1 + 3 * (20 + 128));
        let mut seen = Messages::default();
        let mut ids = Vec::new();
        for index in [2, 0, 3, 1, 3] {
            unpack(packets[index].slice(1..), |part| {
                if let Some((flow, body)) = seen.push(part) {
                    assert_eq!(flow, 9);
                    ids.push(body[0]);
                }
            });
            if index == 2 {
                assert_eq!(ids, [1, 2, 3]);
            }
        }
        assert_eq!(ids, [1, 2, 3, 4]);
        let late = history.pack(start + Duration::from_millis(50), packets[0].clone(), 2);
        assert_eq!(late, packets[0]);
    }

    #[tokio::test]
    async fn a_game_companion_can_recover_an_entire_missing_burst() -> Result<()> {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
        let listener = net::server(
            "127.0.0.1:0".parse()?,
            &credentials::Identity {
                cert: cert.cert.pem(),
                key: cert.signing_key.serialize_pem(),
                token: String::new(),
            },
        )?;
        let dialer = net::Dialer::new(&cert.cert.pem(), net::Traffic::Datagram { game: true })?;
        let addr = listener.endpoint.local_addr()?;
        let uplink = net::Uplink::default();
        let s = Session::new([9; 16], true, None, path::Budget::new(None, vec![]));
        let mut peers = Vec::new();
        for _ in 0..2 {
            let (local, peer) = tokio::try_join!(dialer.dial(addr, "localhost", &uplink), async {
                Ok(listener.endpoint.accept().await.context("closed")?.await?)
            })?;
            s.attach(Path::new(local, 0, "same".into(), 1, false))?;
            peers.push(peer);
        }
        let mut received = s.dgrams.subscribe(7)?;
        for n in 1..=3 {
            assert!(s.send_datagram(7, Bytes::from(vec![n; 128]), Instant::now()));
        }
        // Discard the first two messages on both sockets. Only a companion
        // to the third message can deliver their bodies in the same frame.
        let packet = timeout(Duration::from_secs(3), async {
            loop {
                let packet = tokio::select! {
                    p=peers[0].read_datagram()=>p?,
                    p=peers[1].read_datagram()=>p?,
                };
                if packet.first() == Some(&3) && packet.len() == 1 + 3 * (20 + 128) {
                    break Ok::<_, anyhow::Error>(packet);
                }
            }
        })
        .await??;
        s.receive_datagram(packet.clone());
        s.receive_datagram(packet);
        for n in 1..=3 {
            assert_eq!(&received.try_recv()?[..], &[n; 128]);
        }
        assert!(received.try_recv().is_err());
        s.stop.cancel();
        Ok(())
    }
    #[test]
    fn reassembly_out_of_order_exactly_once() {
        let mut r = Messages::default();
        let mut count = 0;
        for index in [2, 1, 2, 0, 1, 0] {
            let mut b = BytesMut::new();
            b.put_u16(PART as u16);
            b.put_u64(1);
            b.put_u8(index);
            b.put_u8(3);
            b.put_u64(8);
            b.put_bytes(index, PART);
            let out = r.push(b.freeze());
            if let Some((id, buf)) = out {
                count += 1;
                assert_eq!(id, 8);
                assert_eq!(buf.len(), PART * 3);
                assert_eq!((buf[0], buf[PART], buf[PART * 2]), (0, 1, 2));
            }
        }
        assert_eq!(count, 1);
        assert!(r.items.get(&1).unwrap().done);
    }
}
