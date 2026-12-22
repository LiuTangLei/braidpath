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
    sync::atomic::Ordering::Relaxed,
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
}

pub struct Port {
    tx: mpsc::Sender<Message>,
    pub incoming: mpsc::Sender<Bytes>,
    routes: Mutex<HashMap<u64, mpsc::Sender<Bytes>>>,
}
impl Port {
    pub fn new(tx: mpsc::Sender<Message>, incoming: mpsc::Sender<Bytes>) -> Self {
        Self {
            tx,
            incoming,
            routes: Mutex::default(),
        }
    }
    pub fn len(&self) -> usize {
        self.routes.lock().len()
    }
    pub fn send(&self, flow: u64, data: Bytes, start: Instant) -> bool {
        data.len() <= MAX_MESSAGE && self.tx.try_send(Message { flow, data, start }).is_ok()
    }
    pub fn subscribe(&self, id: u64) -> Result<mpsc::Receiver<Bytes>> {
        let mut routes = self.routes.lock();
        ensure!(
            routes.len() < MAX_FLOWS && !routes.contains_key(&id),
            "UDP flow limit"
        );
        let (tx, rx) = mpsc::channel(128);
        routes.insert(id, tx);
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
    if p.conn.send_datagram(frame).is_err() {
        return false;
    }
    p.account_udp(n);
    if repair { &p.repairs } else { &p.data }.fetch_add(n as u64, Relaxed);
    true
}
struct CopyFrame {
    due: Instant,
    deadline: Instant,
    avoid: usize,
    data: Bytes,
}

struct Sender<'a> {
    s: &'a Session,
    enc: Encoder,
    n: u64,
    close: Option<Instant>,
    k: u8,
    strength: u8,
    last: usize,
    copies: [VecDeque<CopyFrame>; 4],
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
                let best = self.s.paths.datagram(c.data.len(), self.s.game, None);
                let other = self
                    .s
                    .paths
                    .datagram(c.data.len(), self.s.game, Some(c.avoid));
                let choice = match (best, other) {
                    (Some(a), Some(b)) => {
                        let other = *b.estimate.read();
                        let best = *a.estimate.read();
                        if !other.silent() && other.rtt <= best.rtt + Duration::from_millis(20) {
                            Some(b)
                        } else {
                            Some(a)
                        }
                    }
                    (a, _) => a,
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
                .datagram(f.len(), false, skip)
                .or_else(|| self.s.paths.datagram(f.len(), false, None))
            {
                skip = Some(path.conn.stable_id());
                // A one-symbol block has only one independent equation.
                // Space its second transmission so one burst cannot erase both.
                if lone && self.copies[0].len() < 512 {
                    let now = Instant::now();
                    self.copies[0].push_back(CopyFrame {
                        due: now + Duration::from_millis(3),
                        deadline: now + Duration::from_millis(10),
                        avoid: path.conn.stable_id(),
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
            let Some(p) = self.s.paths.datagram(bytes, self.s.game, None) else {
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
                .datagram(bytes, self.s.game, Some(p.conn.stable_id()))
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
        let deadline = msg.start + Duration::from_millis(if game { 8 } else { 25 });
        if Instant::now() >= deadline {
            self.s.count.expired.fetch_add(1, Relaxed);
            return;
        }
        let count = msg.data.len().div_ceil(PART).max(1);
        let charge = msg.data.len() + count * (fec::HEADER + 20);
        let Some(reserved) = self.reserve(charge, deadline).await else {
            self.s.count.expired.fetch_add(1, Relaxed);
            return;
        };
        self.n += 1;
        for i in 0..count {
            let bytes = &msg.data[i * PART..((i + 1) * PART).min(msg.data.len())];
            let p = if i == 0 || self.s.budget.limited {
                reserved.clone()
            } else {
                self.s
                    .paths
                    .datagram(bytes.len() + fec::HEADER + 20, game, None)
                    .unwrap_or_else(|| reserved.clone())
            };
            let health = *p.estimate.read();
            let loss = health.protection_loss(msg.data.len(), game);
            if self.enc.used == 0 {
                (self.k, self.strength) = if game { (12, 0) } else { policy(loss) };
                self.close = Some((Instant::now() + Duration::from_millis(3)).min(deadline));
            }
            let mut frame = fec::header(self.enc.group, self.enc.used, 0, 20 + bytes.len());
            if self.strength == 0 {
                frame[0] = 3;
            }
            frame.put_u16(bytes.len() as u16);
            frame.put_u64(self.n);
            frame.put_u8(i as u8);
            frame.put_u8(count as u8);
            frame.put_u64(msg.flow);
            frame.extend_from_slice(bytes);
            let frame = frame.freeze();
            if Instant::now() >= deadline || !submit(self.s, &p, frame.clone(), false) {
                self.s.count.expired.fetch_add(1, Relaxed);
                return;
            }
            self.enc.push(&frame[fec::HEADER..], self.strength);
            self.last = p.conn.stable_id();
            if game {
                let diverse = self.s.paths.0.read().len() > 1;
                let n = copies(
                    loss,
                    health.standing_queue(p.conn.min_rtt()),
                    msg.data.len(),
                );
                let first = if diverse { 0 } else { 1100 };
                let delays = if n == 4 {
                    [first, 2700, 4400, 6000]
                } else {
                    [first, 3100, 5600, 0]
                };
                for (j, delay) in delays[..n].iter().enumerate() {
                    if self.copies[j].len() < 512 {
                        self.copies[j].push_back(CopyFrame {
                            due: msg.start + Duration::from_micros(*delay),
                            deadline,
                            avoid: self.last,
                            data: frame.clone(),
                        });
                    }
                }
            }
            if self.enc.used == self.k {
                self.flush();
            }
        }
    }
}

pub async fn transmit(s: &Session, mut rx: mpsc::Receiver<Message>) {
    let mut sender = Sender {
        s,
        enc: Encoder::default(),
        n: 0,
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
                Some(msg) => sender.send(msg).await,
                None => break,
            },
            _ = async { sleep_until(wake.unwrap().into()).await }, if wake.is_some() => {}
        }
    }
}

pub async fn receive(s: &Arc<Session>, mut rx: mpsc::Receiver<Bytes>) {
    let mut decoder = Decoder::default();
    let mut messages = Messages::default();
    while let Some(data) = rx.recv().await {
        let mut deliver = |body: Bytes, recovered: bool| {
            if recovered {
                s.count.recovered.fetch_add(1, Relaxed);
            }
            if let Some((flow, packet)) = messages.push(body) {
                let entry = s.dgrams.routes.lock().get(&flow).cloned();
                if let Some(tx) = entry {
                    if tx.try_send(packet).is_ok() {
                        s.count.delivered.fetch_add(1, Relaxed);
                    } else {
                        s.count.expired.fetch_add(1, Relaxed);
                    }
                } else if s.services.is_some()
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
        };
        if data.first() == Some(&3)
            && data.len() > fec::HEADER
            && data.len() <= fec::HEADER + 20 + PART
        {
            deliver(data.slice(fec::HEADER..), false);
        } else {
            decoder.receive(data, deliver);
        }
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
    let mut buf = [0; MAX_UDP + 1];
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
                if n > MAX_UDP || !s.dgrams.send(flow, Bytes::copy_from_slice(&buf[..n]), start) {
                    s.count.expired.fetch_add(1, Relaxed);
                }
            }
            _ = tokio::time::sleep(EXPIRY) => break,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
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
