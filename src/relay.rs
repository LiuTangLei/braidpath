//! A relay handles opaque UDP. It never terminates the inner connection.
use crate::*;
use bytes::Bytes;
use path::Budget;
use serde_json::json;
use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, SocketAddr},
    sync::atomic::{AtomicU64, Ordering::Relaxed},
    time::Instant,
};
use tokio::{net::UdpSocket, sync::mpsc, task::JoinSet};

#[cfg(target_os = "linux")]
mod batch;

#[derive(Default)]
pub struct Traffic {
    up: AtomicU64,
    down: AtomicU64,
    limited_up: AtomicU64,
    limited_down: AtomicU64,
    queue_full: AtomicU64,
    peer_limit: AtomicU64,
    peer_errors: AtomicU64,
    deferred_up: AtomicU64,
    deferred_down: AtomicU64,
}
impl Traffic {
    pub fn report(&self) -> serde_json::Value {
        let up = self.limited_up.load(Relaxed);
        let down = self.limited_down.load(Relaxed);
        let full = self.queue_full.load(Relaxed);
        let limit = self.peer_limit.load(Relaxed);
        let errors = self.peer_errors.load(Relaxed);
        json!({"unix_ms":status::now_ms(),"bytes_up":self.up.load(Relaxed),"bytes_down":self.down.load(Relaxed),
            "dropped":up+down+full+limit+errors,"limited_up":up,"limited_down":down,"queue_full":full,
            "peer_limit":limit,"peer_errors":errors,"deferred_up":self.deferred_up.load(Relaxed),
            "deferred_down":self.deferred_down.load(Relaxed)})
    }
}
struct Packet {
    at: Instant,
    bytes: Bytes,
}

pub async fn run(args: cli::Relay) -> Result<()> {
    let socket = net::udp(args.listen)?;
    let stats = Arc::new(Traffic::default());
    let counters = stats.clone();
    status::start(&args.stats, None, Arc::new(move || counters.report()))?;
    forward(
        socket,
        args.target,
        args.allow_source,
        Budget::new(args.rate_bps, vec![]),
        stats,
        512,
    )
    .await
}

pub fn lease(bind: SocketAddr, range: (u16, u16)) -> Result<UdpSocket> {
    for port in range.0..=range.1 {
        if let Ok(sock) = net::udp(SocketAddr::new(bind.ip(), port)) {
            return Ok(sock);
        }
    }
    bail!("relay port pool exhausted")
}

pub async fn forward(
    socket: UdpSocket,
    target: SocketAddr,
    allow: Vec<IpAddr>,
    budget: Arc<Budget>,
    traffic: Arc<Traffic>,
    max: usize,
) -> Result<()> {
    let socket = Arc::new(socket);
    let mut clients = HashMap::<SocketAddr, mpsc::Sender<Packet>>::new();
    let mut peers = JoinSet::new();
    let mut data = vec![0; 65536];
    loop {
        let (n, source) = tokio::select! {
            received = crate::net::recv_shared(&socket, &mut data) => received?,
            done = peers.join_next(), if !peers.is_empty() => {
                if !matches!(done, Some(Ok(Ok(())))) {
                    traffic.peer_errors.fetch_add(1, Relaxed);
                }
                continue;
            }
        };
        if n == 0
            || !allow
                .iter()
                .any(|ip| ip.to_canonical() == source.ip().to_canonical())
        {
            continue;
        }
        let Some(at) = budget.reserve_relay(n) else {
            traffic.limited_up.fetch_add(1, Relaxed);
            continue;
        };
        if clients.get(&source).is_none_or(mpsc::Sender::is_closed) {
            clients.retain(|_, tx| !tx.is_closed());
            if clients.len() >= max {
                traffic.peer_limit.fetch_add(1, Relaxed);
                continue;
            }
            let (tx, rx) = mpsc::channel(256);
            clients.insert(source, tx);
            peers.spawn(relay_peer(
                socket.clone(),
                target,
                source,
                rx,
                budget.clone(),
                traffic.clone(),
            ));
        }
        if clients[&source]
            .try_send(Packet {
                at,
                bytes: Bytes::copy_from_slice(&data[..n]),
            })
            .is_err()
        {
            traffic.queue_full.fetch_add(1, Relaxed);
        }
    }
}

async fn relay_peer(
    listener: Arc<UdpSocket>,
    target: SocketAddr,
    source: SocketAddr,
    mut packets: mpsc::Receiver<Packet>,
    budget: Arc<Budget>,
    stats: Arc<Traffic>,
) -> Result<()> {
    let upstream = net::udp(net::wildcard(target))?;
    upstream.connect(target).await?;
    #[cfg(target_os = "linux")]
    if !budget.limited {
        return batch::forward(&upstream, &listener, source, &mut packets, &stats).await;
    }
    let mut buf = vec![0; 65536];
    // Each direction keeps FIFO order. A delayed upload must not block
    // return traffic, or put the shared listener to sleep. The receive
    // socket continues to drain even when the downstream budget is full.
    let mut upload: Option<Packet> = None;
    let mut replies = VecDeque::<Packet>::new();
    loop {
        let now = Instant::now();
        if let Some(p) = upload.take_if(|p| p.at <= now) {
            let n = upstream.send(&p.bytes).await?;
            stats.up.fetch_add(n as u64, Relaxed);
        }
        while replies.front().is_some_and(|p| p.at <= now) {
            let p = replies.pop_front().unwrap();
            let n = listener.send_to(&p.bytes, source).await?;
            stats.down.fetch_add(n as u64, Relaxed);
        }
        let due = upload.iter().chain(replies.front()).map(|p| p.at).min();
        let wake = due.unwrap_or_else(|| now + Duration::from_secs(30));
        tokio::select! {
            packet = packets.recv(), if upload.is_none() => {
                let Some(packet) = packet else { break };
                if packet.at > Instant::now() {
                    stats.deferred_up.fetch_add(1, Relaxed);
                }
                upload = Some(packet);
            }
            n = upstream.recv(&mut buf) => {
                let n = n?;
                if replies.len() == 256 {
                    stats.queue_full.fetch_add(1, Relaxed);
                    continue;
                }
                let Some(at) = budget.reserve_relay(n) else {
                    stats.limited_down.fetch_add(1, Relaxed);
                    continue;
                };
                if replies.is_empty() && at <= Instant::now() {
                    listener.send_to(&buf[..n], source).await?;
                    stats.down.fetch_add(n as u64, Relaxed);
                } else {
                    replies.push_back(Packet { at, bytes:Bytes::copy_from_slice(&buf[..n]) });
                    stats.deferred_down.fetch_add(1, Relaxed);
                }
            }
            _ = tokio::time::sleep_until(wake.into()) => {
                if due.is_none() { break; }
            }
        }
    }
    Ok(())
}
