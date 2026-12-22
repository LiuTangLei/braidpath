//! A relay handles opaque UDP. It never terminates the inner connection.
use crate::*;
use bytes::Bytes;
use path::Budget;
use serde_json::json;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::atomic::{AtomicU64, Ordering::Relaxed},
};
use tokio::{net::UdpSocket, sync::mpsc, task::JoinSet};

#[derive(Default)]
pub struct Traffic {
    up: AtomicU64,
    down: AtomicU64,
    drops: AtomicU64,
}
impl Traffic {
    pub fn report(&self) -> serde_json::Value {
        json!({"unix_ms":status::now_ms(),"bytes_up":self.up.load(Relaxed),"bytes_down":self.down.load(Relaxed),"dropped":self.drops.load(Relaxed)})
    }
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
    let mut clients = HashMap::<SocketAddr, mpsc::Sender<Bytes>>::new();
    let mut peers = JoinSet::new();
    let mut data = vec![0; 65536];
    loop {
        let (n, source) = tokio::select! {
            received = socket.recv_from(&mut data) => received?,
            done = peers.join_next(), if !peers.is_empty() => {
                if !matches!(done, Some(Ok(Ok(())))) {
                    traffic.drops.fetch_add(1, Relaxed);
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
        if !budget.charge(0, n).is_zero() {
            traffic.drops.fetch_add(1, Relaxed);
            continue;
        }
        if clients.get(&source).is_none_or(mpsc::Sender::is_closed) {
            clients.retain(|_, tx| !tx.is_closed());
            if clients.len() >= max {
                traffic.drops.fetch_add(1, Relaxed);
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
            .try_send(Bytes::copy_from_slice(&data[..n]))
            .is_err()
        {
            traffic.drops.fetch_add(1, Relaxed);
        }
    }
}

async fn relay_peer(
    listener: Arc<UdpSocket>,
    target: SocketAddr,
    source: SocketAddr,
    mut packets: mpsc::Receiver<Bytes>,
    budget: Arc<Budget>,
    stats: Arc<Traffic>,
) -> Result<()> {
    let upstream = net::udp(net::wildcard(target))?;
    upstream.connect(target).await?;
    let mut buf = vec![0; 65536];
    loop {
        tokio::select! {
            packet = packets.recv() => {
                let Some(bytes) = packet else { break };
                let n = upstream.send(&bytes).await?;
                stats.up.fetch_add(n as u64, Relaxed);
            }
            n = upstream.recv(&mut buf) => {
                let n = n?;
                if !budget.charge(0, n).is_zero() {
                    stats.drops.fetch_add(1, Relaxed);
                    continue;
                }
                listener.send_to(&buf[..n], source).await?;
                stats.down.fetch_add(n as u64, Relaxed);
            }
            _ = tokio::time::sleep(Duration::from_secs(30)) => break,
        }
    }
    Ok(())
}
