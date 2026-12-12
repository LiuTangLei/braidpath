use super::shutdown::Shutdown;
use super::stats::{self, Metrics};
use anyhow::{Result, ensure};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, watch},
    task::JoinSet,
    time::{Instant, timeout},
};
use tracing::{debug, info};

mod batch;
mod budget;
use batch::{Batch, Receiver};
use budget::Budget;
pub(crate) use budget::HostBudget;

pub(super) const MAX_DATAGRAM_BYTES: u16 = 2048;

pub struct Options {
    pub listen: SocketAddr,
    pub target: SocketAddr,
    pub allow: Vec<IpAddr>,
    pub rate: u64,
    pub drop_every: u64,
    pub stats: Metrics,
}
fn count(metrics: &Metrics, direction: &str, f: impl FnOnce(&mut stats::RelayDirection)) {
    metrics.state(|s| {
        // Avoid allocating a String on every datagram once the counter exists.
        if let Some(counters) = s.relay.get_mut(direction) {
            f(counters);
        } else {
            f(s.relay.entry(direction.to_owned()).or_default());
        }
    });
}

struct Mapping {
    back: Arc<UdpSocket>,
    sender: mpsc::Sender<Vec<u8>>,
    activity: Arc<Mutex<Instant>>,
}

/// Charge the original datagrams, even when the kernel delivered one burst.
fn admit<'a>(
    batch: Batch<'a>,
    budget: &Budget,
    metrics: &Metrics,
    direction: &'static str,
    mut impaired: impl FnMut() -> bool,
) -> Option<Batch<'a>> {
    let received = batch.count();
    let (mut oversize, mut dropped, mut limited) = (0, 0, 0);
    let admitted = budget.with_credit(|take| {
        batch.retain(|len| {
            if len > usize::from(MAX_DATAGRAM_BYTES) {
                oversize += 1;
            } else if impaired() {
                dropped += 1;
            } else if !take(len) {
                limited += 1;
            } else {
                return true;
            }
            false
        })
    });
    count(metrics, direction, |d| {
        d.received += received;
        d.oversize_dropped += oversize;
        d.impairment_dropped += dropped;
        d.budget_dropped += limited;
    });
    admitted
}

fn send_segmented(
    socket: &UdpSocket,
    peer: Option<SocketAddr>,
    data: &Batch<'_>,
    metrics: &Metrics,
    direction: &'static str,
) -> bool {
    if !data.try_segment(socket, peer) {
        return false;
    }
    count(metrics, direction, |d| {
        d.forwarded += data.count();
        d.forwarded_bytes += data.bytes.len() as u64;
    });
    true
}

fn forward(mapping: &Mapping, data: Batch<'_>, metrics: &Metrics) {
    *mapping.activity.lock().expect("relay activity") = Instant::now();
    if send_segmented(&mapping.back, None, &data, metrics, stats::FORWARD) {
        return;
    }
    for packet in data.packets() {
        match mapping.back.try_send(packet) {
            Ok(n) => count(metrics, stats::FORWARD, |d| {
                d.forwarded += 1;
                d.forwarded_bytes += n as u64;
            }),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                enqueue(&mapping.sender, packet, metrics)
            }
            Err(_) => count(metrics, stats::FORWARD, |d| d.socket_send_dropped += 1),
        }
    }
}

fn enqueue(sender: &mpsc::Sender<Vec<u8>>, data: &[u8], metrics: &Metrics) {
    match sender.try_reserve() {
        Ok(permit) => {
            permit.send(data.to_vec());
            count(metrics, stats::FORWARD, |d| d.queue_enqueued += 1);
        }
        Err(error) => count(metrics, stats::FORWARD, |d| match error {
            mpsc::error::TrySendError::Closed(_) => d.mapping_closed_dropped += 1,
            mpsc::error::TrySendError::Full(_) => d.queue_full_dropped += 1,
        }),
    }
}

async fn discard_queued(receiver: &mut mpsc::Receiver<Vec<u8>>, metrics: &Metrics, shutdown: bool) {
    receiver.close();
    // Closing prevents new reservations, but a sender may already own a permit.
    // Await those admitted packets too so a concurrent timeout loses no counts.
    while receiver.recv().await.is_some() {
        count(metrics, stats::FORWARD, |d| {
            if shutdown {
                d.shutdown_dropped += 1;
            } else {
                d.mapping_expired_queue_dropped += 1;
            }
        });
    }
}
/// If an awaited UDP send is cancelled by its mapping timeout, account all unsent datagrams.
struct Sending<'a> {
    metrics: &'a Metrics,
    direction: &'static str,
    remaining: u64,
}
impl Drop for Sending<'_> {
    fn drop(&mut self) {
        if self.remaining != 0 {
            count(self.metrics, self.direction, |d| {
                d.socket_send_cancelled_dropped += self.remaining
            });
        }
    }
}

// A path MTU probe may exceed the outgoing interface MTU. Drop just
// that datagram, keeping the peer mapping and its source port alive.
fn message_too_large(error: &std::io::Error) -> bool {
    #[cfg(unix)]
    return error.raw_os_error() == Some(rustix::io::Errno::MSGSIZE.raw_os_error());
    #[cfg(windows)]
    return error.raw_os_error() == Some(10040); // WSAEMSGSIZE
    #[cfg(not(any(unix, windows)))]
    false
}

async fn send(
    socket: &UdpSocket,
    batches: [Option<Batch<'_>>; 2],
    peer: Option<SocketAddr>,
    metrics: &Metrics,
    direction: &'static str,
) -> std::io::Result<()> {
    let mut guard = Sending {
        metrics,
        direction,
        remaining: batches.iter().flatten().map(Batch::count).sum(),
    };
    for data in batches.into_iter().flatten() {
        if send_segmented(socket, peer, &data, metrics, direction) {
            guard.remaining -= data.count();
            continue;
        }
        for packet in data.packets() {
            let result = match peer {
                Some(peer) => socket.send_to(packet, peer).await,
                None => socket.send(packet).await,
            };
            guard.remaining -= 1;
            count(metrics, direction, |d| match &result {
                Ok(n) => {
                    d.forwarded += 1;
                    d.forwarded_bytes += *n as u64;
                }
                Err(_) => d.socket_send_dropped += 1,
            });
            if let Err(error) = result {
                if !message_too_large(&error) {
                    return Err(error);
                }
            }
        }
    }
    Ok(())
}

async fn open_mapping(
    peer: SocketAddr,
    target: SocketAddr,
    front: Arc<UdpSocket>,
    budget: Arc<Budget>,
    metrics: Metrics,
    mut quit: watch::Receiver<bool>,
    tasks: &mut JoinSet<()>,
) -> std::io::Result<Mapping> {
    let back = UdpSocket::bind(if target.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .await?;
    super::transport::datagram_socket_buffers(socket2::SockRef::from(&back), "relay-back");
    back.connect(target).await?;
    let mut inbound = Receiver::connected(&back);
    let back = Arc::new(back);
    let activity = Arc::new(Mutex::new(Instant::now()));
    let (sender, mut rx) = mpsc::channel::<Vec<u8>>(32);
    let mapping = Mapping {
        back: back.clone(),
        sender,
        activity: activity.clone(),
    };
    tasks.spawn(async move {
        const IDLE: Duration = Duration::from_secs(30);
        loop {
            let action = async {
                let ready = tokio::select! {
                    data = rx.recv() => {
                        let mut data = data.ok_or(std::io::ErrorKind::BrokenPipe)?;
                        return send(&back, [Some(Batch::single(&mut data)), None], None, &metrics, stats::FORWARD).await;
                    },
                    received = inbound.responses(&back) => received?,
                };
                let first = admit(ready.first, &budget, &metrics, stats::RETURN, || false);
                let (next, result) = match ready.next {
                    Ok(tail) => (tail.and_then(|b| admit(b, &budget, &metrics, stats::RETURN, || false)), Ok(())),
                    Err(error) => (None, Err(error)),
                };
                send(&front, [first, next], Some(peer), &metrics, stats::RETURN).await?;
                result
            };
            let result = tokio::select! {
                _ = quit.changed() => break,
                result = timeout(IDLE, action) => result,
            };
            match result {
                Ok(Ok(())) => {}
                Ok(Err(error)) if message_too_large(&error) => {}
                Err(_) if activity.lock().expect("relay activity").elapsed() < IDLE => {}
                _ => break,
            }
        }
        let shutting_down = *quit.borrow();
        discard_queued(&mut rx, &metrics, shutting_down).await;
    });
    Ok(mapping)
}

pub async fn run(options: Options) -> Result<()> {
    let front = Arc::new(UdpSocket::bind(options.listen).await?);
    run_on_socket(options, front, true).await
}

/// `announce` keeps per-relay lifecycle and statistics logs at info level;
/// mesh allocations, which can be numerous, log them at debug level.
pub(crate) async fn run_on_socket(
    options: Options,
    front: Arc<UdpSocket>,
    announce: bool,
) -> Result<()> {
    run_with_budget(options, front, announce, None).await
}

pub(crate) async fn run_on_socket_with_budget(
    options: Options,
    front: Arc<UdpSocket>,
    announce: bool,
    host: Arc<HostBudget>,
) -> Result<()> {
    run_with_budget(options, front, announce, Some(host)).await
}

async fn run_with_budget(
    options: Options,
    front: Arc<UdpSocket>,
    announce: bool,
    host: Option<Arc<HostBudget>>,
) -> Result<()> {
    ensure!(
        !options.allow.is_empty(),
        "relay requires at least one allowed client source IP"
    );
    ensure!(
        (64_000..=super::MAX_RATE_BPS).contains(&options.rate),
        "invalid relay rate"
    );
    ensure!(
        options.drop_every == 0 || options.drop_every >= 2,
        "invalid impairment interval"
    );
    super::transport::datagram_socket_buffers(
        socket2::SockRef::from(front.as_ref()),
        "relay-front",
    );
    let budget = Arc::new(Budget::new(options.rate, host));
    let mut peers: HashMap<SocketAddr, Mapping> = HashMap::new();
    let mut tasks = JoinSet::new();
    let (stop, _) = watch::channel(false);
    let mut ingress = Receiver::new(&front);
    let mut packets = 0u64;
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    let mut shutdown = Shutdown::new();
    options.stats.readiness(true, 0);
    if announce {
        info!(listen=%front.local_addr()?,target=%options.target,drop_every=options.drop_every,"fixed-target relay ready");
    } else {
        debug!(listen=%front.local_addr()?,target=%options.target,"mesh relay allocation ready");
    }
    let result = loop {
        let (peer, batch) = tokio::select! {
            _ = shutdown.wait() => break Ok(()),
            _ = tick.tick() => {
                peers.retain(|_, mapping| !mapping.sender.is_closed());
                if announce {
                    info!(mappings=peers.len(), packets, "relay statistics");
                } else {
                    debug!(mappings=peers.len(), packets, "mesh relay statistics");
                }
                continue;
            },
            received = ingress.recv(&front) => match received {
                Ok(data) => data,
                Err(error) if message_too_large(&error) => continue,
                Err(error) => break Err(error.into()),
            },
            _ = tasks.join_next(), if !tasks.is_empty() => continue,
        };
        if !options.allow.contains(&peer.ip()) {
            count(&options.stats, stats::FORWARD, |d| {
                d.received += batch.count();
                d.unauthorized_dropped += batch.count();
            });
            continue;
        }
        let Some(data) = admit(batch, &budget, &options.stats, stats::FORWARD, || {
            packets += 1;
            options.drop_every > 0 && packets.is_multiple_of(options.drop_every)
        }) else {
            continue;
        };
        if let Some(mapping) = peers.get(&peer) {
            if !mapping.sender.is_closed() {
                forward(mapping, data, &options.stats);
                continue;
            }
            peers.remove(&peer);
        }
        if peers.len() >= 64 {
            count(&options.stats, stats::FORWARD, |d| {
                d.mapping_limit_dropped += data.count()
            });
            continue;
        }
        match open_mapping(
            peer,
            options.target,
            front.clone(),
            budget.clone(),
            options.stats.clone(),
            stop.subscribe(),
            &mut tasks,
        )
        .await
        {
            Ok(mapping) => {
                forward(&mapping, data, &options.stats);
                peers.insert(peer, mapping);
            }
            Err(error) => {
                count(&options.stats, stats::FORWARD, |d| {
                    d.mapping_error_dropped += data.count()
                });
                debug!(%peer, %error, "relay mapping unavailable");
            }
        }
    };
    options.stats.readiness(false, 0);
    let _ = stop.send(true);
    peers.clear();
    let joined = timeout(Duration::from_secs(2), async {
        while tasks.join_next().await.is_some() {}
    })
    .await
    .is_ok();
    if !joined {
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
    options.stats.state(|s| {
        s.shutdown_complete = joined;
        s.drain_incomplete = !joined;
    });
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn oversized_return_probe_does_not_cancel_the_next_packet() {
        let front = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let metrics = Metrics::new("relay-test");
        // Force EMSGSIZE on loopback without changing the host interface MTU.
        let mut probe = vec![0; 65_508];
        let mut data = *b"ok";
        send(
            &front,
            [
                Some(Batch::single(&mut probe)),
                Some(Batch::single(&mut data)),
            ],
            Some(peer.local_addr().unwrap()),
            &metrics,
            stats::RETURN,
        )
        .await
        .unwrap();
        let mut buf = [0; 8];
        let (len, source) = timeout(Duration::from_secs(1), peer.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(source, front.local_addr().unwrap());
        assert_eq!(&buf[..len], b"ok");
        metrics.state(|state| {
            let counters = &state.relay[stats::RETURN];
            assert_eq!(counters.forwarded, 1);
            assert_eq!(counters.socket_send_dropped, 1);
            assert_eq!(counters.socket_send_cancelled_dropped, 0);
        });
    }

    #[test]
    fn queue_overload_and_closed_mapping_preserve_drop_accounting() {
        let metrics = Metrics::new("relay-test");
        let (sender, mut receiver) = mpsc::channel(1);
        enqueue(&sender, b"admitted", &metrics);
        enqueue(&sender, b"overload", &metrics);
        assert_eq!(receiver.try_recv().unwrap(), b"admitted");
        assert!(receiver.try_recv().is_err());
        drop(receiver);
        enqueue(&sender, b"closed", &metrics);
        metrics.state(|state| {
            let counters = &state.relay[stats::FORWARD];
            assert_eq!(counters.queue_enqueued, 1);
            assert_eq!(counters.queue_full_dropped, 1);
            assert_eq!(counters.mapping_closed_dropped, 1);
        });
    }

    #[tokio::test]
    async fn mapping_drain_waits_for_an_already_reserved_packet() {
        for shutdown in [false, true] {
            let metrics = Metrics::new("relay-drain-test");
            let (sender, mut receiver) = mpsc::channel(1);
            let permit = sender.try_reserve().unwrap();
            let recorded = metrics.clone();
            let drain = tokio::spawn(async move {
                discard_queued(&mut receiver, &recorded, shutdown).await;
            });
            tokio::task::yield_now().await;
            assert!(!drain.is_finished(), "reserved packet was abandoned");
            assert!(sender.is_closed());
            permit.send(vec![1]);
            timeout(Duration::from_secs(1), drain)
                .await
                .unwrap()
                .unwrap();
            metrics.state(|state| {
                let counters = &state.relay[stats::FORWARD];
                assert_eq!(counters.shutdown_dropped, u64::from(shutdown));
                assert_eq!(counters.mapping_expired_queue_dropped, u64::from(!shutdown));
            });
        }
    }

    #[tokio::test(start_paused = true)]
    async fn direct_forwarding_preserves_one_way_mapping_activity_and_idle_cleanup() {
        // Real sockets, controlled clock; keep timer auto-advance from racing IO.
        let busy = tokio::spawn(async {
            loop {
                tokio::task::yield_now().await;
            }
        });
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = front.local_addr().unwrap();
        client.connect(address).await.unwrap();
        let metrics = Metrics::new("one-way-mapping");
        let relay = tokio::spawn(run_on_socket(
            Options {
                listen: address,
                target: target.local_addr().unwrap(),
                allow: vec![address.ip()],
                rate: 10_000_000_000,
                drop_every: 0,
                stats: metrics.clone(),
            },
            front,
            false,
        ));
        let mut original = None;
        for _ in 0..4 {
            client.send(b"one-way").await.unwrap();
            let mut buffer = [0; 16];
            let (n, source) = target.recv_from(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..n], b"one-way");
            if let Some(old) = original {
                assert_eq!(source, old, "active one-way mapping expired");
            } else {
                original = Some(source);
            }
            tokio::time::advance(Duration::from_secs(20)).await;
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
        }
        metrics.state(|s| {
            assert_eq!(s.relay[stats::FORWARD].forwarded, 4);
            assert!(
                s.relay[stats::FORWARD].queue_enqueued <= 1,
                "steady forwarding still wakes the queue worker"
            );
        });
        tokio::time::advance(Duration::from_secs(40)).await;
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        // The front map retires closed workers on its next five-second sweep.
        tokio::time::advance(Duration::from_secs(6)).await;
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        let _reclaimed = UdpSocket::bind(original.unwrap())
            .await
            .expect("idle mapping retained its socket");
        relay.abort();
        let _ = relay.await;
        busy.abort();
        let _ = busy.await;
    }

    #[cfg(unix)]
    #[test]
    fn mapping_socket_exhaustion_keeps_existing_flows_and_recovers() {
        const CHILD: &str = "BRAIDPATH_RELAY_FD_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new("sh")
                .args([
                    "-c",
                    "ulimit -n 64 && exec \"$1\" --exact runtime::relay::tests::mapping_socket_exhaustion_keeps_existing_flows_and_recovers --nocapture",
                    "relay-fd-test",
                ])
                .arg(std::env::current_exe().unwrap())
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        // Exhaust only the isolated child's 64-descriptor allowance.
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let target_address = target.local_addr().unwrap();
                let echo = tokio::spawn(async move {
                    let mut bytes = [0; 64];
                    loop {
                        let (n, peer) = target.recv_from(&mut bytes).await.unwrap();
                        target.send_to(&bytes[..n], peer).await.unwrap();
                    }
                });
                let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                let address = front.local_addr().unwrap();
                let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                first.connect(address).await.unwrap();
                second.connect(address).await.unwrap();
                let metrics = Metrics::new("relay-fd-test");
                let relay = tokio::spawn(run_on_socket(
                    Options {
                        listen: address,
                        target: target_address,
                        allow: vec![address.ip()],
                        rate: 10_000_000,
                        drop_every: 0,
                        stats: metrics.clone(),
                    },
                    front,
                    true,
                ));
                async fn round_trip(socket: &UdpSocket) {
                    timeout(Duration::from_secs(2), async {
                        socket.send(b"still-alive").await.unwrap();
                        let mut bytes = [0; 64];
                        let n = socket.recv(&mut bytes).await.unwrap();
                        assert_eq!(&bytes[..n], b"still-alive");
                    })
                    .await
                    .unwrap();
                }
                round_trip(&first).await;
                let mut held = Vec::new();
                while let Ok(file) = std::fs::File::open("/dev/null") {
                    held.push(file);
                    assert!(held.len() < 128, "child descriptor limit was not applied");
                }
                second.send(b"cannot-open-mapping").await.unwrap();
                timeout(Duration::from_secs(2), async {
                    loop {
                        let mut dropped = false;
                        metrics
                            .state(|s| dropped = s.relay[stats::FORWARD].mapping_error_dropped > 0);
                        if dropped {
                            break;
                        }
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .unwrap();
                assert!(
                    !relay.is_finished(),
                    "one failed mapping terminated the relay"
                );
                round_trip(&first).await;
                drop(held);
                round_trip(&second).await;
                relay.abort();
                echo.abort();
            });
    }
}
