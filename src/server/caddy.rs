//! In-process Caddy endpoint. Go owns HTTP/3 and the authenticated sessions.
//! Both directions transfer immutable Bytes. The native shim manages their
//! backing storage. No network I/O runs on a native callback.
use super::*;
use bytes::Bytes;
use std::{
    net::SocketAddr,
    sync::{
        LazyLock,
        atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering::Relaxed},
    },
    time::Instant,
};
use tokio::{
    runtime::Runtime,
    sync::{Mutex as AsyncMutex, mpsc, oneshot},
};
use tokio_util::sync::CancellationToken;

pub enum StreamKind {
    Bidi,
    Uni,
    // The download clock selected short records. A partial read on
    // an unrestricted path can produce exactly the same payload size.
    ShortUni,
    // Local scheduling hint only. Preserve the wire format of a UNI.
    OrderedUni,
}

pub enum Event {
    Close,
    Datagram(Bytes),
    Stream {
        id: u32,
        kind: StreamKind,
        header: Bytes,
        data: Bytes,
    },
    Receipt {
        id: u32,
        accepted: bool,
    },
}
type Emit = Arc<dyn Fn(Event) -> bool + Send + Sync>;

/// All active sites share a Tokio runtime. The last site releases it.
static RUNTIME: LazyLock<Mutex<Weak<Runtime>>> = LazyLock::new(Mutex::default);

pub struct Gateway {
    runtime: Arc<Runtime>,
    server: Arc<Server>,
    slots: Arc<Semaphore>,
}
impl Gateway {
    pub fn new(config: &[u8]) -> Result<Self> {
        let services: cli::Services = serde_json::from_slice(config)?;
        ensure!(
            services.proxy || services.target.is_some() || services.tcp_target.is_some(),
            "no service configured"
        );
        ensure!(
            services.proxy || !services.proxy_allow_private,
            "missing proxy"
        );
        ensure!(
            services.max_rate_bps.is_none_or(|n| n >= 8000),
            "invalid rate"
        );
        let mut shared = RUNTIME.lock();
        let runtime = match shared.upgrade() {
            Some(rt) => rt,
            None => {
                let rt = Arc::new(
                    tokio::runtime::Builder::new_multi_thread()
                        .enable_all()
                        .event_interval(13)
                        .build()?,
                );
                *shared = Arc::downgrade(&rt);
                rt
            }
        };
        Ok(Self {
            runtime,
            server: Server::new(services, String::new(), None),
            slots: Arc::new(Semaphore::new(128 * session::MAX_PATHS)),
        })
    }

    pub fn open(
        &self,
        peer: &str,
        request: &[u8],
        emit: impl Fn(Event) -> bool + Send + Sync + 'static,
    ) -> Result<Ingress> {
        ensure!(request.len() <= 4096, "oversized admission");
        let peer = peer.parse()?;
        let request = serde_json::from_slice(request)?;
        ensure!(
            matches!(request, Request::Attach { .. } | Request::QualifyGame),
            "invalid request"
        );
        let slot = self
            .slots
            .clone()
            .try_acquire_owned()
            .context("gateway path limit")?;
        let ingress = Ingress::new(peer, emit, Some(slot));
        let channel = &ingress.channel;
        let path = channel.clone();
        let server = self.server.clone();
        self.runtime.spawn(async move {
            if path.attach(&server, request).await.is_err() {
                path.close();
            }
        });
        Ok(ingress)
    }
}

struct Incoming {
    receipt: Option<u32>,
    data: Bytes,
    capacity: usize,
}

/// An OPEN or RESET is acknowledged only after the application accepts it.
pub struct Receipt(Option<(Emit, u32)>);
impl Receipt {
    pub fn accept(mut self) -> Result<()> {
        let (emit, id) = self.0.take().unwrap();
        ensure!(emit(Event::Receipt { id, accepted: true }), "path closed");
        Ok(())
    }
}
impl Drop for Receipt {
    fn drop(&mut self) {
        if let Some((emit, id)) = self.0.take() {
            emit(Event::Receipt {
                id,
                accepted: false,
            });
        }
    }
}

struct Pending<'a>(&'a Channel, u32);
impl Drop for Pending<'_> {
    fn drop(&mut self) {
        self.0.pending.lock().remove(&self.1);
    }
}

#[derive(Default, Clone, Copy)]
pub(crate) struct PacketStats {
    pub sent: u64,
    pub lost: u64,
    pub cwnd: u64,
    pub rtt_us: u64,
    pub datagram_limit: u64,
}

pub struct Channel {
    pub peer: SocketAddr,
    pub(crate) packet_stats: Mutex<PacketStats>,
    pub min_us: AtomicU64,
    origin: Instant,
    uploading_until: AtomicU64,
    gap_until: AtomicU64,
    loss_until: AtomicU64,
    // Reservations held until a receipt or cancellation, including
    // records that have already left the gateway writer.
    pub(crate) reserved: AtomicU64,
    // Original ordered UDP bytes still awaiting a receiver report.
    pub(crate) ordered_pending: AtomicU64,
    pub uploaded: AtomicU64,
    pub solo_rate: AtomicU64,
    pub pair_rate: AtomicU64,
    pub slow_return: AtomicBool,
    pub receipt_offset_us: AtomicI64,
    pub return_queue_us: AtomicU64,
    pub stop: CancellationToken,
    emit: Emit,
    streams: AsyncMutex<mpsc::Receiver<Incoming>>,
    packets: AsyncMutex<mpsc::Receiver<Bytes>>,
    next: AtomicU32,
    pending: Mutex<HashMap<u32, oneshot::Sender<bool>>>,
}
impl Channel {
    pub fn close(&self) {
        self.stop.cancel();
        (self.emit)(Event::Close);
    }
    pub fn packet(&self, data: Bytes) -> Result<()> {
        ensure!(
            !self.stop.is_cancelled() && (self.emit)(Event::Datagram(data)),
            "path busy"
        );
        Ok(())
    }
    pub async fn read_packet(&self) -> Result<Bytes> {
        tokio::select! {
            _=self.stop.cancelled()=>bail!("path closed"),
            packet=async{self.packets.lock().await.recv().await}=>packet.context("path closed"),
        }
    }
    pub async fn accept(&self) -> Result<(Option<Receipt>, Bytes, usize)> {
        let f = tokio::select! {
            _=self.stop.cancelled()=>bail!("path closed"),
            frame=async{self.streams.lock().await.recv().await}=>frame.context("path closed")?,
        };
        if f.receipt.is_none()
            && f.data.len() >= 8192
            && matches!(f.data[0], wire::CHUNK | wire::PROTECTED)
        {
            // Apply the duplex allowance from the first bulk upload frame.
            // Control frames must not extend it into a later download.
            let hold = self.min_us.load(Relaxed).clamp(20_000, 100_000);
            self.uploaded.fetch_add(f.data.len() as u64, Relaxed);
            self.uploading_until
                .store(self.origin.elapsed().as_micros() as u64 + hold, Relaxed);
        }
        let receipt = f.receipt.map(|id| Receipt(Some((self.emit.clone(), id))));
        Ok((receipt, f.data, f.capacity))
    }

    pub fn uploading(&self) -> bool {
        self.origin.elapsed().as_micros() < u128::from(self.uploading_until.load(Relaxed))
    }

    fn evidence_deadline(&self, lifetime: Duration) -> u64 {
        (self.origin.elapsed() + lifetime).as_micros() as u64
    }

    pub fn record_gap(&self) {
        // Loss history can outlive the stall. Use both connections only
        // while recent receipts still show a gap.
        let base = Duration::from_micros(self.min_us.load(Relaxed));
        let lifetime = if base > crate::path::SHORT_RTT && base <= crate::path::MEASURE_INTERVAL {
            // The first repair can close the gap while recovery is
            // still holding the primary sender below its usual rate.
            12 * base
        } else if base > crate::path::SHORT_RTT {
            (4 * base).min(crate::path::DUPLEX_IDLE)
        } else {
            crate::path::DUPLEX_IDLE
        };
        self.gap_until
            .store(self.evidence_deadline(lifetime), Relaxed);
    }

    pub fn gap_with_loss(&self) -> bool {
        // QUIC can deliver later streams first on a healthy connection.
        // Both signals must be recent and belong to this channel.
        let until = self
            .gap_until
            .load(Relaxed)
            .min(self.loss_until.load(Relaxed));
        until != 0 && self.origin.elapsed().as_micros() < u128::from(until)
    }

    pub async fn send(&self, kind: StreamKind, header: Bytes, data: Bytes) -> Result<()> {
        ensure!(
            !self.stop.is_cancelled() && header.len() + data.len() <= wire::MAX_CONTROL,
            "invalid stream"
        );
        let id = self.next.fetch_add(1, Relaxed);
        let (tx, rx) = oneshot::channel();
        self.pending.lock().insert(id, tx);
        let _entry = Pending(self, id);
        ensure!(
            (self.emit)(Event::Stream {
                id,
                kind,
                header,
                data,
            }),
            "stream refused"
        );
        tokio::select! {
            _=self.stop.cancelled()=>bail!("path closed"),
            result=rx=>ensure!(result?, "stream refused"),
        }
        Ok(())
    }
    async fn reply(&self, value: Reply) -> Result<()> {
        timeout(
            Duration::from_secs(5),
            self.send(
                StreamKind::Uni,
                Bytes::new(),
                serde_json::to_vec(&value)?.into(),
            ),
        )
        .await?
    }
    async fn attach(self: &Arc<Self>, server: &Server, mut request: Request) -> Result<()> {
        if matches!(request, Request::QualifyGame) {
            self.reply(Reply::Qualified).await?;
            let (tx, body, _) = timeout(Duration::from_secs(5), self.accept()).await??;
            ensure!(tx.is_none() && body.len() <= 4096, "invalid qualification");
            request = serde_json::from_slice(&body)?;
            ensure!(
                matches!(request, Request::Attach { game: true, .. }),
                "expected game attach"
            );
        }
        let Request::Attach {
            group,
            game,
            route,
            standby,
        } = request
        else {
            bail!("expected path attach")
        };
        let epoch = server.reserve(group, game)?;
        // MaxConnUnprocessedPackets in the pinned quic-go transport.
        // A paced or interactive session keeps the ordinary single-route policy.
        let queue_packets = if game || server.budget.limited {
            0
        } else {
            256
        };
        self.reply(Reply::Attached {
            epoch: *epoch,
            queue_packets,
        })
        .await?;
        server.attach(
            group,
            game,
            &epoch,
            Path::new(
                self.clone(),
                0,
                "caddy".into(),
                route,
                standby,
                queue_packets,
            ),
        )
    }
}

/// A path can close while received bytes are still in the reorder window.
/// Their storage is owned by the last Bytes reference, independently of us.
pub struct Ingress {
    pub(crate) channel: Arc<Channel>,
    streams: mpsc::Sender<Incoming>,
    packets: mpsc::Sender<Bytes>,
    _slot: Option<tokio::sync::OwnedSemaphorePermit>,
}
impl Ingress {
    pub(crate) fn new(
        peer: SocketAddr,
        emit: impl Fn(Event) -> bool + Send + Sync + 'static,
        slot: Option<tokio::sync::OwnedSemaphorePermit>,
    ) -> Self {
        let (streams, rx) = mpsc::channel(128);
        let (packets, udp) = mpsc::channel(256);
        let channel = Arc::new(Channel {
            peer,
            emit: Arc::new(emit),
            streams: AsyncMutex::new(rx),
            packets: AsyncMutex::new(udp),
            next: 1.into(),
            pending: Mutex::default(),
            packet_stats: Mutex::default(),
            stop: CancellationToken::new(),
            min_us: u64::MAX.into(),
            origin: Instant::now(),
            uploading_until: 0.into(),
            gap_until: 0.into(),
            loss_until: 0.into(),
            reserved: 0.into(),
            ordered_pending: 0.into(),
            uploaded: 0.into(),
            solo_rate: 0.into(),
            pair_rate: 0.into(),
            slow_return: false.into(),
            receipt_offset_us: i64::MAX.into(),
            return_queue_us: 0.into(),
        });

        Self {
            channel,
            streams,
            packets,
            _slot: slot,
        }
    }

    pub fn packet_stats(
        &self,
        sent: u64,
        lost: u64,
        cwnd: u64,
        rtt_us: u64,
        datagram_limit: u64,
    ) -> u64 {
        *self.channel.packet_stats.lock() = PacketStats {
            sent,
            lost,
            cwnd,
            rtt_us,
            datagram_limit,
        };
        self.channel.return_queue_us.load(Relaxed)
    }
    pub fn datagram(&self, data: Bytes) -> bool {
        if data.len() > 65535 || self.channel.stop.is_cancelled() {
            return false;
        }
        // DATAGRAM is unreliable. Congestion must not close a healthy path.
        let _ = self.packets.try_send(data);
        true
    }
    pub fn stream(&self, receipt: Option<u32>, data: Bytes, capacity: usize) -> bool {
        if data.is_empty() || data.len() > wire::MAX_CONTROL || self.channel.stop.is_cancelled() {
            return false;
        }
        self.streams
            .try_send(Incoming {
                receipt,
                data,
                capacity,
            })
            .is_ok()
    }
    pub fn complete(&self, id: u32, ok: bool, loss: bool) {
        if loss {
            self.channel.loss_until.store(
                self.channel.evidence_deadline(crate::path::DUPLEX_IDLE),
                Relaxed,
            );
        }
        if let Some(tx) = self.channel.pending.lock().remove(&id) {
            let _ = tx.send(ok);
        }
    }
}
impl Drop for Ingress {
    fn drop(&mut self) {
        self.channel.stop.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        path::{Paths, Wait},
        wire::BLOCK,
    };

    #[test]
    fn short_routes_share_capacity_and_slow_returns_move_to_the_matching_standby() {
        let g = Gateway::new(br#"{"proxy":true}"#).unwrap();
        let ingress = g
            .open("127.0.0.1:1234", br#""QualifyGame""#, |_| true)
            .unwrap();
        let path = |route, standby, queue_packets| {
            let p = Path::new(
                ingress.channel.clone(),
                0,
                "test".into(),
                route,
                standby,
                queue_packets,
            );
            p.estimate.write().rtt = Duration::from_millis(1);
            p.window.store(256 << 10, Relaxed);
            p
        };
        let primary = path(1, false, 256);
        let companion = path(1, true, 256);
        let paths = Paths::default();
        paths.0.write().extend([primary.clone(), companion.clone()]);
        let capacity = tokio::sync::Notify::new();
        let assign = || paths.assign(BLOCK, false, 0, false, &capacity);
        assert!(paths.busy_companion(&primary).is_none());
        primary.flight.store(1 << 20, Relaxed);
        assert!(Arc::ptr_eq(
            &paths.busy_companion(&primary).unwrap(),
            &companion
        ));
        assert!(paths.busy_companion(&path(1, false, 256)).is_none());
        // A short RTT alone cannot distinguish a narrow access link from
        // a fast LAN. Wait for progress before opening the second flight.
        assert!(matches!(assign(), Err(Wait::Capacity)));
        ingress.channel.min_us.store(1000, Relaxed);
        assert!(matches!(assign(), Err(Wait::Capacity)));
        primary.received(1, (2 << 20) - 1);
        assert!(matches!(assign(), Err(Wait::Capacity)));
        primary.received(2, 1);
        // Total volume alone is not a delivery rate. A fast rate
        // sample on the same pair can admit the standby.
        primary.service.store(20_000_000, Relaxed);
        assert!(matches!(assign(), Err(Wait::Capacity)));
        primary.service.store(40_000_000, Relaxed);
        assert!(Arc::ptr_eq(&assign().unwrap().path, &companion));
        assert_eq!(companion.flight.load(Relaxed), 0);
        assert!(matches!(
            paths.assign(BLOCK, false, 128, false, &capacity),
            Err(Wait::Progress)
        ));
        assert!(paths.assign(BLOCK, false, 127, false, &capacity).is_ok());

        // A slow return can move an opening download, before the
        // primary has delivered the first MiB on this route.
        let primary = path(1, false, 256);
        primary.flight.store(1 << 20, Relaxed);
        paths.0.write()[0] = primary.clone();
        ingress.channel.min_us.store(30_000, Relaxed);
        ingress.channel.uploading_until.store(u64::MAX, Relaxed);
        assert!(matches!(assign(), Err(Wait::Capacity)));
        companion.received(1, 1 << 20);
        assert!(matches!(assign(), Err(Wait::Capacity)));
        ingress.channel.slow_return.store(true, Relaxed);
        ingress.channel.uploading_until.store(0, Relaxed);
        paths.0.write().reverse();
        primary.flight.store(0, Relaxed);
        assert!(Arc::ptr_eq(&assign().unwrap().path, &companion));
        paths.0.write().remove(0);
        assert!(Arc::ptr_eq(&assign().unwrap().path, &primary));
        paths.0.write().push(companion);
        primary.received(2, 1 << 20);
        assert!(Arc::ptr_eq(&assign().unwrap().path, &primary));
        paths.0.write().pop();
        assert!(Arc::ptr_eq(&assign().unwrap().path, &primary));
        primary.flight.store(1 << 20, Relaxed);
        paths.0.write().push(path(2, true, 256));
        assert!(paths.busy_companion(&primary).is_none());
        assert!(matches!(assign(), Err(Wait::Capacity)));
        ingress.channel.min_us.store(1000, Relaxed);
        assert!(matches!(assign(), Err(Wait::Capacity)));
        paths.0.write()[1] = path(1, true, 0);
        assert!(paths.busy_companion(&primary).is_none());
        assert!(matches!(assign(), Err(Wait::Capacity)));
    }

    #[test]
    fn medium_route_bounds_opening_and_repair_on_the_standby() {
        let g = Gateway::new(br#"{"proxy":true}"#).unwrap();
        let open = || {
            g.open("127.0.0.1:1234", br#""QualifyGame""#, |_| true)
                .unwrap()
        };
        let (a, b) = (open(), open());
        let paths = Paths::default();
        let primary = Path::new(a.channel.clone(), 0, "test".into(), 1, false, 256);
        let standby = Path::new(b.channel.clone(), 0, "test".into(), 1, true, 256);
        for p in [&primary, &standby] {
            p.estimate.write().rtt = Duration::from_millis(32);
            p.window.store(512 << 10, Relaxed);
        }
        a.channel.min_us.store(32_000, Relaxed);
        b.channel.min_us.store(32_000, Relaxed);
        paths.0.write().extend([primary.clone(), standby.clone()]);
        let capacity = tokio::sync::Notify::new();
        let assign = || paths.assign(BLOCK, false, 0, false, &capacity);
        primary.flight.store(1 << 20, Relaxed);
        // A slow return moves the whole opening to the spare, without
        // the lead limit that applies when both connections are active.
        a.channel.slow_return.store(true, Relaxed);
        assert!(Arc::ptr_eq(
            &paths
                .assign(BLOCK, false, 16, false, &capacity)
                .unwrap()
                .path,
            &standby
        ));
        a.channel.slow_return.store(false, Relaxed);
        assert!(matches!(assign(), Err(Wait::Capacity)));
        primary.estimate.write().loss = 0.01;
        assert!(Arc::ptr_eq(&assign().unwrap().path, &standby));
        assert!(matches!(
            paths.assign(BLOCK, false, 32, false, &capacity),
            Err(Wait::Progress)
        ));
        primary.estimate.write().loss = 0.;
        a.channel.uploading_until.store(u64::MAX, Relaxed);
        assert!(matches!(assign(), Err(Wait::Capacity)));
        a.channel.uploading_until.store(0, Relaxed);
        b.channel.reserved.store(2 * BLOCK as u64, Relaxed);
        assert!(matches!(assign(), Err(Wait::Capacity)));
        primary.received(1, 1 << 20);
        // In-flight accounting includes writes already accepted by Go.
        primary.service.store(40_000_000, Relaxed);
        b.channel.reserved.store(5 * BLOCK as u64, Relaxed);
        assert!(matches!(assign(), Err(Wait::Capacity)));
        b.channel.reserved.store(BLOCK as u64, Relaxed);
        assert!(Arc::ptr_eq(&assign().unwrap().path, &standby));
        primary.service.store(30_000_000, Relaxed);
        assert!(matches!(assign(), Err(Wait::Capacity)));
        a.complete(0, true, true);
        a.channel.record_gap();
        // A fast primary lends at most six records after a confirmed gap.
        b.channel.reserved.store(5 * BLOCK as u64, Relaxed);
        assert!(Arc::ptr_eq(&assign().unwrap().path, &standby));
        b.channel.reserved.store(6 * BLOCK as u64, Relaxed);
        assert!(matches!(assign(), Err(Wait::Capacity)));
        b.channel.reserved.store(0, Relaxed);
        primary.service.store(2_000_000, Relaxed);
        assert!(matches!(assign(), Err(Wait::Capacity)));
        primary.service.store(5_000_000, Relaxed);
        // 5 MB/s over 32 ms gives a 120 kB standby budget.
        b.channel.reserved.store(119_999, Relaxed);
        assert!(Arc::ptr_eq(&assign().unwrap().path, &standby));
        b.channel.reserved.store(120_000, Relaxed);
        assert!(matches!(assign(), Err(Wait::Capacity)));
        b.channel.reserved.store(2 * BLOCK as u64, Relaxed);
        assert!(matches!(assign(), Err(Wait::Capacity)));
    }

    #[test]
    fn long_route_keeps_a_single_opening_clock_and_repairs_loss() {
        let g = Gateway::new(br#"{"proxy":true}"#).unwrap();
        let open = || {
            g.open("127.0.0.1:1234", br#""QualifyGame""#, |_| true)
                .unwrap()
        };
        let a = open();
        let b = open();
        let primary = Path::new(a.channel.clone(), 0, "test".into(), 1, false, 256);
        let standby = Path::new(b.channel.clone(), 0, "test".into(), 1, true, 256);
        let base = Duration::from_millis(80);
        for p in [&primary, &standby] {
            p.estimate.write().rtt = base;
            p.window.store(512 << 10, Relaxed);
        }
        a.channel.min_us.store(80_000, Relaxed);
        b.channel.min_us.store(80_000, Relaxed);
        let paths = Paths::default();
        paths.0.write().extend([primary.clone(), standby.clone()]);
        let capacity = tokio::sync::Notify::new();
        let assign = || paths.assign(BLOCK, false, 0, false, &capacity);
        // A short socket read on a clean path is not a paced record.
        let partial = paths.assign(12 << 10, false, 0, false, &capacity).unwrap();
        assert!(!partial.short_record);
        drop(partial);
        primary.flight.store(2 * BLOCK as u64, Relaxed);
        assert!(Arc::ptr_eq(&assign().unwrap().path, &primary));
        a.channel.uploading_until.store(u64::MAX, Relaxed);
        assert!(Arc::ptr_eq(&assign().unwrap().path, &primary));
        primary.estimate.write().loss = 0.01;
        assert!(Arc::ptr_eq(&assign().unwrap().path, &standby));
        assert!(matches!(
            paths.assign(BLOCK, false, 32, false, &capacity),
            Err(Wait::Progress)
        ));
        assert!(paths.assign(BLOCK, false, 31, false, &capacity).is_ok());
        b.channel.min_us.store(100_000, Relaxed);
        assert!(Arc::ptr_eq(&assign().unwrap().path, &primary));
        b.channel.min_us.store(80_000, Relaxed);
        standby.estimate.write().loss = 0.01;
        assert!(Arc::ptr_eq(&assign().unwrap().path, &primary));
        standby.estimate.write().loss = 0.;
        b.channel.reserved.store(BLOCK as u64, Relaxed);
        assert!(Arc::ptr_eq(&assign().unwrap().path, &primary));
        b.channel.reserved.store(0, Relaxed);
        assert!(Arc::ptr_eq(&assign().unwrap().path, &standby));
        primary.estimate.write().loss = 0.;
        a.channel.uploading_until.store(0, Relaxed);
        primary.flight.store(1 << 20, Relaxed);
        primary.received(1, 1 << 20);
        assert!(matches!(assign(), Err(Wait::Capacity)));
        let since = a.channel.origin.elapsed();
        a.channel.record_gap();
        let expiry = Duration::from_micros(a.channel.gap_until.load(Relaxed));
        assert!(expiry >= since + 4 * base - Duration::from_micros(1));
        assert!(expiry <= a.channel.origin.elapsed() + 4 * base);
        assert!(matches!(assign(), Err(Wait::Capacity)));
        b.complete(0, true, true);
        assert!(matches!(assign(), Err(Wait::Capacity)));
        a.complete(0, true, true);
        assert!(Arc::ptr_eq(&assign().unwrap().path, &standby));
        assert!(matches!(
            paths.assign(BLOCK, false, 128, false, &capacity),
            Err(Wait::Progress)
        ));
        b.channel.min_us.store(u64::MAX, Relaxed);
        assert!(matches!(assign(), Err(Wait::Capacity)));
        b.channel.min_us.store(120_000, Relaxed);
        assert!(matches!(assign(), Err(Wait::Capacity)));
        b.channel.min_us.store(80_000, Relaxed);
        a.channel.gap_until.store(0, Relaxed);
        assert!(matches!(assign(), Err(Wait::Capacity)));
    }

    #[test]
    fn a_delayed_probe_cannot_restart_pacing_after_delivery() {
        let g = Gateway::new(br#"{"proxy":true}"#).unwrap();
        let ingress = g
            .open("127.0.0.1:1234", br#""QualifyGame""#, |_| true)
            .unwrap();
        ingress.channel.min_us.store(1000, Relaxed);
        let path = Path::new(ingress.channel.clone(), 0, "caddy".into(), 1, false, 256);
        path.estimate.write().rtt = Duration::from_millis(20);
        path.window.store(256 << 10, Relaxed);
        let paths = Paths::default();
        paths.0.write().push(path.clone());
        let capacity = tokio::sync::Notify::new();
        let assign = || paths.assign(BLOCK, false, 0, false, &capacity).unwrap();
        assert!(assign().len() < BLOCK);
        path.received(1, BLOCK);
        assert_eq!(path.acknowledged.load(Relaxed), 0);
        let flight = assign();
        assert!(flight.release.is_none());
        assert_eq!(flight.len(), BLOCK);
    }
}
