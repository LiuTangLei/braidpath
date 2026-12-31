use crate::*;
use parking_lot::Mutex;
use path::{Budget, Path, Paths};
use serde_json::json;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use tokio::sync::{Semaphore, mpsc};
use tokio_util::sync::CancellationToken;
use wire::Id;

pub const MAX_PATHS: usize = 8;

#[derive(Default)]
pub struct Counters {
    pub late_stripes: AtomicU64,
    pub reports: AtomicU64,
    pub feedback_batches: AtomicU64,
    pub mirrored: AtomicU64,
    pub reported_gaps: AtomicU64,
    pub receiver_pauses: AtomicU64,
    pub peak_reorder: AtomicU64,
    pub gap_repairs: AtomicU64,
    pub cursor_probes: AtomicU64,
    pub tail_probes: AtomicU64,
    pub rescued: AtomicU64,
    pub withdrawn: AtomicU64,
    pub open_retries: AtomicU64,
    pub expired: AtomicU64,
    pub delivered: AtomicU64,
    pub recovered: AtomicU64,
    pub ordered_parity: AtomicU64,
    pub ordered_recovered: AtomicU64,
    pub repaired_stream_bytes: AtomicU64,
    pub rejected: AtomicU64,
    pub last_stream_error: Mutex<Option<String>>,
}

pub struct Session {
    pub epoch: Id,
    pub started: std::time::Instant,
    pub game: bool,
    pub services: Option<Arc<cli::Services>>,
    pub paths: Paths,
    pub budget: Arc<Budget>,
    pub streams: Mutex<stream::Flows>,
    pub next_copy_us: AtomicU64,
    pub registered: tokio::sync::Notify,
    pub measured: tokio::sync::Notify,
    pub capacity: Arc<tokio::sync::Notify>,
    pub bulk_turn: Semaphore,
    pub progress: stream::Publisher,
    pub slots: Arc<Semaphore>,
    // A sender holds one permit while its peer reports a stalled write.
    // Dropping the sender also releases that signal on reset or cancellation.
    pub unblocked: Semaphore,
    pub bulk: Arc<Semaphore>,
    pub received: Arc<Semaphore>,
    pub reorder: Arc<Semaphore>,
    pub dgrams: datagram::Port,
    pub count: Counters,
    pub stop: CancellationToken,
}
impl Session {
    pub fn new(
        epoch: Id,
        game: bool,
        services: Option<Arc<cli::Services>>,
        budget: Arc<Budget>,
    ) -> Arc<Self> {
        let (tx, rx) = mpsc::channel(1024);
        let (incoming, received) = mpsc::channel(2048);
        let session = Arc::new(Self {
            started: std::time::Instant::now(),
            epoch,
            game,
            services,
            paths: Paths::default(),
            budget,
            streams: Mutex::default(),
            next_copy_us: 0.into(),
            registered: tokio::sync::Notify::new(),
            measured: tokio::sync::Notify::new(),
            capacity: Arc::default(),
            bulk_turn: Semaphore::new(1),
            progress: stream::Publisher::default(),
            slots: Arc::new(Semaphore::new(stream::MAX_FLOWS)),
            unblocked: Semaphore::new(stream::MAX_FLOWS),
            received: Arc::new(Semaphore::new(96 << 20)),
            // Even when every selective receipt has been spent, leave the
            // full sender window available to close holes in the sequence.
            reorder: Arc::new(Semaphore::new(if game { 0 } else { 32 << 20 })),
            bulk: Arc::new(Semaphore::new(stream::bulk_limit(game))),
            dgrams: datagram::Port::new(tx, incoming),
            count: Counters::default(),
            stop: CancellationToken::new(),
        });
        let s = session.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = s.stop.cancelled() => {},
                _ = datagram::transmit(&s, rx) => {},
                _ = s.progress.run(&s) => {},
                _ = s.paths.track_directions(&s), if !s.budget.limited => {},
                _ = datagram::receive(&s, received) => {},
            }
        });
        session
    }
    pub fn attach(self: &Arc<Self>, path: Arc<Path>) -> Result<()> {
        let mut paths = self.paths.0.write();
        ensure!(
            !self.stop.is_cancelled() && paths.len() < MAX_PATHS,
            "session full or closed"
        );
        self.budget.routes.join(&path, &self.capacity, self.game);
        paths.push(path.clone());
        drop(paths);
        self.capacity.notify_waiters();
        let s = self.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = s.stop.cancelled() => {},
                _ = path.measure(&s.budget.routes,&s.paths,s.started) => {},
                _ = s.read_streams(&path) => {},
                _ = s.read_datagrams(&path) => {},
            }
            path.conn.close();
            let mut paths = s.paths.0.write();
            paths.retain(|p| !Arc::ptr_eq(p, &path));
            s.capacity.notify_waiters();
            if paths.is_empty() {
                s.stop.cancel();
            }
        });
        Ok(())
    }
    async fn read_streams(self: &Arc<Self>, p: &Arc<Path>) {
        let mut marks = path::direction::Marks::default();
        let web = p.queue_packets > 0 && p.conn.quinn().is_some();
        let permits = Arc::new(Semaphore::new(1024));
        loop {
            let Ok((tx, rx)) = p.conn.accept().await else {
                break;
            };
            if tx.is_none() && !self.game && !self.budget.limited {
                marks.send(p, self.started);
            }
            let Ok(permit) = permits.clone().acquire_owned().await else {
                break;
            };
            let s = self.clone();
            let client_path = web.then(|| p.clone());
            let one_way = tx.is_none();
            let try_ready = one_way && p.queue_packets > 0;
            let receive = async move {
                let _hold = permit;
                tokio::select! {
                    _ = s.stop.cancelled() => {},
                    r = stream::incoming(&s, tx, rx, client_path) => {
                        if let Err(error) = r {
                            if one_way && stream::withdrawn(&error) {
                                s.count.late_stripes.fetch_add(1, Relaxed);
                                return;
                            }
                            s.count.rejected.fetch_add(1, Relaxed);
                            *s.count.last_stream_error.lock() = Some(error.to_string());
                        }
                    }
                }
            };
            if try_ready {
                // A complete record or receipt often arrives with the stream
                // header. Dispatch it without another scheduler turn. An
                // incomplete stream must not block other streams or shutdown.
                let mut receive = Box::pin(receive);
                if futures_util::poll!(&mut receive).is_pending() {
                    tokio::spawn(receive);
                }
            } else {
                tokio::spawn(receive);
            }
        }
    }
    async fn read_datagrams(self: &Arc<Self>, p: &Path) {
        let mut arrival = path::startup::Arrival::default();
        while let Ok(data) = p.conn.read_datagram().await {
            if matches!(
                data.first().copied(),
                Some(path::direction::PULSE | path::direction::REPLY | path::direction::MARK)
            ) {
                p.sample_direction(
                    &data,
                    self.started.elapsed().as_micros() as u64,
                    &self.measured,
                );
            } else if data.first() == Some(&stream::ordered::PARITY) {
                stream::ordered::receive(self, data);
            } else if data.first() == Some(&stream::COPY) {
                // Ordered UDP has no bulk queue grant. A short copy can still
                // advance an existing WebTransport stream's delivery cursor.
                if !self.game
                    && !self.budget.limited
                    && (p.queue_packets != 0 || p.conn.webtransport_client())
                {
                    stream::receive_copy(self, data);
                }
            } else if data.first() == Some(&path::startup::DELIVERY) {
                if !self.game && !p.standby && !self.budget.limited && !self.paths.striped() {
                    p.record_delivery(&data);
                }
            } else if matches!(data.first(), Some(5 | 6))
                && !self.game
                && !p.standby
                && !self.budget.limited
            {
                arrival.on_frame(p, &data, self.services.is_some());
            } else if data.first() == Some(&0) {
                let _ = p.conn.send_datagram(bytes::Bytes::from_static(&[2]));
            } else {
                if !self.game && self.services.is_some() && matches!(data.first(), Some(1 | 3)) {
                    self.dgrams.last_incoming.store(p.conn.stable_id(), Relaxed);
                }
                self.receive_datagram(data);
            }
        }
    }
    pub fn status(&self) -> serde_json::Value {
        let (streams, dedicated, blocked) = self.streams.lock().usage(self.game);
        let borrowed = stream::bulk_limit(self.game) - self.bulk.available_permits();
        json!({"mode":if self.game{"game"}else{"default"},"paths":self.paths.status(),
            "streams":streams,"udp_flows":self.dgrams.len(),
            "open_retries":self.count.open_retries.load(Relaxed),
            "late_stripes":self.count.late_stripes.load(Relaxed),
            "progress_batches_tx":self.count.feedback_batches.load(Relaxed),
            "progress_races":self.count.mirrored.load(Relaxed),
            "progress_reports_tx":self.count.reports.load(Relaxed),
            "out_of_order_reports_tx":self.count.reported_gaps.load(Relaxed),
            "receiver_pauses":self.count.receiver_pauses.load(Relaxed),
            "backpressured_streams":blocked,
            "max_reorder_bytes":self.count.peak_reorder.load(Relaxed),
            "gap_repairs_tx":self.count.gap_repairs.load(Relaxed),
            "cursor_probes_tx":self.count.cursor_probes.load(Relaxed),
            "tail_probes_tx":self.count.tail_probes.load(Relaxed),
            "withdrawn_stripes_tx":self.count.withdrawn.load(Relaxed),
            "pending_receive_bytes":(96<<20)-self.received.available_permits(),
            "stream_bytes_in_flight":dedicated+borrowed,
            "rescued_bytes_tx":self.count.rescued.load(Relaxed),"expired":self.count.expired.load(Relaxed),
            "datagrams_delivered":self.count.delivered.load(Relaxed),
            "recovered_fragments":self.count.recovered.load(Relaxed),
            "ordered_parity_tx":self.count.ordered_parity.load(Relaxed),
            "ordered_recovered":self.count.ordered_recovered.load(Relaxed),
            "repaired_stream_bytes":self.count.repaired_stream_bytes.load(Relaxed),
            "last_stream_error":*self.count.last_stream_error.lock(),
            "rejected":self.count.rejected.load(Relaxed)})
    }
}
