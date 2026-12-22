use crate::*;
use parking_lot::Mutex;
use path::{Budget, Path, Paths};
use serde_json::json;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use tokio::sync::{Semaphore, mpsc};
use tokio_util::sync::CancellationToken;
use wire::Id;

#[derive(Default)]
pub struct Counters {
    pub late_stripes: AtomicU64,
    pub rescued: AtomicU64,
    pub open_retries: AtomicU64,
    pub expired: AtomicU64,
    pub delivered: AtomicU64,
    pub recovered: AtomicU64,
    pub repaired_stream_bytes: AtomicU64,
    pub rejected: AtomicU64,
    pub last_stream_error: Mutex<Option<String>>,
}

pub struct Session {
    pub epoch: Id,
    pub game: bool,
    pub services: Option<Arc<cli::Services>>,
    pub paths: Paths,
    pub budget: Arc<Budget>,
    pub streams: Mutex<stream::Flows>,
    pub registered: tokio::sync::Notify,
    pub capacity: Arc<tokio::sync::Notify>,
    pub slots: Arc<Semaphore>,
    pub bytes: Arc<Semaphore>,
    pub received: Arc<Semaphore>,
    pub reorder: Arc<Semaphore>,
    pub dgrams: datagram::Port,
    pub count: Counters,
    pub stop: CancellationToken,
}
fn send_limit(game: bool) -> usize {
    // A game session shares at most two short TCP stripes between all
    // application connections. Leave the rest of the window to datagrams.
    if game { 8192 } else { 64 << 20 }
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
            epoch,
            game,
            services,
            paths: Paths::default(),
            budget,
            streams: Mutex::default(),
            registered: tokio::sync::Notify::new(),
            capacity: Arc::default(),
            slots: Arc::new(Semaphore::new(512)),
            received: Arc::new(Semaphore::new(96 << 20)),
            // Even when every selective receipt has been spent, leave the
            // full sender window available to close holes in the sequence.
            reorder: Arc::new(Semaphore::new(if game { 0 } else { 32 << 20 })),
            bytes: Arc::new(Semaphore::new(send_limit(game))),
            dgrams: datagram::Port::new(tx, incoming),
            count: Counters::default(),
            stop: CancellationToken::new(),
        });
        let s = session.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = s.stop.cancelled() => {},
                _ = datagram::transmit(&s, rx) => {},
                _ = datagram::receive(&s, received) => {},
            }
        });
        session
    }
    pub fn attach(self: &Arc<Self>, path: Arc<Path>) -> Result<()> {
        let mut paths = self.paths.0.write();
        ensure!(
            !self.stop.is_cancelled() && paths.len() < 8,
            "session full or closed"
        );
        self.budget.routes.join(&path, &self.capacity);
        paths.push(path.clone());
        drop(paths);
        let s = self.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = s.stop.cancelled() => {},
                _ = path.measure() => {},
                _ = s.read_streams(&path) => {},
                _ = s.read_datagrams(&path) => {},
            }
            path.conn.close(0u32.into(), b"path ended");
            let mut paths = s.paths.0.write();
            paths.retain(|p| !Arc::ptr_eq(p, &path));
            if paths.is_empty() {
                s.stop.cancel();
            }
        });
        Ok(())
    }
    async fn read_streams(self: &Arc<Self>, p: &Path) {
        let permits = Arc::new(Semaphore::new(1024));
        while let Ok((tx, rx)) = p.conn.accept_bi().await {
            let Ok(permit) = permits.clone().acquire_owned().await else {
                break;
            };
            let s = self.clone();
            tokio::spawn(async move {
                let _hold = permit;
                tokio::select! {
                    _ = s.stop.cancelled() => {},
                    r = stream::incoming(&s, tx, rx) => {
                        if let Err(error) = r {
                            s.count.rejected.fetch_add(1, Relaxed);
                            *s.count.last_stream_error.lock() = Some(error.to_string());
                        }
                    }
                }
            });
        }
    }
    async fn read_datagrams(&self, p: &Path) {
        while let Ok(data) = p.conn.read_datagram().await {
            if data.first() == Some(&0) {
                let _ = p.conn.send_datagram(bytes::Bytes::from_static(&[2]));
            } else if matches!(data.first(), Some(1 | 3))
                && self.dgrams.incoming.try_send(data).is_err()
            {
                self.count.expired.fetch_add(1, Relaxed);
            }
        }
    }
    pub fn status(&self) -> serde_json::Value {
        json!({"mode":if self.game{"game"}else{"default"},"paths":self.paths.status(),
            "streams":self.streams.lock().len(),"udp_flows":self.dgrams.len(),
            "open_retries":self.count.open_retries.load(Relaxed),
            "late_stripes":self.count.late_stripes.load(Relaxed),
            "pending_receive_bytes":(96<<20)-self.received.available_permits(),
            "stream_bytes_in_flight":send_limit(self.game)-self.bytes.available_permits(),
            "rescued_bytes_tx":self.count.rescued.load(Relaxed),"expired":self.count.expired.load(Relaxed),
            "datagrams_delivered":self.count.delivered.load(Relaxed),
            "recovered_fragments":self.count.recovered.load(Relaxed),
            "repaired_stream_bytes":self.count.repaired_stream_bytes.load(Relaxed),
            "last_stream_error":*self.count.last_stream_error.lock(),
            "rejected":self.count.rejected.load(Relaxed)})
    }
}
