//! Offset-addressed stripes. One native bidirectional QUIC stream carries a
//! stripe and its delivery receipt. A missing stripe never holds up parsing a
//! sibling. Selective receipts are backed by reserved reassembly space.
//! FIN always waits for all preceding data and the destination half-close.
use crate::*;
use crate::{
    path::Path,
    session::Session,
    wire::{BLOCK, Target},
};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use futures_util::{StreamExt, stream::FuturesUnordered};
use quinn::{RecvStream, SendStream};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::atomic::{AtomicU64, Ordering::Relaxed},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    sync::{OwnedSemaphorePermit, mpsc, watch},
    time::sleep,
};
use tokio_util::sync::CancellationToken;

const MAX_STRIPES: usize = 256;
const SELECTIVE: usize = 32;
const FIN: u64 = 1 << 63;
const IO_TIMEOUT: Duration = Duration::from_secs(45);

struct Stripe {
    _storage: OwnedSemaphorePermit,
    offset: u64,
    data: Bytes,
    receipt: Option<SendStream>,
    retained: Option<OwnedSemaphorePermit>,
}
impl Stripe {
    async fn confirm(&mut self) {
        if let Some(tx) = self.receipt.take() {
            let _ = ack(tx).await;
        }
    }
}
struct Flow {
    tx: mpsc::Sender<Stripe>,
    consumed: AtomicU64,
    stop: CancellationToken,
    opened: watch::Sender<bool>,
}

// The client issues monotonically increasing IDs within a session. Retain
// a sliding window of recent opens even after their sockets have closed.
#[derive(Default)]
pub struct Flows {
    active: HashMap<u64, Arc<Flow>>,
    seen: BTreeSet<u64>,
    high: u64,
}
impl Flows {
    pub fn len(&self) -> usize {
        self.active.len()
    }
    fn claim(&mut self, id: u64) -> bool {
        const WINDOW: u64 = 4096;
        self.high = self.high.max(id);
        let low = self.high.saturating_sub(WINDOW - 1);
        while self.seen.first().is_some_and(|x| *x < low) {
            self.seen.pop_first();
        }
        id > 0 && id >= low && self.seen.insert(id)
    }
}
pub struct Pipe {
    session: Arc<Session>,
    _slot: OwnedSemaphorePermit,
    id: u64,
    flow: Arc<Flow>,
    rx: mpsc::Receiver<Stripe>,
    notify_reset: bool,
}
impl Drop for Pipe {
    fn drop(&mut self) {
        self.session.streams.lock().active.remove(&self.id);
        // Also release the peer when a SOCKS UDP association is cancelled
        // by closing the controlling TCP socket.
        if self.notify_reset
            && !self.flow.stop.is_cancelled()
            && !self.session.stop.is_cancelled()
            && let Some(path) = self.session.paths.choose(32, true, None)
        {
            let id = self.id;
            tokio::spawn(async move {
                let _ = timeout(Duration::from_secs(2), async {
                    let (mut tx, rx) = path.conn.open_bi().await?;
                    tx.write_all(&[wire::RESET]).await?;
                    wire::send(&mut tx, &id).await?;
                    receipt(rx).await
                })
                .await;
            });
        }
    }
}

fn reserve(s: &Arc<Session>, table: &mut Flows, id: u64) -> Result<Pipe> {
    let slot = s.slots.clone().try_acquire_owned().context("flow limit")?;
    let (tx, rx) = mpsc::channel(2 * MAX_STRIPES);
    let flow = Arc::new(Flow {
        tx,
        consumed: 0.into(),
        stop: CancellationToken::new(),
        opened: watch::channel(false).0,
    });
    table.active.insert(id, flow.clone());
    Ok(Pipe {
        session: s.clone(),
        id,
        flow,
        rx,
        _slot: slot,
        notify_reset: s.services.is_none(),
    })
}

async fn ack(mut tx: SendStream) -> Result<()> {
    tx.set_priority(100)?;
    tx.write_all(&[1]).await?;
    tx.finish()?;
    Ok(())
}
async fn receipt(mut rx: RecvStream) -> Result<()> {
    ensure!(rx.read_to_end(1).await? == [1], "delivery refused");
    Ok(())
}

// Include already available bytes in the authenticated open. In particular,
// request/response protocols need not spend a full RTT on an empty preface.
pub async fn open(s: &Arc<Session>, target: Target, first: &[u8]) -> Result<Pipe> {
    ensure!(
        first.len() <= datagram::MAX_UDP,
        "initial request exceeds limit"
    );
    let _credit = s
        .bytes
        .clone()
        .acquire_many_owned(first.len() as u32)
        .await?;

    let pipe = {
        let mut flows = s.streams.lock();
        flows.high = flows.high.checked_add(1).context("stream IDs exhausted")?;
        let id = flows.high;
        reserve(s, &mut flows, id)?
    };
    let service = serde_json::to_vec(&target)?;
    let mut request = BytesMut::with_capacity(11 + service.len() + first.len());
    request.put_u8(wire::OPEN);
    request.put_u64(pipe.id);
    request.put_u16(service.len() as u16);
    request.extend_from_slice(&service);
    request.extend_from_slice(first);
    let request = request.freeze();
    let n = first.len();
    let path = s.paths.choose(n, true, None).context("no available path")?;
    s.budget.acquire(path.group, n).await;
    let grace = path.estimate.read().rtt.mul_f64(1.25) + Duration::from_millis(5);
    let backup = async {
        let other = s
            .paths
            .choose(n, true, Some(path.conn.stable_id()))
            .or_else(|| {
                // A lost single-path OPEN can otherwise wait for a QUIC
                // probe timeout. A second stream uses the same admission ID.
                (path.estimate.read().loss >= 0.025 && path.conn.close_reason().is_none())
                    .then(|| path.clone())
            })
            .context("no alternate path")?;
        s.budget.acquire(other.group, n).await;
        s.count.open_retries.fetch_add(1, Relaxed);
        s.count.rescued.fetch_add(n as u64, Relaxed);
        request_open(&other, &request, n).await
    };
    timeout(
        Duration::from_secs(12),
        race(request_open(&path, &request, n), backup, sleep(grace)),
    )
    .await??;
    Ok(pipe)
}

async fn request_open(p: &Path, request: &Bytes, n: usize) -> Result<()> {
    let (mut tx, rx) = p.conn.open_bi().await?;
    tx.set_priority(100)?;
    tx.write_chunk(request.clone()).await?;
    tx.finish()?;
    p.data.fetch_add(n as u64, Relaxed);
    receipt(rx).await
}

// A second copy of OPEN can arrive before the first target connect finishes.
// Subscribe while holding the same lock that installs the owner.
enum Admission {
    Owner(Pipe),
    Pending(watch::Receiver<bool>),
}
fn admit(s: &Arc<Session>, id: u64) -> Result<Admission> {
    let mut flows = s.streams.lock();
    if let Some(flow) = flows.active.get(&id) {
        return Ok(Admission::Pending(flow.opened.subscribe()));
    }
    ensure!(flows.claim(id), "retired stream ID");
    Ok(Admission::Owner(reserve(s, &mut flows, id)?))
}

pub async fn incoming(s: &Arc<Session>, tx: SendStream, mut rx: RecvStream) -> Result<()> {
    let mut kind = [0; 1];
    timeout(IO_TIMEOUT, rx.read_exact(&mut kind)).await??;
    match kind[0] {
        wire::OPEN => {
            let services = s.services.as_ref().context("unexpected open")?;
            let mut request = Bytes::from(
                timeout(
                    Duration::from_secs(5),
                    rx.read_to_end(10 + 1024 + datagram::MAX_UDP),
                )
                .await??,
            );
            ensure!(request.len() >= 10, "short open");
            let id = request.get_u64();
            let n = request.get_u16() as usize;
            ensure!(
                n <= 1024 && request.len() >= n && request.len() - n <= datagram::MAX_UDP,
                "invalid preface"
            );
            let target: Target = serde_json::from_slice(&request.split_to(n))?;
            let pipe = match admit(s, id)? {
                Admission::Owner(pipe) => pipe,
                Admission::Pending(mut opened) => {
                    timeout(Duration::from_secs(10), opened.wait_for(|&v| v)).await??;
                    return ack(tx).await;
                }
            };
            if let Target::Udp(addr) = target {
                ensure!(!s.game, "game uses datagrams");
                let udp =
                    timeout(Duration::from_secs(8), socks::connect_udp(services, addr)).await??;
                udp.send(&request).await?;
                let (app, tunnel) = tokio::io::duplex(128 << 10);
                pipe.confirm_open(tx).await;
                tokio::select! {
                    result = pipe.forward(tunnel) => result,
                    result = socks::udp_bridge(app, udp) => result,
                }
            } else {
                let mut socket = timeout(Duration::from_secs(8), async {
                    match target {
                        Target::Fixed => Ok::<_, anyhow::Error>(
                            TcpStream::connect(services.tcp_target.context("no fixed TCP target")?)
                                .await?,
                        ),
                        Target::Tcp(addr) => socks::connect_tcp(services, addr).await,
                        Target::Udp(_) => unreachable!(),
                    }
                })
                .await??;
                socket.set_nodelay(true)?;
                socket.write_all(&request).await?;
                pipe.confirm_open(tx).await;
                pipe.forward(socket).await
            }
        }
        wire::CHUNK => {
            let mut header = [0; 16];
            timeout(IO_TIMEOUT, rx.read_exact(&mut header)).await??;
            let id = u64::from_be_bytes(header[..8].try_into().unwrap());
            let offset = u64::from_be_bytes(header[8..].try_into().unwrap());
            let flow = s
                .streams
                .lock()
                .active
                .get(&id)
                .cloned()
                .context("unknown stream")?;
            let data: Bytes = timeout(IO_TIMEOUT, rx.read_to_end(BLOCK)).await??.into();
            ensure!(offset < FIN - BLOCK as u64, "bad offset");
            let done = flow.consumed.load(Relaxed);
            if offset < done {
                return ack(tx).await;
            }
            ensure!(
                offset - done <= (MAX_STRIPES * BLOCK) as u64,
                "receive window exceeded"
            );
            flow.tx
                .try_send(Stripe {
                    _storage: s
                        .received
                        .clone()
                        .try_acquire_many_owned(data.len() as u32)
                        .context("receive memory limit")?,
                    offset,
                    data,
                    receipt: Some(tx),
                    retained: None,
                })
                .map_err(|_| anyhow::anyhow!("flow queue full"))?;
            Ok(())
        }
        wire::RESET => {
            let id: u64 = timeout(Duration::from_secs(5), wire::read(&mut rx, 32)).await??;
            {
                let mut flows = s.streams.lock();
                if let Some(f) = flows.active.get(&id) {
                    f.stop.cancel();
                } else if s.services.is_some() {
                    // Cancellation may have won the race against OPEN.
                    flows.claim(id);
                }
            }
            ack(tx).await
        }
        _ => bail!("bad stream type"),
    }
}

impl Pipe {
    async fn confirm_open(&self, tx: SendStream) {
        // A failed receipt on one path must not tear down the target that
        // another authenticated path is about to use.
        self.flow.opened.send_replace(true);
        let _ = ack(tx).await;
    }

    pub async fn forward<T: AsyncRead + AsyncWrite + Unpin>(mut self, socket: T) -> Result<()> {
        self.notify_reset = true;
        let (reader, writer) = tokio::io::split(socket);
        let directions = async {
            tokio::try_join!(
                send(&self.session, self.id, reader),
                deliver(&self.session, &self.flow, &mut self.rx, writer),
            )
        };
        let res = tokio::select! {
            _ = self.session.stop.cancelled() => bail!("session ended"),
            _ = self.flow.stop.cancelled() => bail!("peer reset"),
            result = directions => result,
        };
        self.notify_reset = res.is_err();
        res.map(|_| ())
    }
}

async fn deliver<W: AsyncWrite + Unpin>(
    session: &Session,
    flow: &Flow,
    rx: &mut mpsc::Receiver<Stripe>,
    mut writer: W,
) -> Result<()> {
    let mut ordered = BTreeMap::<u64, Stripe>::new();
    let mut next = 0;
    while let Some(mut stripe) = rx.recv().await {
        if stripe.offset < next {
            stripe.confirm().await;
            continue;
        }
        if let Some(earlier) = ordered.get_mut(&stripe.offset) {
            ensure!(earlier.data == stripe.data, "conflicting stripe");
            if earlier.retained.is_some() {
                stripe.confirm().await;
                continue;
            }
            // Keep the latest receipt: a rescue may have crossed a dead path.
        } else if stripe.offset > next
            && !stripe.data.is_empty()
            && ordered.len() < SELECTIVE
            && let Ok(hold) = session
                .reorder
                .clone()
                .try_acquire_many_owned(stripe.data.len() as u32)
        {
            stripe.retained = Some(hold);
            stripe.confirm().await;
        }
        ordered.insert(stripe.offset, stripe);
        ensure!(
            ordered.len() <= MAX_STRIPES + SELECTIVE,
            "too many out-of-order stripes"
        );
        while let Some(mut stripe) = ordered.remove(&next) {
            if stripe.data.is_empty() {
                writer.shutdown().await?;
                flow.consumed.store(FIN | next, Relaxed);
                stripe.confirm().await;
                return Ok(());
            }
            writer.write_all(&stripe.data).await?;
            next += stripe.data.len() as u64;
            flow.consumed.store(next, Relaxed);
            stripe.confirm().await;
        }
    }
    bail!("receive stream lost")
}

struct Flight<'a>(&'a Path, u64);
impl Drop for Flight<'_> {
    fn drop(&mut self) {
        self.0.flight.fetch_sub(self.1, Relaxed);
    }
}
async fn attempt(p: &Path, id: u64, offset: u64, data: &Bytes) -> Result<()> {
    p.flight.fetch_add(data.len() as u64, Relaxed);
    let _flight = Flight(p, data.len() as u64);
    let (mut tx, rx) = p.conn.open_bi().await?;
    if data.len() <= 2048 {
        tx.set_priority(10)?;
    }
    let mut h = BytesMut::with_capacity(17);
    h.put_u8(wire::CHUNK);
    h.put_u64(id);
    h.put_u64(offset);
    tx.write_all_chunks(&mut [h.freeze(), data.clone()]).await?;
    tx.finish()?;
    p.data.fetch_add(data.len() as u64, Relaxed);
    receipt(rx).await
}

async fn stripe(
    s: &Session,
    id: u64,
    offset: u64,
    data: Bytes,
    _credit: OwnedSemaphorePermit,
) -> Result<()> {
    let n = data.len();
    let urgent = n <= 2048;
    let first = s.paths.choose(n, urgent, None).context("no path")?;
    s.budget.acquire(first.group, n).await;
    let health = *first.estimate.read();
    let delay = if urgent {
        health.rtt.mul_f64(1.25) + Duration::from_millis(4)
    } else {
        health.rtt.mul_f64(2.5) + Duration::from_millis(35)
    };
    let main = attempt(&first, id, offset, &data);
    let backup = async {
        let other = s
            .paths
            .choose(n, urgent, Some(first.conn.stable_id()))
            .context("no alternate path")?;
        s.budget.acquire(other.group, n).await;
        s.count.rescued.fetch_add(n as u64, Relaxed);
        attempt(&other, id, offset, &data).await
    };
    let rescue = async {
        sleep(delay).await;
        // Large transfers can legitimately span many RTTs. Only hedge
        // bulk when this path has stopped returning feedback.
        while !urgent && !first.estimate.read().silent() {
            sleep(Duration::from_millis(35)).await;
        }
    };
    timeout(IO_TIMEOUT, race(main, backup, rescue)).await?
}

async fn race(
    main: impl Future<Output = Result<()>>,
    backup: impl Future<Output = Result<()>>,
    trigger: impl Future<Output = ()>,
) -> Result<()> {
    tokio::pin!(main, backup);
    tokio::select! {
        result = &mut main => {
            if result.is_ok() { return result; }
            return backup.await.or(result);
        }
        _ = trigger => {}
    }
    tokio::select! {
        result = &mut main => if result.is_ok() { result } else { backup.await.or(result) },
        result = &mut backup => if result.is_ok() { result } else { main.await },
    }
}

// A receipt can win the select while this task is waiting for memory.
// The caller owns the buffer so cancellation retains already-read bytes.
async fn read_chunk<R: AsyncRead + Unpin>(
    s: &Session,
    reader: &mut R,
    buffer: &mut BytesMut,
    limit: usize,
) -> Result<OwnedSemaphorePermit> {
    if buffer.is_empty() {
        buffer.reserve(limit);
        reader.take(limit as u64).read_buf(buffer).await?;
    }
    Ok(s.bytes
        .clone()
        .acquire_many_owned(buffer.len() as u32)
        .await?)
}

async fn send<R: AsyncRead + Unpin>(s: &Session, id: u64, mut reader: R) -> Result<()> {
    let chunk = s.budget.chunk().min(if s.game { 4096 } else { BLOCK });
    let mut in_flight = 0usize;
    let mut sent = 0;
    let mut pending = FuturesUnordered::new();
    let mut buffer = BytesMut::with_capacity(chunk);
    let mut finished = false;
    let mut outstanding = std::collections::BTreeSet::new();
    while !finished || !pending.is_empty() {
        let can_read = !finished
            && pending.len() < MAX_STRIPES
            && in_flight < s.paths.pipeline(chunk, s.game)
            && outstanding
                .first()
                .is_none_or(|&old| sent - old < (MAX_STRIPES * BLOCK) as u64);
        tokio::select! {
            biased;
            Some((offset, size, status)) = pending.next(), if !pending.is_empty() => {
                in_flight -= size;
                status?;
                outstanding.remove(&offset);
            }
            credit = read_chunk(s, &mut reader, &mut buffer, chunk), if can_read => {
                let credit = credit?;
                let data = buffer.split().freeze();
                let size = data.len();
                let offset = sent;
                sent += size as u64;
                in_flight += size;
                finished = size == 0;
                outstanding.insert(offset);
                pending.push(async move {
                    let status = stripe(s, id, offset, data, credit).await;
                    (offset, size, status)
                });
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn late_open_cannot_replay_a_request_after_close_or_window_advance() {
        let mut flows = Flows::default();
        assert!(flows.claim(2));
        assert!(flows.claim(1));
        assert!(!flows.claim(1));
        for id in 3..=10000 {
            assert!(flows.claim(id));
        }
        assert_eq!(flows.seen.len(), 4096);
        assert!(!flows.claim(2));
        assert!(!flows.claim(10000));
    }
}
