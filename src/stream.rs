//! Offset-addressed stripes. One native bidirectional QUIC stream carries a
//! stripe and its delivery receipt. A missing stripe never holds up parsing a
//! sibling. Selective receipts are backed by reserved reassembly space.
//! FIN always waits for all preceding data and the destination half-close.
mod repair;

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
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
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
const OPEN_TIMEOUT: Duration = Duration::from_secs(12);
const OPEN_WINDOW: u64 = 4096;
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
        self.high = self.high.max(id);
        let low = self.high.saturating_sub(OPEN_WINDOW - 1);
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
    match tx.write_all(&[1]).await {
        Ok(()) => tx.finish()?,
        // The peer can cancel its receipt after another copy succeeded.
        Err(quinn::WriteError::Stopped(code)) if code == 0u32.into() => {}
        Err(e) => return Err(e.into()),
    }
    Ok(())
}
async fn receipt(mut rx: RecvStream) -> Result<()> {
    ensure!(rx.read_to_end(1).await? == [1], "delivery refused");
    Ok(())
}

fn outgoing(s: &Arc<Session>) -> Result<Pipe> {
    let mut flows = s.streams.lock();
    flows.high = flows.high.checked_add(1).context("stream IDs exhausted")?;
    let id = flows.high;
    reserve(s, &mut flows, id)
}

// A fixed listener has no proxy negotiation to complete. Send OPEN and
// normal offset-addressed stripes concurrently. This also covers small
// requests split across multiple writes and servers that speak first.
pub async fn fixed(s: &Arc<Session>, socket: TcpStream) -> Result<()> {
    let pipe = outgoing(s)?;
    tokio::try_join!(
        connect(s, pipe.id, Target::Fixed, &[]),
        pipe.forward(socket)
    )?;
    Ok(())
}

pub async fn open(s: &Arc<Session>, target: Target, first: &[u8]) -> Result<Pipe> {
    let pipe = outgoing(s)?;
    connect(s, pipe.id, target, first).await?;
    Ok(pipe)
}

// For real-time exchanges a failed first transmission costs at least one
// extra round trip. Share the same admission ID and byte offset on both
// routes. Bulk data and explicit rate ceilings retain delayed failover.
fn parallel(s: &Session, size: usize) -> bool {
    if s.budget.limited || size > 2048 {
        return false;
    }
    let paths = s.paths.0.read();
    // Duplicate small, isolated exchanges only. Once bulk data is in
    // flight, leave the other lane free to drain it.
    paths.len() > 1
        && (s.game || (size <= 384 && paths.iter().all(|p| p.flight.load(Relaxed) <= 2048)))
}

async fn connect(s: &Arc<Session>, id: u64, target: Target, first: &[u8]) -> Result<()> {
    ensure!(
        first.len() <= datagram::MAX_UDP,
        "initial request exceeds limit"
    );
    let _credit = s
        .bytes
        .clone()
        .acquire_many_owned(first.len() as u32)
        .await?;

    let service = serde_json::to_vec(&target)?;
    let mut request = BytesMut::with_capacity(11 + service.len() + first.len());
    request.put_u8(wire::OPEN);
    request.put_u64(id);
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
    let trigger = async {
        if !parallel(s, n) {
            sleep(grace).await;
        }
    };
    timeout(
        OPEN_TIMEOUT,
        race(request_open(&path, &request, n), backup, trigger),
    )
    .await?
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
    let pipe = reserve(s, &mut flows, id)?;
    s.registered.notify_waiters();
    Ok(Admission::Owner(pipe))
}

// A stripe can win the race to the exit, especially on a second path.
// Do not allocate a destination, read its body, or issue a receipt until
// OPEN owns the ID. The native stream and session receive limits still apply.
async fn find_flow(s: &Session, id: u64) -> Result<Option<Arc<Flow>>> {
    let deadline = tokio::time::Instant::now() + OPEN_TIMEOUT;
    loop {
        let registered = s.registered.notified();
        {
            let table = s.streams.lock();
            if let Some(flow) = table.active.get(&id) {
                return Ok(Some(flow.clone()));
            }
            if id > 0 && (table.seen.contains(&id) || (s.services.is_none() && id <= table.high)) {
                return Ok(None);
            }
            ensure!(
                s.services.as_ref().is_some_and(|v| v.tcp_target.is_some())
                    && id > 0
                    && id >= table.high.saturating_sub(OPEN_WINDOW - 1),
                "unknown stream"
            );
        }
        tokio::time::timeout_at(deadline, registered).await?;
    }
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
        wire::CHUNK | wire::PROTECTED => {
            let mut header = [0; 16];
            timeout(IO_TIMEOUT, rx.read_exact(&mut header)).await??;
            let id = u64::from_be_bytes(header[..8].try_into().unwrap());
            let offset = u64::from_be_bytes(header[8..].try_into().unwrap());
            let Some(flow) = find_flow(s, id).await? else {
                // A delayed copy can outlive the application connection.
                // Refuse delivery without reopening or acknowledging it.
                s.count.late_stripes.fetch_add(1, Relaxed);
                return Ok(());
            };
            let (data, storage) = if kind[0] == wire::PROTECTED {
                ensure!(!s.game, "unexpected protected stripe");
                timeout(IO_TIMEOUT, protected(s, rx)).await??
            } else {
                let data: Bytes = timeout(IO_TIMEOUT, rx.read_to_end(BLOCK)).await??.into();
                let storage = s
                    .received
                    .clone()
                    .try_acquire_many_owned(data.len() as u32)
                    .context("receive memory limit")?;
                (data, storage)
            };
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
                    _storage: storage,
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
                    s.registered.notify_waiters();
                }
            }
            ack(tx).await
        }
        _ => bail!("bad stream type"),
    }
}

async fn protected(s: &Session, mut rx: RecvStream) -> Result<(Bytes, OwnedSemaphorePermit)> {
    let mut size = [0; 2];
    rx.read_exact(&mut size).await?;
    let len = u16::from_be_bytes(size) as usize + 1;
    ensure!(len >= repair::MIN, "short protected stripe");
    let storage = s
        .received
        .clone()
        .try_acquire_many_owned(len as u32)
        .context("receive memory limit")?;
    // The original always has its own storage. Borrow only unused
    // selective-receipt space for decoding, and never wait for it:
    // an ordinary QUIC read can still fill the oldest missing range.
    let Ok(_scratch) = s
        .reorder
        .clone()
        .try_acquire_many_owned((7 * len.div_ceil(4)) as u32)
    else {
        let mut data = vec![0; len];
        rx.read_exact(&mut data).await?;
        let _ = rx.stop(repair::COMPLETE.into());
        return Ok((data.into(), storage));
    };
    let mut stripe = repair::Stripe::new(len)?;
    while let Some(chunk) = rx.read_chunk(BLOCK, false).await? {
        let start = usize::try_from(chunk.offset)?
            .checked_sub(repair::HEADER)
            .context("invalid protected stripe position")?;
        if stripe.push(start, &chunk.bytes)? {
            let (data, repaired) = stripe.recover()?;
            s.count.repaired_stream_bytes.fetch_add(repaired, Relaxed);
            let _ = rx.stop(repair::COMPLETE.into());
            return Ok((data, storage));
        }
    }
    bail!("short protected stripe")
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
async fn attempt(
    p: &Path,
    id: u64,
    offset: u64,
    data: &Bytes,
    protection: Option<(&watch::Sender<u64>, &Arc<tokio::sync::Semaphore>)>,
) -> Result<()> {
    p.flight.fetch_add(data.len() as u64, Relaxed);
    let _flight = Flight(p, data.len() as u64);
    let (mut tx, rx) = p.conn.open_bi().await?;
    if data.len() <= 2048 {
        tx.set_priority(10)?;
    } else {
        // Quinn returns a lost stream to the tail of its priority class.
        // Sending a whole new flight before filling the oldest hole can
        // strand every later byte at the destination. Preserve send order
        // across retransmits, without delaying receipts or small requests.
        let index = i32::try_from(tx.id().index()).unwrap_or(i32::MAX);
        tx.set_priority(-index)?;
    }
    let mut h = BytesMut::with_capacity(repair::HEADER);
    h.put_u8(if protection.is_some() {
        wire::PROTECTED
    } else {
        wire::CHUNK
    });
    h.put_u64(id);
    h.put_u64(offset);
    if let Some((pause, budget)) = protection {
        h.put_u16((data.len() - 1) as u16);
        tx.write_all_chunks(&mut [h.freeze(), data.clone()]).await?;
        p.data.fetch_add(data.len() as u64, Relaxed);
        // Protect the still-unconfirmed end of a burst. While the source
        // keeps producing data, QUIC can recover in parallel with it.
        let rtt = p.estimate.read().rtt;
        let mut tail = pause.subscribe();
        let response = receipt(rx);
        tokio::pin!(response);
        let end = offset + data.len() as u64;
        let protect = tokio::select! {
            biased;
            result = &mut response => return result,
            result = tail.wait_for(|&through| through >= end) =>
                result.is_ok_and(|through| *through - end < 512 * 1024),
            _ = sleep(rtt.min(Duration::from_millis(120))) => false,
        };
        if protect
            && let Ok(credit) = budget
                .clone()
                .try_acquire_many_owned(repair::overhead(data.len()) as u32)
        {
            let mut pieces = [repair::parity(data)];
            match tx.write_all_chunks(&mut pieces).await {
                Ok(()) => {}
                Err(quinn::WriteError::Stopped(code)) if code == repair::COMPLETE.into() => {}
                Err(e) => return Err(e.into()),
            }
            p.repairs
                .fetch_add((credit.num_permits() - pieces[0].len()) as u64, Relaxed);
        }
        tx.finish()?;
        return response.await;
    }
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
    pause: &watch::Sender<u64>,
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
    let duplicate = n != 0 && parallel(s, n);
    let main = async {
        // Only spend spare bandwidth on repair. The normal path is
        // always available, including when a rate limit was requested.
        let parity = if n >= repair::MIN
            && !s.game
            && !s.budget.limited
            && health.can_protect_stream(n, first.flight.load(Relaxed), first.conn.min_rtt())
        {
            Some((pause, &s.bytes))
        } else {
            None
        };
        let send = attempt(&first, id, offset, &data, parity);
        if !duplicate
            || n > 384
            || health.loss < 0.035
            || health.standing_queue(first.conn.min_rtt())
        {
            return send.await;
        }
        // Two immediate copies can hit the same loss burst. A short
        // stagger avoids waiting for a probe timeout on isolated writes.
        race(
            send,
            async {
                s.count.rescued.fetch_add(n as u64, Relaxed);
                attempt(&first, id, offset, &data, None).await
            },
            sleep(Duration::from_millis(3)),
        )
        .await
    };
    let backup = async {
        let other = s
            .paths
            .choose(n, urgent, Some(first.conn.stable_id()))
            .context("no alternate path")?;
        s.budget.acquire(other.group, n).await;
        s.count.rescued.fetch_add(n as u64, Relaxed);
        attempt(&other, id, offset, &data, None).await
    };
    let rescue = async {
        if !duplicate {
            sleep(delay).await;
        }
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
    let pause = watch::channel(0u64).0;
    let mut idle = None;
    let mut pending = FuturesUnordered::new();
    let mut buffer = BytesMut::with_capacity(chunk);
    let mut finished = false;
    let mut outstanding = BTreeSet::new();
    // Decouple the application receive window from startup and receipt
    // bursts. Staged bytes are already charged to this session but do not
    // occupy a path, start its timeout or compete in the QUIC send queue.
    let mut ready = VecDeque::new();
    while !finished || !ready.is_empty() || !pending.is_empty() {
        let capacity = s.capacity.notified();
        let dispatch = pending.len() < MAX_STRIPES
            && in_flight < s.paths.pipeline(chunk, s.game)
            && outstanding
                .first()
                .is_none_or(|&old| sent - old < (MAX_STRIPES * BLOCK) as u64);
        if dispatch && let Some((data, credit)) = ready.pop_front() {
            let size = Bytes::len(&data);
            let offset = sent;
            sent += size as u64;
            in_flight += size;
            if size == 0 {
                pause.send_replace(sent);
                idle = None;
            } else if !s.game && !s.budget.limited {
                idle = Some(tokio::time::Instant::now() + Duration::from_millis(14));
            }
            outstanding.insert(offset);
            let pause = &pause;
            pending.push(async move {
                let status = stripe(s, id, offset, data, credit, pause).await;
                (offset, size, status)
            });
            continue;
        }
        // Staged data has no offset or peer-side reorder slot yet.
        // Count it separately from dispatched stripes. Keep a quarter of
        // the shared budget available for unrelated interactive streams.
        let prefetch = !s.game
            && !s.budget.limited
            && ready.len() < MAX_STRIPES
            && s.bytes.available_permits() >= 16 << 20;
        let can_read = !finished && (dispatch || prefetch);
        // A header coalesced with a large write must reach the target in
        // the first flight. The rest can immediately use full-size stripes.
        let limit = if sent == 0 { chunk.min(1024) } else { chunk };
        tokio::select! {
            biased;
            Some((offset, size, status)) = pending.next(), if !pending.is_empty() => {
                in_flight -= size;
                status?;
                outstanding.remove(&offset);
            }
            // Transport ACKs can open a much larger window while the
            // first full stripe is still waiting for its delivery receipt.
            _ = capacity, if !dispatch && !s.game && !s.budget.limited => {}
            credit = read_chunk(s, &mut reader, &mut buffer, limit), if can_read => {
                finished = buffer.is_empty();
                ready.push_back((buffer.split().freeze(), credit?));
            }
            _ = async { tokio::time::sleep_until(idle.unwrap()).await }, if idle.is_some() && can_read && ready.is_empty() => {
                pause.send_replace(sent);
                idle = None;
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
