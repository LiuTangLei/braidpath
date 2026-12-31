//! Each data stripe travels on an independent one-way QUIC stream.
//! Return traffic describes the receiving flow, independently of the data path.
//! One ordered delivery cursor and reserved ranges cover all live paths.
mod control;
use control::Control;
mod feedback;
pub(crate) use feedback::Publisher;
pub(crate) mod ordered;
mod repair;
mod sender;

use crate::*;
use crate::{
    path::{Flight, INTERACTIVE_MAX, Path},
    session::Session,
    wire::{BLOCK, Target},
};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use futures_util::{StreamExt, stream::FuturesUnordered};
use path::link::{Ack, Link, Reader};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    sync::atomic::{AtomicU64, Ordering::Relaxed},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch},
    time::sleep,
};
use tokio_util::sync::CancellationToken;

const MAX_STRIPES: usize = 512;
// Ordinary bulk streams have non-positive priority. Keep a distinct
// slot for every possible outstanding repair below requests and control.
const INTERACTIVE_PRIORITY: i32 = MAX_STRIPES as i32 + 1;
const CONTROL_PRIORITY: i32 = INTERACTIVE_PRIORITY + 1;
pub(crate) const COPY: u8 = 11;
const COPY_HEADER: usize = 1 + 8 + 8;
const SMALL: usize = 384;
pub const MAX_FLOWS: usize = 512;
pub(crate) const GAME_BLOCK: usize = 4096;
pub(crate) const SELECTIVE: usize = 384;
const FIN: u64 = 1 << 63;
const OPEN_TIMEOUT: Duration = Duration::from_secs(12);
const OPEN_WINDOW: u64 = 4096;
const IO_TIMEOUT: Duration = Duration::from_secs(45);

// Every admitted socket can make at least one full write, even when all
// other applications have stopped reading. Borrowed bytes come from a
// separate pool and never consume a sibling flow's guarantee.
const fn own_limit(game: bool) -> usize {
    if game { 2 * GAME_BLOCK } else { BLOCK }
}
pub const fn bulk_limit(game: bool) -> usize {
    if game {
        // Aggregate maximum. Actual loans are limited by the healthy
        // windows and share one pool across all application sockets.
        4 * BLOCK
    } else {
        (64 << 20) - MAX_FLOWS * BLOCK
    }
}

// Claim the unused part of the game pool and the request together.
// Returning the reserve immediately makes the limit atomic across flows.
fn game_loan(pool: &Arc<Semaphore>, bytes: u32, limit: usize) -> Option<OwnedSemaphorePermit> {
    let reserve = bulk_limit(true) - limit;
    let mut permits = pool
        .clone()
        .try_acquire_many_owned(reserve as u32 + bytes)
        .ok()?;
    permits.split(bytes as usize)
}

struct Stripe {
    _storage: OwnedSemaphorePermit,
    sequence: u64,
    data: Bytes,
    retained: Option<OwnedSemaphorePermit>,
}
struct Flow {
    own: Arc<Semaphore>,
    tx: mpsc::Sender<Stripe>,
    feedback: watch::Sender<feedback::Report>,
    consumed: AtomicU64,
    ordered: std::sync::OnceLock<Box<parking_lot::Mutex<ordered::Decoder>>>,
    stop: CancellationToken,
    opened: watch::Sender<bool>,
}
impl Flow {
    async fn credit(&self, s: &Session, bytes: usize) -> Result<OwnedSemaphorePermit> {
        ensure!(bytes <= own_limit(s.game), "write exceeds flow window");
        let n = bytes as u32;
        if let Ok(permit) = self.own.clone().try_acquire_many_owned(n) {
            return Ok(permit);
        }
        if s.game {
            let now = std::time::Instant::now();
            let shared = s
                .paths
                .0
                .read()
                .iter()
                .any(|p| s.budget.routes.narrow_realtime(p, now));
            let Some(window) = s.paths.game_window(shared).filter(|_| !s.budget.limited) else {
                return Ok(self.own.clone().acquire_many_owned(n).await?);
            };
            // Keep one small loan on a shared uplink. Only independent
            // file routes can add to it while datagrams are active.
            let limit = if shared {
                window.clamp(own_limit(true), BLOCK / 2)
            } else {
                window.clamp(BLOCK / 2, bulk_limit(true))
            };
            if limit < bulk_limit(true) {
                if let Some(permit) = game_loan(&s.bulk, n, limit) {
                    return Ok(permit);
                }
                return Ok(self.own.clone().acquire_many_owned(n).await?);
            }
        }
        if let Ok(permit) = s.bulk.clone().try_acquire_many_owned(n) {
            return Ok(permit);
        }
        // Either source may become available first. Never queue a flow's
        // guaranteed write behind someone else's request for shared bytes.
        Ok(tokio::select! {
            biased;
            p = self.own.clone().acquire_many_owned(n) => p?,
            p = s.bulk.clone().acquire_many_owned(n) => p?,
        })
    }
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
    pub fn usage(&self, game: bool) -> (usize, usize, usize) {
        let dedicated = self
            .active
            .values()
            .map(|flow| own_limit(game) - flow.own.available_permits())
            .sum();
        let blocked = self
            .active
            .values()
            .filter(|f| f.feedback.borrow().blocked)
            .count();
        (self.len(), dedicated, blocked)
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
        self.session.progress.remove(self.id);
        // Also release the peer when a SOCKS UDP association is cancelled
        // by closing the controlling TCP socket.
        if self.notify_reset && !self.flow.stop.is_cancelled() && !self.session.stop.is_cancelled()
        {
            let id = self.id;
            let session = self.session.clone();
            tokio::spawn(async move {
                let _ = timeout(Duration::from_secs(2), Control::Reset(id).send(&session)).await;
            });
        }
    }
}

fn reserve(s: &Arc<Session>, table: &mut Flows, id: u64) -> Result<Pipe> {
    let slot = s.slots.clone().try_acquire_owned().context("flow limit")?;
    let (tx, rx) = mpsc::channel(2 * MAX_STRIPES);
    let flow = Arc::new(Flow {
        own: Arc::new(Semaphore::new(own_limit(s.game))),
        feedback: watch::channel(feedback::Report::default()).0,
        tx,
        consumed: 0.into(),
        ordered: Default::default(),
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

async fn ack(tx: Ack) -> Result<()> {
    let mut tx = match tx {
        Ack::Caddy(receipt) => return receipt.accept(),
        Ack::Direct(tx) => tx,
    };
    tx.set_priority(CONTROL_PRIORITY)?;
    match tx.write_all(&[1]).await {
        Ok(()) => tx.finish()?,
        // The peer can cancel its receipt after another copy succeeded.
        Err(web_transport_quinn::WriteError::Stopped(0)) => {}
        Err(e) => return Err(e.into()),
    }
    Ok(())
}
async fn receipt(mut rx: web_transport_quinn::RecvStream) -> Result<()> {
    ensure!(rx.read_to_end(1).await? == [1], "delivery refused");
    Ok(())
}

fn outgoing(s: &Arc<Session>) -> Result<Pipe> {
    let mut flows = s.streams.lock();
    flows.high = flows.high.checked_add(1).context("stream IDs exhausted")?;
    let id = flows.high;
    reserve(s, &mut flows, id)
}

// A fixed listener and an established SOCKS UDP association can read
// more local data while OPEN is pending. OPEN owns the first datagram.
// Subsequent records travel on the same ordered pipe as before.
pub async fn open_and_forward<T: AsyncRead + AsyncWrite + Unpin>(
    s: &Arc<Session>,
    target: Target,
    first: &[u8],
    socket: T,
) -> Result<()> {
    let pipe = outgoing(s)?;
    let id = pipe.id;
    let credit = pipe.flow.credit(s, first.len()).await?;
    let ordered_udp = matches!(target, Target::Udp(_));
    tokio::try_join!(
        async {
            let _credit = credit;
            connect(s, id, target, first).await
        },
        pipe.transfer(socket, ordered_udp)
    )?;
    Ok(())
}

pub(crate) async fn open_tcp(
    s: &Arc<Session>,
    dest: wire::Address,
    first: &[u8],
    wait: Option<FirstWait>,
) -> Result<Pipe> {
    // The group publishes the reserved pipe before it exposes the session.
    if let Some(mut wait) = wait
        && let Ok(pipe) = wait.try_recv()
    {
        return pipe.confirm(s).await;
    }
    let pipe = outgoing(s)?;
    let _credit = pipe.flow.credit(s, first.len()).await?;
    connect(s, pipe.id, Target::Tcp(dest), first).await?;
    Ok(pipe)
}

// A datagram can pass a bulk sender waiting on MAX_DATA. Only accept
// the next record of a live flow. Never open a flow, reorder, signal FIN,
// or wait on the datagram reader. Delivery deduplicates the stream copy.
pub(crate) fn receive_copy(s: &Session, packet: Bytes) {
    if !(COPY_HEADER + 1..=COPY_HEADER + SMALL).contains(&packet.len()) {
        return;
    }
    let id = u64::from_be_bytes(packet[1..9].try_into().unwrap());
    let sequence = u64::from_be_bytes(packet[9..COPY_HEADER].try_into().unwrap());
    let streams = s.streams.lock();
    let Some(flow) = streams.active.get(&id) else {
        return;
    };
    if sequence >= FIN - BLOCK as u64 || sequence != flow.consumed.load(Relaxed) {
        return;
    }
    let Ok(storage) = s
        .received
        .clone()
        .try_acquire_many_owned(packet.len() as u32)
    else {
        return;
    };
    let _ = flow.tx.try_send(Stripe {
        _storage: storage,
        sequence,
        // A view into a batched UDP read could retain the entire batch.
        data: Bytes::copy_from_slice(&packet[COPY_HEADER..]),
        retained: None,
    });
}

// For real-time exchanges a failed first transmission costs at least one
// extra round trip. Share the same admission ID and block sequence on both
// routes. Bulk data and explicit rate ceilings retain delayed failover.
fn parallel(s: &Session, size: usize) -> bool {
    if s.budget.limited || size > INTERACTIVE_MAX {
        return false;
    }
    let paths = s.paths.0.read();
    // Duplicate small, isolated exchanges only. Once bulk data is in
    // flight, leave the other lane free to drain it.
    paths.len() > 1
        && (s.game
            || (size <= SMALL
                && paths
                    .iter()
                    .all(|p| p.flight.load(Relaxed) <= INTERACTIVE_MAX as u64)))
}

fn encode_open(id: u64, target: &Target, first: &[u8]) -> Result<Bytes> {
    ensure!(
        first.len() <= datagram::MAX_UDP,
        "initial request exceeds limit"
    );
    let service = serde_json::to_vec(target)?;
    let mut request = BytesMut::with_capacity(11 + service.len() + first.len());
    request.put_u8(wire::OPEN);
    request.put_u64(id);
    request.put_u16(service.len() as u16);
    request.extend_from_slice(&service);
    request.extend_from_slice(first);
    Ok(request.freeze())
}

async fn connect(s: &Arc<Session>, id: u64, target: Target, first: &[u8]) -> Result<()> {
    let open = Control::Open {
        frame: encode_open(id, &target, first)?,
        payload: first.len(),
    };
    timeout(OPEN_TIMEOUT, open.send(s)).await?
}

// Only an empty TCP OPEN can share the first CONNECT flight. Its ID
// must be reserved before the first attached path can read server data.
pub(crate) type FirstWait = oneshot::Receiver<FirstPipe>;
pub(crate) type FirstReply = (Arc<Session>, Arc<Path>, web_transport_quinn::RecvStream);
type FirstAttempt = oneshot::Receiver<FirstReply>;
pub(crate) struct FirstOpen {
    frame: Bytes,
    receipt: Option<FirstAttempt>,
    ready: oneshot::Sender<FirstPipe>,
}

pub(crate) struct FirstPipe {
    pipe: Pipe,
    frame: Bytes,
    sent: FirstAttempt,
}

impl FirstOpen {
    pub fn prepare(dest: &wire::Address) -> Result<(Self, FirstWait)> {
        let (ready, wait) = oneshot::channel();
        let frame = encode_open(1, &Target::Tcp(dest.clone()), &[])?;
        Ok((
            Self {
                frame,
                receipt: None,
                ready,
            },
            wait,
        ))
    }

    pub fn claim(&mut self) -> Option<(Bytes, oneshot::Sender<FirstReply>)> {
        if self.receipt.is_some() || self.ready.is_closed() {
            return None;
        }
        let (tx, rx) = oneshot::channel();
        self.receipt = Some(rx);
        Some((self.frame.clone(), tx))
    }

    pub fn attach(self, session: &Arc<Session>, attach: impl FnOnce() -> Result<()>) -> Result<()> {
        let Some(sent) = self.receipt else {
            return attach();
        };
        // A server greeting can arrive on any path. Register its receiver
        // before starting the readers. Publish the pipe after attachment so
        // a cancelled waiter can send RESET on a live path.
        let pipe = outgoing(session)?;
        ensure!(pipe.id == 1, "first flow already allocated");
        attach()?;
        let _ = self.ready.send(FirstPipe {
            pipe,
            frame: self.frame,
            sent,
        });
        Ok(())
    }
}

impl FirstPipe {
    async fn confirm(self, session: &Arc<Session>) -> Result<Pipe> {
        ensure!(
            Arc::ptr_eq(session, &self.pipe.session),
            "session retired during OPEN"
        );
        let open = Control::Open {
            frame: self.frame,
            payload: 0,
        };
        timeout(OPEN_TIMEOUT, open.send_from(session, Some(self.sent))).await??;
        Ok(self.pipe)
    }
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
                s.services
                    .as_ref()
                    .is_some_and(|v| v.tcp_target.is_some() || (v.proxy && !s.game))
                    && id > 0
                    && id >= table.high.saturating_sub(OPEN_WINDOW - 1),
                "unknown stream"
            );
        }
        tokio::time::timeout_at(deadline, registered).await?;
    }
}

async fn accept_open(s: &Arc<Session>, tx: Ack, mut rx: Reader) -> Result<()> {
    let services = s.services.as_ref().context("unexpected open")?;
    let mut request = timeout(
        Duration::from_secs(5),
        rx.read_to_end(10 + 1024 + datagram::MAX_UDP),
    )
    .await??;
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
        let udp = timeout(Duration::from_secs(8), socks::connect_udp(services, addr)).await??;
        udp.send(&request).await?;
        drop(request);
        let (app, tunnel) = tokio::io::duplex(128 << 10);
        pipe.confirm_open(tx).await;
        tokio::select! {
            result = pipe.transfer(tunnel, true) => result,
            result = socks::udp_bridge(app, udp) => result,
        }
    } else {
        let mut socket = timeout(Duration::from_secs(8), async {
            match target {
                Target::Fixed => Ok::<_, anyhow::Error>(
                    TcpStream::connect(services.tcp_target.context("no fixed TCP target")?).await?,
                ),
                Target::Tcp(addr) => socks::connect_tcp(services, addr).await,
                Target::Udp(_) => unreachable!(),
            }
        })
        .await??;
        socket.set_nodelay(true)?;
        socket.write_all(&request).await?;
        drop(request);
        pipe.confirm_open(tx).await;
        pipe.forward(socket).await
    }
}

pub(crate) fn withdrawn(error: &anyhow::Error) -> bool {
    use web_transport_quinn::{ReadError, ReadExactError};
    matches!(
        error.downcast_ref::<ReadError>(),
        Some(ReadError::Reset(repair::WITHDRAWN))
    ) || matches!(
        error.downcast_ref::<ReadExactError>(),
        Some(ReadExactError::ReadError(ReadError::Reset(
            repair::WITHDRAWN
        )))
    )
}

pub async fn incoming(
    s: &Arc<Session>,
    tx: Option<Ack>,
    mut rx: Reader,
    client_path: Option<Arc<Path>>,
) -> Result<()> {
    // Quinn reports absolute offsets even after the WebTransport layer
    // consumes its variable-length prefix. Anchor unordered reads at
    // the first application byte instead of assuming stream offset zero.
    let first = timeout(IO_TIMEOUT, rx.read_chunk(1, true))
        .await??
        .context("empty stream")?;
    let kind = *first.bytes.first().context("empty frame")?;
    let base = first.offset;
    drop(first);
    match kind {
        wire::PROGRESS => {
            ensure!(tx.is_none(), "progress on control stream");
            feedback::receive(s, rx).await
        }
        // Only OPEN carries a socket bridge and its I/O buffers. Keep that
        // state out of the future created for every stripe and receipt.
        wire::OPEN => Box::pin(accept_open(s, tx.context("open needs a reply")?, rx)).await,
        wire::CHUNK | wire::PROTECTED => {
            ensure!(tx.is_none(), "data on control stream");
            let mut header = [0; repair::HEADER - 1];
            timeout(IO_TIMEOUT, rx.read_exact(&mut header)).await??;
            let id = u64::from_be_bytes(header[..8].try_into().unwrap());
            let sequence = u64::from_be_bytes(header[8..16].try_into().unwrap());
            let len = u32::from_be_bytes(header[16..].try_into().unwrap()) as usize;
            ensure!(
                sequence < FIN - BLOCK as u64 && len <= BLOCK,
                "bad stripe range"
            );
            let Some(flow) = find_flow(s, id).await? else {
                // A delayed copy can outlive the application connection.
                // Refuse delivery without reopening or acknowledging it.
                s.count.late_stripes.fetch_add(1, Relaxed);
                return Ok(());
            };
            // Match bulk admission. Waiting for an 8 KiB stripe can miss
            // the entire first flight when the gateway paces short runs.
            if len > INTERACTIVE_MAX
                && let Some(path) = &client_path
                && let Some(conn) = path.conn.quinn()
            {
                path.first_download.call_once(|| {
                    let now = std::time::Instant::now();
                    congestion::first_download(conn, now);
                    // On a standby return, the upload delaying its ACKs
                    // lives on the primary socket of the same route.
                    if path.standby
                        && let Some(primary) = s
                            .paths
                            .0
                            .read()
                            .iter()
                            .find(|p| !p.standby && p.route == path.route && p.queue_packets > 0)
                            .and_then(|p| p.conn.quinn())
                    {
                        congestion::first_download(primary, now);
                    }
                });
            }
            // A small stripe may be held by a larger, pinned Go allocation.
            // Charge its full size until the application consumes it.
            let cost = match &rx {
                Reader::Buffered { capacity, .. } => len.max(*capacity),
                Reader::Direct(_) => len,
            };
            let storage = s
                .received
                .clone()
                .try_acquire_many_owned(cost.try_into()?)
                .context("receive memory limit")?;
            // A different copy can deliver while this stream is missing
            // its last packets. A committed FIN closes only this direction.
            let body = async {
                if kind == wire::PROTECTED {
                    ensure!(!s.game && len >= repair::MIN, "invalid protected stripe");
                    protected(s, rx, len, base).await
                } else {
                    // On a short route, a repair usually fits within one
                    // ACK delay. Keep the batched ordered read there.
                    let body_offset = (len > INTERACTIVE_MAX
                        && client_path
                            .as_ref()
                            .is_some_and(|p| p.estimate.read().rtt > net::ACK_DELAY))
                    .then_some(base + repair::HEADER as u64);
                    plain(rx, len, body_offset).await
                }
            };
            let data = tokio::select! {
                _=flow.tx.closed()=>return Ok(()),
                read=timeout(IO_TIMEOUT,body)=>read??,
            };
            // A simultaneous upload can make most received packets short ACKs.
            if len > INTERACTIVE_MAX
                && let Some(path) = &client_path
            {
                path.received_bulk_stripe.store(true, Relaxed);
            }
            let done = flow.consumed.load(Relaxed);
            if done & FIN != 0 {
                return Ok(());
            }
            ensure!(
                sequence.saturating_sub(done) < MAX_STRIPES as u64,
                "receive window exceeded"
            );
            ordered::observe(s, &flow, sequence, &data, false);
            match flow.tx.try_send(Stripe {
                _storage: storage,
                sequence,
                data,
                retained: None,
            }) {
                Ok(()) => Ok(()),
                // A racing copy or FIN can close the receiver after
                // the body was read. It no longer needs this stripe.
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    s.count.late_stripes.fetch_add(1, Relaxed);
                    Ok(())
                }
                Err(mpsc::error::TrySendError::Full(_)) => bail!("flow queue full"),
            }
        }
        wire::RESET => {
            let tx = tx.context("reset needs a reply")?;
            let id: u64 = serde_json::from_slice(
                &timeout(Duration::from_secs(5), rx.read_to_end(32)).await??,
            )?;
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

// Each ordered read drains all contiguous chunks under one Quinn lock.
// Quinn also wakes the reader for an out-of-order STREAM frame. If a
// wakeup yields no more bytes, let the caller drain disjoint ranges.
async fn ordered_prefix(
    stream: &mut web_transport_quinn::RecvStream,
    data: &mut [u8],
) -> Result<usize> {
    use std::{future::poll_fn, pin::pin, task::Poll};
    let mut prefix = 0;
    while prefix < data.len() {
        let mut read = pin!(stream.read(&mut data[prefix..]));
        let mut waiting = false;
        let next = poll_fn(|cx| match read.as_mut().poll(cx) {
            Poll::Ready(result) => Poll::Ready(Some(result)),
            Poll::Pending if waiting => Poll::Ready(None),
            Poll::Pending => {
                waiting = true;
                Poll::Pending
            }
        })
        .await;
        let Some(n) = next else { break };
        prefix += n?.context("short stripe")?;
    }
    Ok(prefix)
}

async fn plain(rx: Reader, len: usize, body: Option<u64>) -> Result<Bytes> {
    let mut stream = match rx {
        Reader::Buffered { data, .. } => {
            ensure!(data.len() == len, "invalid stripe length");
            return Ok(data);
        }
        Reader::Direct(stream) => stream,
    };
    let mut data = vec![0; len];
    if let Some(body) = body {
        let prefix = ordered_prefix(&mut stream, &mut data).await?;
        if prefix < len {
            // Return connection credit even if an earlier packet is lost.
            // Quinn yields disjoint ranges after the ordered prefix.
            let mut received = prefix;
            while let Some(chunk) = stream.read_chunk(BLOCK, false).await? {
                let offset = chunk
                    .offset
                    .checked_sub(body)
                    .context("invalid stripe offset")?;
                let start = usize::try_from(offset)?;
                ensure!(
                    start >= prefix && start <= len && chunk.bytes.len() <= len - start,
                    "invalid stripe bounds"
                );
                data[start..start + chunk.bytes.len()].copy_from_slice(&chunk.bytes);
                received += chunk.bytes.len();
            }
            ensure!(received == len, "short stripe");
            return Ok(data.into());
        }
    } else {
        stream.read_exact(&mut data).await?;
    }
    ensure!(
        stream.read_chunk(1, true).await?.is_none(),
        "oversized stripe"
    );
    Ok(data.into())
}

async fn protected(s: &Session, mut rx: Reader, len: usize, base: u64) -> Result<Bytes> {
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
        rx.stop(repair::COMPLETE);
        return Ok(data.into());
    };
    let mut stripe = repair::Stripe::new(len)?;
    // The ordered prefix has already been consumed. Buffered retransmits
    // can still overlap it when Quinn switches to unordered reads.
    let body = base + repair::HEADER as u64;
    while let Some(chunk) = rx.read_chunk(BLOCK, false).await? {
        let overlap = body.saturating_sub(chunk.offset);
        if overlap >= chunk.bytes.len() as u64 {
            continue;
        }
        let start = usize::try_from(chunk.offset.saturating_sub(body))?;
        if stripe.push(start, &chunk.bytes[overlap as usize..])? {
            let (data, repaired) = stripe.recover()?;
            s.count.repaired_stream_bytes.fetch_add(repaired, Relaxed);
            rx.stop(repair::COMPLETE);
            return Ok(data);
        }
    }
    bail!("short protected stripe")
}

impl Pipe {
    async fn confirm_open(&self, tx: Ack) {
        // A failed receipt on one path must not tear down the target that
        // another authenticated path is about to use.
        self.flow.opened.send_replace(true);
        let _ = ack(tx).await;
    }

    pub async fn forward<T: AsyncRead + AsyncWrite + Unpin>(self, socket: T) -> Result<()> {
        self.transfer(socket, false).await
    }

    async fn transfer<T: AsyncRead + AsyncWrite + Unpin>(
        mut self,
        socket: T,
        ordered_udp: bool,
    ) -> Result<()> {
        self.notify_reset = true;
        let (reader, writer) = tokio::io::split(socket);
        if ordered_udp
            && !self.session.game
            && !self.session.budget.limited
            && self
                .session
                .paths
                .0
                .read()
                .iter()
                .any(|p| p.conn.webtransport_client() || matches!(p.conn, Link::Caddy(_)))
        {
            self.flow.ordered.get_or_init(Default::default);
        }
        let directions = async {
            tokio::try_join!(
                sender::send(&self.session, self.id, &self.flow, reader, ordered_udp),
                feedback::deliver(&self.session, self.id, &self.flow, &mut self.rx, writer),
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

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::FutureExt;

    #[tokio::test]
    async fn first_open_owns_one_flow_even_when_another_path_attaches_first() -> Result<()> {
        let new_session = || Session::new([1; 16], false, None, path::Budget::new(None, vec![]));
        let dest = wire::Address::Domain("site.test".into(), 443);
        let (mut first, mut wait) = FirstOpen::prepare(&dest)?;
        let (frame, notify) = first.claim().unwrap();
        assert_eq!(frame, encode_open(1, &Target::Tcp(dest.clone()), &[])?);
        assert!(first.claim().is_none());
        let s = new_session();
        first.attach(&s, || {
            assert_eq!(s.streams.lock().len(), 1);
            assert!(wait.try_recv().is_err());
            Ok(())
        })?;
        let mut reserved = wait.try_recv()?;
        assert_eq!(reserved.pipe.id, 1);
        assert!(matches!(
            reserved.sent.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        assert!(!notify.is_closed());
        drop(notify);
        assert!(matches!(
            reserved.sent.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        ));
        assert!(Arc::ptr_eq(
            &find_flow(&s, 1).await?.unwrap(),
            &reserved.pipe.flow
        ));
        let other = outgoing(&s)?;
        assert_eq!(other.id, 2);
        let next = new_session();
        assert!(reserved.confirm(&next).await.is_err());
        assert!(find_flow(&s, 1).await?.is_none());
        let (mut abandoned, rx) = FirstOpen::prepare(&dest)?;
        drop(rx);
        assert!(abandoned.claim().is_none());
        abandoned.attach(&next, || Ok(()))?;
        assert_eq!(outgoing(&next)?.id, 1);
        s.stop.cancel();
        next.stop.cancel();
        Ok(())
    }

    #[tokio::test]
    async fn ordered_udp_stripe_waits_for_open_without_creating_a_target() -> Result<()> {
        let exit = |proxy, game| {
            let services = cli::Services {
                proxy,
                ..Default::default()
            };
            Session::new(
                [7; 16],
                game,
                Some(Arc::new(services)),
                path::Budget::new(None, vec![]),
            )
        };
        let s = exit(true, false);
        let early = find_flow(&s, 1);
        tokio::pin!(early);
        assert!(futures_util::poll!(&mut early).is_pending());
        assert_eq!(s.streams.lock().len(), 0);
        let Admission::Owner(pipe) = admit(&s, 1)? else {
            panic!("only OPEN may create the flow")
        };
        assert!(Arc::ptr_eq(&early.await?.unwrap(), &pipe.flow));
        drop(pipe);
        assert!(find_flow(&s, 1).await?.is_none());
        assert!(
            find_flow(&exit(false, false), 1)
                .now_or_never()
                .unwrap()
                .is_err()
        );
        assert!(
            find_flow(&exit(true, true), 1)
                .now_or_never()
                .unwrap()
                .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn datagram_and_stream_share_one_delivery_cursor() -> Result<()> {
        let s = Session::new([7; 16], false, None, path::Budget::new(None, vec![]));
        let mut pipe = outgoing(&s)?;
        let id = pipe.id;
        let copy = |sequence, data: &[u8]| {
            let mut packet = BytesMut::new();
            packet.put_u8(COPY);
            packet.put_u64(id);
            packet.put_u64(sequence);
            packet.extend_from_slice(data);
            receive_copy(&s, packet.freeze());
        };
        let room = s.received.available_permits();
        copy(1, b"early");
        copy(0, b"");
        copy(0, &[0; SMALL + 1]);
        // A datagram must neither block the session reader nor take
        // delivery credit when the receive budget is exhausted.
        let held = s.received.try_acquire_many(room as u32)?;
        copy(0, b"busy");
        assert!(pipe.rx.is_empty());
        drop(held);
        copy(0, b"hello");
        assert!(s.received.available_permits() < room);
        // Queue the matching reliable record and a second, stream-only
        // record. A duplicate must neither repeat nor skip an app write.
        for (sequence, data) in [(0, b"hello"), (1, b"world")] {
            let mut frame = BytesMut::new();
            frame.put_u8(wire::CHUNK);
            frame.put_u64(id);
            frame.put_u64(sequence);
            frame.put_u32(data.len() as u32);
            frame.extend_from_slice(data);
            let reader = Reader::Buffered {
                capacity: frame.len(),
                data: frame.freeze(),
                offset: 0,
            };
            incoming(&s, None, reader, None).await?;
        }
        let mut result = Vec::new();
        assert!(
            feedback::deliver(&s, id, &pipe.flow, &mut pipe.rx, &mut result)
                .now_or_never()
                .is_none()
        );
        assert_eq!(result, b"helloworld");
        copy(0, b"late");
        assert!(pipe.rx.is_empty());
        s.stop.cancel();
        drop(pipe);
        copy(2, b"closed");
        assert_eq!(s.streams.lock().len(), 0);
        assert_eq!(s.received.available_permits(), room);
        Ok(())
    }

    #[tokio::test]
    async fn protected_body_can_overlap_a_retransmitted_header() -> Result<()> {
        let s = Session::new([1; 16], false, None, path::Budget::new(None, vec![]));
        let data: Vec<u8> = (0..repair::MIN).map(|n| n as u8).collect();
        // After parsing the header, an unordered read may still return
        // a buffered copy of part or all of that ordered prefix.
        for (base, offset) in [(0, 0), (0, 7), (5, 0), (5, 10)] {
            let mut frame = vec![0xff; base + repair::HEADER - offset];
            frame.extend_from_slice(&data);
            let rx = Reader::Buffered {
                offset: offset as u64,
                capacity: frame.len(),
                data: frame.into(),
            };
            assert_eq!(protected(&s, rx, data.len(), base as u64).await?, data);
        }
        Ok(())
    }

    #[tokio::test]
    async fn stripes_after_webtransport_prefix() -> Result<()> {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
        let id = credentials::Identity {
            cert: cert.cert.pem(),
            key: cert.signing_key.serialize_pem(),
            token: String::new(),
        };
        let listener = net::server("127.0.0.1:0".parse()?, &id)?;
        let addr = listener.endpoint.local_addr()?;
        let dialer = net::Dialer::with_protocol(&id.cert, net::Traffic::Stream, true)?;
        let client = async {
            let conn = dialer
                .dial(addr, "localhost", &net::Uplink::default())
                .await?;
            Ok::<_, anyhow::Error>(
                web_transport_quinn::Session::connect(
                    conn,
                    url::Url::parse("https://localhost/transport")?,
                )
                .await?,
            )
        };
        let server = async {
            let conn = listener.endpoint.accept().await.context("closed")?.await?;
            Ok::<_, anyhow::Error>(
                web_transport_quinn::Request::accept(conn)
                    .await?
                    .ok()
                    .await?,
            )
        };
        let (client, server) = timeout(Duration::from_secs(5), async {
            tokio::try_join!(client, server)
        })
        .await??;
        let s = Session::new([1; 16], false, None, path::Budget::new(None, vec![]));
        let mut pipe = outgoing(&s)?;
        let data: Vec<u8> = (0..repair::MIN + 3).map(|i| (i % 251) as u8).collect();
        let mut frame = vec![wire::PROTECTED];
        frame.put_u64(pipe.id);
        frame.put_u64(0);
        frame.put_u32(data.len() as u32);
        frame.extend_from_slice(&data);
        frame.extend_from_slice(&repair::parity(&data));
        let mut tx = client.open_uni().await?;
        tx.write_all(&frame).await?;
        tx.finish()?;
        timeout(Duration::from_secs(5), async {
            incoming(&s, None, Reader::Direct(server.accept_uni().await?), None).await?;
            assert_eq!(pipe.rx.recv().await.context("missing stripe")?.data, data);

            // Hold back some or all of the body. The client must consume
            // offsets relative to the complete WebTransport header and
            // still reject both an early FIN and a byte past the end.
            for (prefix, declared, gap) in [
                (0, data.len(), false),
                (211, data.len(), false),
                (211, data.len(), true),
                (211, data.len() + 1, false),
                (0, data.len() - 1, true),
            ] {
                let mut tx = client.open_uni().await?;
                let mut header = vec![wire::CHUNK];
                header.put_u64(pipe.id);
                header.put_u64(1);
                header.put_u32(declared as u32);
                header.extend_from_slice(&data[..prefix]);
                tx.write_all(&header).await?;
                let mut rx = Reader::Direct(server.accept_uni().await?);
                let start = rx.read_chunk(1, true).await?.context("missing kind")?;
                assert!(start.offset > 0);
                rx.read_exact(&mut [0; repair::HEADER - 1]).await?;
                let read = plain(rx, declared, Some(start.offset + repair::HEADER as u64));
                tokio::pin!(read);
                assert!(futures_util::poll!(&mut read).is_pending());
                if gap {
                    // Poll again without a new contiguous byte, as when
                    // later data arrives ahead of a missing packet.
                    assert!(futures_util::poll!(&mut read).is_pending());
                }
                tx.write_all(&data[prefix..]).await?;
                tx.finish()?;
                if declared == data.len() {
                    assert_eq!(read.await?, data);
                } else {
                    let error = read.await.unwrap_err();
                    assert_eq!(
                        error.to_string(),
                        if declared > data.len() {
                            "short stripe"
                        } else {
                            "invalid stripe bounds"
                        }
                    );
                }
            }
            // A partial stream must yield to the next complete record, and
            // changing tasks after the first poll must not lose its wakeup.
            let path = Path::new(client, 0, "test".into(), 1, false, 256);
            s.attach(path)?;
            let credit = s.received.available_permits();
            let stripe = |seq| {
                let mut frame = vec![wire::CHUNK];
                frame.put_u64(pipe.id);
                frame.put_u64(seq);
                frame.put_u32(1);
                frame
            };
            // Withdrawing an unfinished copy releases storage without
            // delivering or acknowledging it. Other resets remain errors.
            for code in [repair::WITHDRAWN, 19] {
                let mut retired = server.open_uni().await?;
                retired.write_all(&stripe(1)).await?;
                while s.received.available_permits() == credit {
                    tokio::task::yield_now().await;
                }
                retired.reset(code)?;
                while s.received.available_permits() != credit {
                    tokio::task::yield_now().await;
                }
                assert!(pipe.rx.is_empty());
                assert_eq!(s.count.late_stripes.load(Relaxed), 1);
                assert_eq!(
                    s.count.rejected.load(Relaxed),
                    u64::from(code != repair::WITHDRAWN)
                );
            }
            let mut partial = server.open_uni().await?;
            partial.write_all(&stripe(1)).await?;
            while s.received.available_permits() == credit {
                tokio::task::yield_now().await;
            }
            let mut complete = server.open_uni().await?;
            let mut frame = stripe(2);
            frame.push(42);
            complete.write_all(&frame).await?;
            complete.finish()?;
            let ready = pipe.rx.recv().await.context("blocked by earlier stream")?;
            assert_eq!((ready.sequence, &ready.data[..]), (2, &[42][..]));
            partial.write_all(&[7]).await?;
            partial.finish()?;
            let resumed = pipe
                .rx
                .recv()
                .await
                .context("partial stream lost its wakeup")?;
            assert_eq!((resumed.sequence, &resumed.data[..]), (1, &[7][..]));
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        s.stop.cancel();
        Ok(())
    }
    #[test]
    fn narrow_game_uploads_share_one_extra_window() {
        let pool = Arc::new(Semaphore::new(bulk_limit(true)));
        let first = game_loan(&pool, GAME_BLOCK as u32, own_limit(true)).unwrap();
        let second = game_loan(&pool, GAME_BLOCK as u32, own_limit(true)).unwrap();
        assert_eq!(first.num_permits(), GAME_BLOCK);
        assert!(game_loan(&pool, 1, own_limit(true)).is_none());
        drop(first);
        assert!(game_loan(&pool, GAME_BLOCK as u32, own_limit(true)).is_some());
        drop(second);
        assert_eq!(pool.available_permits(), bulk_limit(true));
    }

    #[tokio::test]
    async fn every_open_flow_has_credit_when_the_shared_pool_is_exhausted() -> Result<()> {
        for game in [false, true] {
            let session = Session::new([1; 16], game, None, path::Budget::new(None, vec![]));
            let max = own_limit(game);
            let bulk = session
                .bulk
                .clone()
                .try_acquire_many_owned(bulk_limit(game) as u32)?;
            let mut held = Vec::new();
            for _ in 0..MAX_FLOWS {
                let pipe = outgoing(&session)?;
                let credit = pipe
                    .flow
                    .credit(&session, max)
                    .now_or_never()
                    .expect("own window")?;
                held.push((pipe, credit));
            }
            assert!(outgoing(&session).is_err());
            assert_eq!(
                session.status()["stream_bytes_in_flight"],
                max * MAX_FLOWS + bulk.num_permits()
            );
            let (pipe, first) = held.pop().unwrap();
            let next = pipe.flow.credit(&session, max);
            tokio::pin!(next);
            assert!(futures_util::poll!(&mut next).is_pending());
            drop(first);
            let restored = next.now_or_never().expect("woken by own delivery")?;
            assert_eq!(restored.num_permits(), max);
            session.stop.cancel();
        }
        Ok(())
    }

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
