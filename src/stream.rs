//! Each data stripe travels on an independent one-way QUIC stream.
//! Return traffic describes the receiving flow, independently of the data path.
//! One ordered delivery cursor and reserved ranges cover all live paths.
mod control;
use control::Control;
mod feedback;
pub(crate) use feedback::Publisher;
mod repair;
mod sender;

use crate::*;
use crate::{
    path::{Flight, Path},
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
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch},
    time::sleep,
};
use tokio_util::sync::CancellationToken;

const MAX_STRIPES: usize = 512;
pub const MAX_FLOWS: usize = 512;
const GAME_BLOCK: usize = 4096;
const SELECTIVE: usize = 384;
const FIN: u64 = 1 << 63;
const OPEN_TIMEOUT: Duration = Duration::from_secs(12);
const OPEN_WINDOW: u64 = 4096;
const IO_TIMEOUT: Duration = Duration::from_secs(45);

// Every admitted socket can make at least one full write, even when all
// other applications have stopped reading. Only bulk traffic can borrow.
const fn own_limit(game: bool) -> usize {
    if game { 2 * GAME_BLOCK } else { BLOCK }
}
pub const fn bulk_limit(game: bool) -> usize {
    if game {
        0
    } else {
        (64 << 20) - MAX_FLOWS * BLOCK
    }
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
            return Ok(self.own.clone().acquire_many_owned(n).await?);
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
// normal sequence-addressed stripes concurrently. This also covers small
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
    let _credit = pipe.flow.credit(s, first.len()).await?;
    connect(s, pipe.id, target, first).await?;
    Ok(pipe)
}

// For real-time exchanges a failed first transmission costs at least one
// extra round trip. Share the same admission ID and block sequence on both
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
    let service = serde_json::to_vec(&target)?;
    let mut request = BytesMut::with_capacity(11 + service.len() + first.len());
    request.put_u8(wire::OPEN);
    request.put_u64(id);
    request.put_u16(service.len() as u16);
    request.extend_from_slice(&service);
    request.extend_from_slice(first);
    let open = Control::Open {
        frame: request.freeze(),
        payload: first.len(),
    };
    timeout(OPEN_TIMEOUT, open.send(s)).await?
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

pub async fn incoming(
    s: &Arc<Session>,
    tx: Option<SendStream>,
    mut rx: RecvStream,
    protection: &path::protection::Protection,
) -> Result<()> {
    let mut kind = [0; 1];
    let index = rx.id().index();
    // Prefer the native stream. The one-byte read either completes
    // or consumes nothing when a later header reaches us first.
    let copied = timeout(IO_TIMEOUT, async {
        tokio::select! {
            biased;
            done=rx.read_exact(&mut kind)=>done.map(|_|None),
            copy=protection.wait(index), if tx.is_none() && !s.game && !s.budget.limited=>{
                kind[0]=wire::PATH_REPAIR;
                Ok(Some(copy))
            }
        }
    })
    .await??;
    match kind[0] {
        wire::PROGRESS => {
            ensure!(tx.is_none(), "progress on control stream");
            feedback::receive(s, rx).await
        }
        wire::OPEN => {
            let tx = tx.context("open needs a reply")?;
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
        wire::CHUNK | wire::TAIL_REPAIR | wire::PATH_REPAIR => {
            ensure!(tx.is_none(), "data on control stream");
            let mut header = path::protection::Header::default();
            if let Some(copy) = copied {
                header = copy;
            } else {
                timeout(IO_TIMEOUT, rx.read_exact(&mut header)).await??;
                if kind[0] == wire::PATH_REPAIR {
                    let mut prior = [0; path::protection::PRIOR];
                    timeout(IO_TIMEOUT, rx.read_exact(&mut prior)).await??;
                    protection.publish(index, prior);
                }
            }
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
            let storage = s
                .received
                .clone()
                .try_acquire_many_owned(len as u32)
                .context("receive memory limit")?;
            // A different copy can deliver while this stream is missing
            // its last packets. A committed FIN closes only this direction.
            let body = async {
                if kind[0] == wire::CHUNK {
                    plain(rx, len).await
                } else {
                    ensure!(!s.game, "unexpected protected stripe");
                    protected(s, rx, repair::Layout::decode(kind[0], len)?, copied).await
                }
            };
            let data = tokio::select! {
                _=flow.tx.closed()=>return Ok(()),
                read=timeout(IO_TIMEOUT,body)=>read??,
            };
            let done = flow.consumed.load(Relaxed);
            if done & FIN != 0 {
                return Ok(());
            }
            ensure!(
                sequence.saturating_sub(done) < MAX_STRIPES as u64,
                "receive window exceeded"
            );
            flow.tx
                .try_send(Stripe {
                    _storage: storage,
                    sequence,
                    data,
                    retained: None,
                })
                .map_err(|_| anyhow::anyhow!("flow queue full"))?;
            Ok(())
        }
        wire::RESET => {
            let tx = tx.context("reset needs a reply")?;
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

async fn plain(mut rx: RecvStream, len: usize) -> Result<Bytes> {
    let mut data = vec![0; len];
    rx.read_exact(&mut data).await?;
    ensure!(rx.read_chunk(1, true).await?.is_none(), "oversized stripe");
    Ok(data.into())
}

async fn protected(
    s: &Session,
    mut rx: RecvStream,
    layout: repair::Layout,
    copied: Option<path::protection::Header>,
) -> Result<Bytes> {
    let len = layout.len;
    // The original always has its own storage. Borrow only unused
    // selective-receipt space for decoding, and never wait for it:
    // an ordinary QUIC read can still fill the oldest missing range.
    let Ok(_scratch) = s
        .reorder
        .clone()
        .try_acquire_many_owned(layout.scratch() as u32)
    else {
        if let Some(expected) = copied {
            let mut prefix = [0; repair::HEADER + path::protection::PRIOR];
            rx.read_exact(&mut prefix).await?;
            ensure!(
                prefix[0] == wire::PATH_REPAIR && prefix[1..repair::HEADER] == expected,
                "different protection header"
            );
        }
        let mut data = vec![0; len];
        rx.read_exact(&mut data).await?;
        let _ = rx.stop(repair::COMPLETE.into());
        return Ok(data.into());
    };
    let mut stripe = repair::Stripe::new(layout);
    while let Some(chunk) = rx.read_chunk(BLOCK, false).await? {
        if stripe.receive(
            usize::try_from(chunk.offset)?,
            &chunk.bytes,
            copied.as_ref(),
        )? {
            let (data, repaired) = stripe.recover()?;
            s.count.repaired_stream_bytes.fetch_add(repaired, Relaxed);
            let _ = rx.stop(repair::COMPLETE.into());
            return Ok(data);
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
                sender::send(&self.session, self.id, &self.flow, reader),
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
