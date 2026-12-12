//! TCP adapters for reliable streams: client listeners and server targets.
//!
//! A fixed stream goes to the server's configured TCP target. An addressed
//! stream comes from a local proxy entrance and names its own destination
//! (see `proxy`). The mux also owns SOCKS5 UDP associations (see `associate`),
//! whose datagrams bypass the stream layer.
//!
//! Each accepted connection is one stream with its own windows and
//! retransmission state, so a stalled transfer never blocks another
//! connection. Stream records share the session's sender queue, paths, pacing
//! and FEC with UDP records. Local backpressure keeps only a short backlog,
//! sized from the measured admission rate, waiting for Quinn admission.
use super::{
    Policy, QueuedRecord, Scope, associate, enqueue_record,
    outbound::Gauge,
    proxy::{self, Destination},
};
use crate::runtime::{
    buffers::{self, READ_CHUNK},
    stream::{self, Delivery, Frame},
    wire::Record,
};
use std::{
    collections::{HashMap, VecDeque},
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf},
    net::{
        TcpListener, TcpStream, UdpSocket,
        tcp::{OwnedReadHalf, OwnedWriteHalf},
    },
    sync::{Notify, Semaphore, mpsc, oneshot, watch},
    task::{AbortHandle, JoinSet},
    time::{sleep_until, timeout},
};
use tracing::{debug, info, warn};

#[path = "stream_budget.rs"]
mod stream_budget;
use super::native_return;
pub(crate) use stream_budget::Budget;
use stream_budget::{Credit, Lease, RangeSlot};

#[derive(Debug)]
pub(crate) struct OpenError(pub u8);
impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "stream destination refused ({})", self.0)
    }
}
impl std::error::Error for OpenError {}

struct Channel {
    commands: mpsc::Sender<Command>,
    wake: Arc<Notify>,
    closed: AtomicBool,
}
impl Channel {
    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.wake.notify_waiters();
        self.wake.notify_one();
    }
}
struct Cancel {
    cancelled: AtomicBool,
    wake: Arc<Notify>,
}
struct CancelGuard(Arc<Cancel>);
impl Drop for CancelGuard {
    fn drop(&mut self) {
        self.0.cancelled.store(true, Ordering::Release);
        self.0.wake.notify_one();
    }
}
pub(crate) enum LocalStream {
    Tcp(TcpStream),
    Memory(DuplexStream),
}
impl LocalStream {
    fn set_abort_linger(&self) {
        if let Self::Tcp(tcp) = self {
            let _ = socket2::SockRef::from(tcp).set_linger(Some(Duration::ZERO));
        }
    }
    fn split(self) -> (LocalRead, LocalWrite) {
        match self {
            Self::Tcp(tcp) => {
                let _ = socket2::SockRef::from(&tcp).set_linger(None);
                let _ = tcp.set_nodelay(true);
                let (read, write) = tcp.into_split();
                (LocalRead::Tcp(read), LocalWrite::Tcp(write))
            }
            Self::Memory(stream) => {
                let (read, write) = tokio::io::split(stream);
                (LocalRead::Memory(read), LocalWrite::Memory(write))
            }
        }
    }
}
enum LocalRead {
    Tcp(OwnedReadHalf),
    Memory(ReadHalf<DuplexStream>),
}
enum LocalWrite {
    Tcp(OwnedWriteHalf),
    Memory(WriteHalf<DuplexStream>),
}

enum Command {
    Open {
        target: Destination,
        ordered_udp: bool,
        early_reply: bool,
        initial: Vec<u8>,
        lease: Arc<Lease>,
        cancel: Arc<Cancel>,
        reply: oneshot::Sender<Result<(u32, SocketAddr), u8>>,
        done: oneshot::Sender<Result<(), String>>,
    },
    Attach(u32, LocalStream),
    Associate(TcpStream, u16),
}
struct ConnectorState {
    budget: Arc<Budget>,
    active: watch::Sender<Option<Arc<Channel>>>,
    ready: AtomicBool,
    rejected: std::sync::Mutex<Option<String>>,
    stopped: AtomicBool,
    stop: Notify,
}
/// A logical exit's current aggregate session. Existing flows retain their own generation.
#[derive(Clone)]
pub struct Connector(Arc<ConnectorState>);
impl Connector {
    pub(crate) fn new(budget: Arc<Budget>) -> Self {
        let (active, _) = watch::channel(None);
        Self(Arc::new(ConnectorState {
            budget,
            active,
            ready: AtomicBool::new(false),
            rejected: std::sync::Mutex::new(None),
            stopped: AtomicBool::new(false),
            stop: Notify::new(),
        }))
    }
    pub(crate) fn reset_ready(&self) {
        self.0.ready.store(false, Ordering::Release);
        *self.0.rejected.lock().expect("connector rejected") = None;
    }
    pub(crate) fn clear_rejected(&self) {
        *self.0.rejected.lock().expect("connector rejected") = None;
    }
    pub(crate) fn mark_rejected(&self, reason: String) {
        *self.0.rejected.lock().expect("connector rejected") = Some(reason);
        self.0.stop.notify_waiters();
    }
    pub(crate) fn mark_ready(&self) {
        *self.0.rejected.lock().expect("connector rejected") = None;
        if !self.0.ready.swap(true, Ordering::Release) {
            self.0.stop.notify_waiters();
        }
    }
    pub(crate) async fn wait_ready(&self) -> anyhow::Result<()> {
        loop {
            let notified = self.0.stop.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            anyhow::ensure!(!self.is_closed(), "aggregate proxy session unavailable");
            if self.0.ready.load(Ordering::Acquire) {
                return Ok(());
            }
            if let Some(reason) = self.0.rejected.lock().expect("connector rejected").clone() {
                anyhow::bail!("{reason}");
            }
            notified.await;
        }
    }
    pub(crate) fn is_closed(&self) -> bool {
        self.0.stopped.load(Ordering::Acquire)
    }
    pub(crate) async fn closed(&self) {
        loop {
            let notified = self.0.stop.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_closed() {
                return;
            }
            notified.await;
        }
    }
    pub(crate) fn close(&self) {
        self.0.stopped.store(true, Ordering::Release);
        if let Some(old) = self.0.active.send_replace(None) {
            old.close();
        }
        self.0.stop.notify_waiters();
    }
    fn register(&self) -> Registration {
        let (commands, receiver) = mpsc::channel(MAX_TCP_FLOWS * 2);
        let channel = Arc::new(Channel {
            commands,
            wake: Arc::new(Notify::new()),
            closed: AtomicBool::new(self.is_closed()),
        });
        self.publish_channel(&channel);
        Registration {
            connector: self.clone(),
            channel,
            commands: receiver,
        }
    }
    fn publish_channel(&self, channel: &Arc<Channel>) {
        if let Some(old) = self.0.active.send_replace(Some(channel.clone())) {
            old.close();
        }
        // close() may have run after the channel captured stopped=false but
        // before publication. Retire that channel as well as an older one.
        if self.is_closed() {
            channel.close();
            self.0.active.send_if_modified(|active| {
                if active
                    .as_ref()
                    .is_some_and(|current| Arc::ptr_eq(current, channel))
                {
                    *active = None;
                    true
                } else {
                    false
                }
            });
        }
    }
    async fn active_channel(
        &self,
        generation: &mut watch::Receiver<Option<Arc<Channel>>>,
    ) -> anyhow::Result<Arc<Channel>> {
        loop {
            anyhow::ensure!(!self.is_closed(), "aggregate connector closed");
            if let Some(channel) = generation.borrow_and_update().clone()
                && !channel.closed.load(Ordering::Acquire)
            {
                return Ok(channel);
            }
            generation.changed().await?;
        }
    }

    pub(crate) async fn associate(&self, tcp: TcpStream, port: u16) -> anyhow::Result<()> {
        let channel = self.active_channel(&mut self.0.active.subscribe()).await?;
        channel
            .commands
            .send(Command::Associate(tcp, port))
            .await
            .map_err(|_| anyhow::anyhow!("aggregate generation ended"))?;
        channel.wake.notify_one();
        Ok(())
    }

    pub(crate) async fn open(
        &self,
        target: Destination,
        early_reply: bool,
    ) -> anyhow::Result<Flow> {
        self.open_addressed(target, false, early_reply, Vec::new())
            .await
    }

    pub(crate) async fn open_ordered_udp(
        &self,
        target: Destination,
        initial: Vec<u8>,
    ) -> anyhow::Result<Flow> {
        self.open_addressed(target, true, true, initial).await
    }

    async fn open_addressed(
        &self,
        target: Destination,
        ordered_udp: bool,
        early_reply: bool,
        initial: Vec<u8>,
    ) -> anyhow::Result<Flow> {
        let mut generation = self.0.active.subscribe();
        let channel = self.active_channel(&mut generation).await?;
        let lease = tokio::select! {
            lease = self.0.budget.flow_for(ordered_udp) => lease,
            _ = generation.changed() => anyhow::bail!("aggregate generation changed during admission"),
        };
        anyhow::ensure!(
            !channel.closed.load(Ordering::Acquire),
            "aggregate generation closed"
        );
        let cancel = Arc::new(Cancel {
            cancelled: AtomicBool::new(false),
            wake: channel.wake.clone(),
        });
        let guard = CancelGuard(cancel.clone());
        let (reply, response) = oneshot::channel();
        let (done, completion) = oneshot::channel();
        channel
            .commands
            .send(Command::Open {
                target,
                ordered_udp,
                early_reply,
                initial,
                lease: lease.clone(),
                cancel,
                reply,
                done,
            })
            .await
            .map_err(|_| anyhow::anyhow!("aggregate generation ended"))?;
        let (id, bound) = response
            .await
            .map_err(|_| anyhow::anyhow!("aggregate open cancelled"))?
            .map_err(OpenError)?;
        Ok(Flow {
            channel,
            id,
            bound,
            completion: Some(completion),
            _cancel: guard,
            _lease: lease,
        })
    }
}
struct Registration {
    connector: Connector,
    channel: Arc<Channel>,
    commands: mpsc::Receiver<Command>,
}
impl Drop for Registration {
    fn drop(&mut self) {
        self.channel.close();
        self.connector.0.active.send_if_modified(|active| {
            if active
                .as_ref()
                .is_some_and(|active| Arc::ptr_eq(active, &self.channel))
            {
                *active = None;
                true
            } else {
                false
            }
        });
    }
}
pub(crate) struct Flow {
    channel: Arc<Channel>,
    id: u32,
    bound: SocketAddr,
    completion: Option<oneshot::Receiver<Result<(), String>>>,
    _cancel: CancelGuard,
    _lease: Arc<Lease>,
}
impl Flow {
    pub(crate) fn bound(&self) -> SocketAddr {
        self.bound
    }
    pub(crate) async fn run(self, tcp: TcpStream) -> anyhow::Result<()> {
        self.run_local(LocalStream::Tcp(tcp)).await
    }
    pub(crate) async fn run_memory(self, stream: DuplexStream) -> anyhow::Result<()> {
        self.run_local(LocalStream::Memory(stream)).await
    }
    async fn run_local(mut self, stream: LocalStream) -> anyhow::Result<()> {
        // Before Attach succeeds, any failure or cancelled channel send must
        // reset the accepted socket rather than imply a complete empty stream.
        stream.set_abort_linger();
        anyhow::ensure!(
            !self.channel.closed.load(Ordering::Acquire),
            "aggregate flow belongs to a retired generation"
        );
        self.channel
            .commands
            .send(Command::Attach(self.id, stream))
            .await
            .map_err(|_| anyhow::anyhow!("aggregate generation ended"))?;
        self.completion
            .take()
            .expect("flow completion")
            .await
            .map_err(|_| anyhow::anyhow!("aggregate flow ended"))?
            .map_err(anyhow::Error::msg)
    }
}

/// Host TCP admission limit. The proxy listener and retained-byte budgets
/// use the same count so concurrent CONNECTs do not hit a lower front-door cap.
pub(crate) const MAX_TCP_FLOWS: usize = 512;
/// Separate admission limit for ordered reliable UDP destinations so UDP fanout
/// cannot starve concurrent TCP streams.
pub(crate) const MAX_UDP_FLOWS: usize = 512;
const MAX_CONTROL: usize = 2 * (MAX_TCP_FLOWS + MAX_UDP_FLOWS);
/// Local read-ahead beyond the peer's window, so sending never waits on a read.
const READ_AHEAD: u64 = 256 * 1024;
const EARLY_OPEN_BYTES: u64 = 16 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const TOMBSTONE: Duration = Duration::from_secs(120);
const MAX_TOMBSTONES: usize = 4096;
/// Bounds for locally queued stream bytes. One flow may hold 64 records.
const MIN_QUEUED: usize = 8 * 1000;
const MAX_QUEUED: usize = 56 * 1000;
const DRAIN_SAMPLE: Duration = Duration::from_millis(10);
const DRAIN_WINDOW: Duration = Duration::from_secs(1);
const PUBLISH_EVERY: Duration = Duration::from_millis(500);
const RETRY_FULL: Duration = Duration::from_millis(1);
/// Stream identifiers with this bit carry a destination header.
const ADDRESSED: u32 = 1 << 28;
/// Stream identifiers with this bit carry an ordered reliable UDP destination
/// billed against `MAX_UDP_FLOWS` instead of `MAX_TCP_FLOWS`.
pub(super) const ORDERED_UDP_STREAM: u32 = 1 << 26;

pub(super) fn is_ordered_udp_data(flow: u32) -> bool {
    stream::stream_id(flow).is_some_and(|id| id & ORDERED_UDP_STREAM != 0)
        && !stream::is_ack_flow(flow)
}
/// Address header prefix for a reliable, length-prefixed UDP destination.
const ORDERED_UDP: u8 = 9;
/// Upper bound for the interactive bypass. Ordinary native TCP can
/// switch to bulk records sooner once its first segment is formed.
const INTERACTIVE_BYTES: u64 = 64 * 1024;
const SHARED_NATIVE_ACK_FLOWS: usize = 16;
/// Association datagrams waiting for the session queue; more are dropped.
const DATAGRAM_QUEUE: usize = 256;
const GAME_DATAGRAMS_PER_TURN: usize = 8;

/// Client listeners; the mux exists when either is configured and negotiated.
#[derive(Clone, Default)]
pub(super) struct Listeners {
    pub fixed: Option<Arc<TcpListener>>,
    pub proxy: Option<Arc<TcpListener>>,
}

/// Server destinations; the mux exists when either is configured and negotiated.
#[derive(Clone, Default)]
pub(super) struct Targets {
    pub fixed: Option<SocketAddr>,
    pub proxy: Option<proxy::Access>,
    /// Standalone UDP associations and explicitly negotiated mesh Game sessions.
    pub allow_associations: bool,
    pub proxy_gateway: Option<Arc<crate::runtime::proxy::Server>>,
}

pub(super) enum Io {
    #[cfg(test)]
    Read(u32, Vec<u8>),
    ReadBudgeted(u32, Vec<u8>, Credit),
    ReadEnd(u32),
    Written(u32, usize),
    Failed(u32),
    Connected(u32, TcpStream),
    /// Server: an addressed stream reached its destination.
    Reached(u32, TcpStream, SocketAddr),
    OrderedUdpReached(u32, crate::runtime::proxy::ordered_udp::Target),
    /// Server: an addressed stream's destination failed with this status.
    Refused(u32, u8),
    /// Client: a local proxy handshake completed.
    Proxied(TcpStream, proxy::Request),
    /// Client: a UDP association's relay is bound and answered.
    Associated(u32, Arc<UdpSocket>, associate::Peer),
    /// A datagram for the tunnel: from a SOCKS client, or a server reply.
    Datagram(u32, Vec<u8>),
    DatagramDropped,
    Unassociated(u32),
}

enum Association {
    /// Client: the relay task before its socket is reported.
    Starting(AbortHandle),
    Client {
        socket: Arc<UdpSocket>,
        peer: associate::Peer,
        task: AbortHandle,
    },
    Server {
        datagrams: mpsc::Sender<Vec<u8>>,
        last: Instant,
        task: AbortHandle,
    },
}
impl Association {
    fn task(&self) -> &AbortHandle {
        match self {
            Association::Starting(task)
            | Association::Client { task, .. }
            | Association::Server { task, .. } => task,
        }
    }
}

enum WriteOp {
    Data(Delivery),
    Finish,
}

pub(super) enum Wake {
    Io(Io),
    GameIo(associate::QueuedIo),
    Accept(io::Result<(TcpStream, SocketAddr)>),
    ProxyAccept(io::Result<(TcpStream, SocketAddr)>),
    Queue,
    Timer,
}

/// The session state a mux needs to enqueue records.
pub(super) struct Out<'a> {
    pub tx: &'a mpsc::Sender<QueuedRecord>,
    pub game_tx: Option<&'a mpsc::Sender<QueuedRecord>>,
    pub next_id: &'a mut u64,
    pub scope: &'a Scope,
    pub small_threshold: usize,
}
impl Out<'_> {
    fn datagram(&mut self, flow: u32, payload: Vec<u8>, limit: usize) -> bool {
        self.datagram_at(flow, payload, limit, Instant::now())
    }
    fn datagram_at(&mut self, flow: u32, payload: Vec<u8>, limit: usize, created: Instant) -> bool {
        if payload.len() <= crate::runtime::MAX_PAYLOAD {
            return self.enqueue_at(flow, payload, None, created);
        }
        let Ok(parts) = super::messages::split(flow, self.next_id, payload, limit) else {
            return false;
        };
        super::enqueue_message(
            self.game_tx.unwrap_or(self.tx),
            parts,
            created,
            self.scope,
            self.small_threshold,
        )
    }
    fn enqueue(
        &mut self,
        flow: u32,
        payload: impl Into<super::wire::SendPayload>,
        hold: Option<Arc<super::outbound::Hold>>,
    ) -> bool {
        self.enqueue_at(flow, payload, hold, Instant::now())
    }
    fn enqueue_at(
        &mut self,
        flow: u32,
        payload: impl Into<super::wire::SendPayload>,
        hold: Option<Arc<super::outbound::Hold>>,
        created: Instant,
    ) -> bool {
        let Some(id) = self.next_id.checked_add(1) else {
            return false;
        };
        *self.next_id = id;
        enqueue_record(
            if associate::is_flow(flow) {
                self.game_tx.unwrap_or(self.tx)
            } else {
                self.tx
            },
            Record {
                flow,
                id,
                payload: payload.into(),
            },
            created,
            self.scope,
            self.small_threshold,
            hold,
        )
    }
}

struct Stream {
    lease: Arc<Lease>,
    cancel: Option<Arc<Cancel>>,
    open_reply: Option<oneshot::Sender<Result<(u32, SocketAddr), u8>>>,
    completion: Option<oneshot::Sender<Result<(), String>>>,
    status_header: Vec<u8>,
    send: stream::Sender,
    recv: stream::Receiver,
    range_slots: Vec<RangeSlot>,
    delivery_blocked_since: Option<Instant>,
    reads: Option<Arc<Semaphore>>,
    granted: u64,
    writer: Option<mpsc::UnboundedSender<WriteOp>>,
    reset_writer: Option<Arc<Notify>>,
    undelivered: Vec<Vec<u8>>,
    write_finished: bool,
    tasks: Vec<AbortHandle>,
    /// Client: the server's status byte has not arrived yet.
    status_pending: bool,
    early_reply: bool,
    early_status_deadline: Option<Instant>,
    /// Server: destination header bytes received so far.
    header: Option<Vec<u8>>,
    /// Server: the destination failed; only the status and FIN remain to send.
    refused: bool,
}
impl Stream {
    fn new(open: bool, lease: Arc<Lease>) -> Self {
        Self {
            lease,
            cancel: None,
            open_reply: None,
            completion: None,
            status_header: Vec::new(),
            send: stream::Sender::new(open),
            recv: stream::Receiver::default(),
            range_slots: Vec::new(),
            delivery_blocked_since: None,
            reads: None,
            granted: 0,
            writer: None,
            reset_writer: None,
            undelivered: Vec::new(),
            write_finished: false,
            tasks: Vec::new(),
            status_pending: false,
            early_reply: false,
            early_status_deadline: None,
            header: None,
            refused: false,
        }
    }
    fn push(&mut self, data: &[u8]) -> bool {
        let Some(credit) = self.lease.tx.try_take(data.len(), true) else {
            return false;
        };
        self.send.push(data);
        self.lease.retain_tx(credit);
        true
    }
    fn complete(&mut self, result: Result<(), String>) {
        if let Some(reply) = self.open_reply.take() {
            let _ = reply.send(Err(proxy::GENERAL_FAILURE));
        }
        if let Some(done) = self.completion.take() {
            let _ = done.send(result);
        }
    }
    fn deliver(&mut self, data: Delivery) {
        if data.is_empty() || self.refused {
            return;
        }
        match &self.writer {
            Some(writer) => {
                let _ = writer.send(WriteOp::Data(data));
            }
            None => self.undelivered.push(data.into_vec()),
        }
    }
    fn finish_writes(&mut self) {
        if self.recv.fin_received()
            && !self.write_finished
            && let Some(writer) = &self.writer
        {
            let _ = writer.send(WriteOp::Finish);
            self.write_finished = true;
        }
    }
    /// Let the reader take bytes up to the peer window plus local read-ahead.
    fn grant_reads(&mut self) {
        let Some(reads) = &self.reads else { return };
        let mut target = self.send.limit() + READ_AHEAD;
        if self.early_status_deadline.is_some() {
            target = target.min(EARLY_OPEN_BYTES);
        }
        if target > self.granted {
            reads.add_permits((target - self.granted) as usize);
            self.granted = target;
        }
    }
    /// The writer task is not aborted: it must apply the RST itself.
    fn abort(&mut self) {
        self.writer = None;
        if let Some(reset) = self.reset_writer.take() {
            reset.notify_one();
        }
        for task in self.tasks.drain(..) {
            task.abort();
        }
    }
}

/// Windowed maximum of the measured local admission rate.
struct Drain {
    sampled_at: Instant,
    admitted: u64,
    window_start: Instant,
    rates: [f64; 2],
}
impl Drain {
    fn new(now: Instant) -> Self {
        Self {
            sampled_at: now,
            admitted: 0,
            window_start: now,
            rates: [0.0; 2],
        }
    }
    fn sample(&mut self, admitted: u64, now: Instant) {
        let elapsed = now.saturating_duration_since(self.sampled_at);
        if elapsed < DRAIN_SAMPLE {
            return;
        }
        let rate = (admitted - self.admitted) as f64 / elapsed.as_secs_f64();
        self.sampled_at = now;
        self.admitted = admitted;
        if now.saturating_duration_since(self.window_start) >= DRAIN_WINDOW {
            self.rates = [rate, self.rates[0]];
            self.window_start = now;
        } else {
            self.rates[0] = self.rates[0].max(rate);
        }
    }
    /// A local drop means the backlog outlived its admission lifetime.
    fn dropped(&mut self) {
        self.rates = [self.rates[0] / 2.0, 0.0];
    }
    fn limit(&self, lifetime: Duration) -> usize {
        let rate = self.rates[0].max(self.rates[1]);
        ((rate * lifetime.as_secs_f64() * 0.5) as usize).clamp(MIN_QUEUED, MAX_QUEUED)
    }
}

#[derive(PartialEq, Eq)]
enum Receive {
    Accepted,
    Duplicate,
    Deferred,
    Closed,
}

pub(super) struct Mux {
    budget: Arc<Budget>,
    registration: Option<Registration>,
    listeners: Listeners,
    targets: Targets,
    streams: HashMap<u32, Stream>,
    turns: VecDeque<u32>,
    /// Retired streams; a completed one keeps its final acknowledgment.
    closed: HashMap<u32, (Instant, Option<Vec<u8>>)>,
    closed_order: VecDeque<u32>,
    control: VecDeque<(u32, Vec<u8>)>,
    next_stream: u32,
    events_tx: mpsc::UnboundedSender<Io>,
    events: mpsc::UnboundedReceiver<Io>,
    game_events_tx: Option<mpsc::Sender<associate::QueuedIo>>,
    game_events: Option<mpsc::Receiver<associate::QueuedIo>>,
    tasks: JoinSet<()>,
    gauge: Arc<Gauge>,
    lifetime: Duration,
    drain: Drain,
    payload_limit: usize,
    native_return: bool,
    native_pending: VecDeque<native_return::Incoming>,
    blocked_until: Option<Instant>,
    accept_paused_until: Option<Instant>,
    stats: stream::Snapshot,
    closed_duplicates: u64,
    scope: Scope,
    published: Instant,
    reported: (u64, u64, u64, u64),
    associations: HashMap<u32, Association>,
    next_association: u32,
    datagrams: VecDeque<(u32, Vec<u8>, Option<Instant>)>,
    datagram_lifetime: Duration,
    max_message_bytes: usize,
    next_game_delay_log: Instant,
    next_paced_udp_check: Instant,
}

impl Mux {
    pub(super) fn accepts_late(&self, flow: u32) -> bool {
        stream::stream_id(flow).is_some_and(|id| self.streams.contains_key(&id))
    }
    fn new(listeners: Listeners, targets: Targets, policy: &Policy, scope: Scope) -> Self {
        let (events_tx, events) = mpsc::unbounded_channel();
        let (game_events_tx, game_events) = if policy.game_mode {
            let (tx, rx) = mpsc::channel(DATAGRAM_QUEUE / 2);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        let now = Instant::now();
        Self {
            budget: Arc::new(Budget::default()),
            registration: None,
            listeners,
            targets,
            streams: HashMap::new(),
            turns: VecDeque::new(),
            closed: HashMap::new(),
            closed_order: VecDeque::new(),
            control: VecDeque::new(),
            next_stream: 0,
            events_tx,
            events,
            game_events_tx,
            game_events,
            tasks: JoinSet::new(),
            gauge: Arc::new(Gauge::default()),
            lifetime: policy.admission_lifetime(),
            drain: Drain::new(now),
            payload_limit: crate::runtime::MAX_PAYLOAD,
            native_return: policy.native_return,
            native_pending: VecDeque::new(),
            blocked_until: None,
            accept_paused_until: None,
            stats: stream::Snapshot::default(),
            closed_duplicates: 0,
            scope,
            published: now,
            reported: (0, 0, 0, 0),
            associations: HashMap::new(),
            next_association: 0,
            datagrams: VecDeque::new(),
            datagram_lifetime: policy.datagram_lifetime(),
            max_message_bytes: policy.max_message_bytes,
            next_game_delay_log: now,
            next_paced_udp_check: now,
        }
    }
    /// Accepts local connections; the peer connects each stream onward.
    pub(super) fn client(
        listeners: Listeners,
        policy: &Policy,
        scope: Scope,
        connector: Option<Connector>,
    ) -> Option<Self> {
        (listeners.fixed.is_some() || listeners.proxy.is_some() || connector.is_some()).then(|| {
            let mut mux = Self::new(listeners, Targets::default(), policy, scope);
            if let Some(connector) = connector {
                mux.budget = connector.0.budget.clone();
                mux.registration = Some(connector.register());
            }
            mux
        })
    }
    /// Connects peer-opened streams of the kinds this session negotiated.
    pub(super) fn server(
        targets: Targets,
        policy: &Policy,
        scope: Scope,
        budget: Arc<Budget>,
    ) -> Option<Self> {
        let targets = Targets {
            fixed: targets.fixed.filter(|_| policy.streams),
            proxy: targets.proxy.filter(|_| policy.proxy),
            allow_associations: policy.proxy
                && (targets.allow_associations
                    || (policy.game_mode && targets.proxy_gateway.is_some())),
            proxy_gateway: targets.proxy_gateway.filter(|_| policy.proxy),
        };
        (targets.fixed.is_some() || targets.proxy.is_some()).then(|| {
            let mut mux = Self::new(Listeners::default(), targets, policy, scope);
            mux.budget = budget;
            mux
        })
    }

    fn deadline(&self, now: Instant) -> Instant {
        let mut at = self.published + PUBLISH_EVERY;
        for s in self.streams.values() {
            for deadline in [
                s.send.next_deadline(now),
                s.recv.next_deadline(),
                s.early_status_deadline,
            ]
            .into_iter()
            .flatten()
            {
                at = at.min(deadline);
            }
        }
        for deadline in [self.blocked_until, self.accept_paused_until]
            .into_iter()
            .flatten()
        {
            at = at.min(deadline);
        }
        at
    }

    /// Drain a bounded burst of realtime input first while guaranteeing a
    /// normal completion on every actor turn.
    pub(super) fn service_io(&mut self) {
        for _ in 0..GAME_DATAGRAMS_PER_TURN {
            let Some(event) = self.game_events.as_mut().and_then(|rx| rx.try_recv().ok()) else {
                break;
            };
            self.game_io(event);
        }
        self.service_commands();
        if let Ok(event) = self.events.try_recv() {
            self.io(event);
        }
    }

    fn game_io(&mut self, queued: associate::QueuedIo) {
        let now = Instant::now();
        let wait = now
            .saturating_duration_since(queued.created)
            .as_micros()
            .min(u128::from(u64::MAX)) as u64;
        let reserve = queued
            .enqueued
            .saturating_duration_since(queued.created)
            .as_micros()
            .min(u128::from(u64::MAX)) as u64;
        let dispatch = now
            .saturating_duration_since(queued.enqueued)
            .as_micros()
            .min(u128::from(u64::MAX)) as u64;
        self.stats.udp_io_events_prioritized += 1;
        self.stats.udp_io_wait_us_sum += wait;
        self.stats.udp_io_wait_us_max = self.stats.udp_io_wait_us_max.max(wait);
        self.stats.udp_io_reserve_us_max = self.stats.udp_io_reserve_us_max.max(reserve);
        self.stats.udp_io_dispatch_us_max = self.stats.udp_io_dispatch_us_max.max(dispatch);
        match queued.event {
            Io::Datagram(flow, payload) => {
                if wait >= 30_000 && now >= self.next_game_delay_log {
                    self.next_game_delay_log = now + Duration::from_millis(250);
                    tracing::warn!(
                        target: "braidpath::game_latency",
                        reserve_us = queued.enqueued.saturating_duration_since(queued.created).as_micros() as u64,
                        dispatch_us = now.saturating_duration_since(queued.enqueued).as_micros() as u64,
                        pending = self.game_events.as_ref().map_or(0, |rx| rx.len()),
                        "local Game datagram dispatch delayed"
                    );
                }
                self.queue_datagram_at(flow, payload, Some(queued.created));
            }
            event => self.io(event),
        }
    }

    fn association_events(&self) -> associate::Events {
        match &self.game_events_tx {
            Some(tx) => associate::Events::Game(tx.clone()),
            None => associate::Events::Normal(self.events_tx.clone()),
        }
    }

    pub(super) async fn wake(&mut self) -> Wake {
        let now = Instant::now();
        let deadline = tokio::time::Instant::from_std(self.deadline(now));
        let tcp_streams = self
            .streams
            .keys()
            .filter(|id| **id & ORDERED_UDP_STREAM == 0)
            .count();
        let accepting =
            tcp_streams < MAX_TCP_FLOWS && self.accept_paused_until.is_none_or(|at| now >= at);
        let fixed = self.listeners.fixed.clone().filter(|_| accepting);
        let proxy = self.listeners.proxy.clone().filter(|_| accepting);
        let registration = self.registration.as_ref().map(|r| r.channel.clone());
        let queue_waiting = !self.datagrams.is_empty()
            || !self.control.is_empty()
            || self
                .streams
                .values()
                .any(|s| s.send.has_transmit() || (s.early_reply && s.open_reply.is_some()));
        tokio::select! {
            biased;
            Some(event) = super::ingress::game_recv(&mut self.game_events) => Wake::GameIo(event),
            Some(event) = self.events.recv() => Wake::Io(event),
            _ = async { registration.as_ref().expect("registration").wake.notified().await }, if registration.is_some() => Wake::Queue,
            Some(command) = async { self.registration.as_mut().expect("registration").commands.recv().await }, if registration.is_some() => { self.command(command); Wake::Queue },
            _ = self.gauge.notify.notified(), if queue_waiting => Wake::Queue,
            accepted = async { fixed.as_ref().expect("listener").accept().await }, if fixed.is_some() => Wake::Accept(accepted),
            accepted = async { proxy.as_ref().expect("listener").accept().await }, if proxy.is_some() => Wake::ProxyAccept(accepted),
            _ = sleep_until(deadline) => Wake::Timer,
        }
    }

    fn window(&self) -> u64 {
        self.budget.receive_window()
    }

    fn attach(&mut self, id: u32, stream: LocalStream) {
        let Some(s) = self.streams.get_mut(&id) else {
            // The stream already reset: close TCP with RST, not FIN.
            stream.set_abort_linger();
            return;
        };
        let (read, write) = stream.split();
        let reads = Arc::new(Semaphore::new(0));
        let (writer, ops) = mpsc::unbounded_channel();
        let reset = Arc::new(Notify::new());
        s.tasks.push(self.tasks.spawn(read_loop(
            id,
            read,
            reads.clone(),
            self.events_tx.clone(),
            s.lease.clone(),
        )));
        // Detached so that dropping the mux still lets each writer send its RST.
        tokio::spawn(write_loop(
            id,
            write,
            ops,
            reset.clone(),
            self.events_tx.clone(),
            s.lease.clone(),
        ));
        s.reset_writer = Some(reset);
        for data in std::mem::take(&mut s.undelivered) {
            let _ = writer.send(WriteOp::Data(data.into()));
        }
        s.reads = Some(reads);
        s.writer = Some(writer);
        s.grant_reads();
        s.finish_writes();
    }

    fn open(&mut self, id: u32, open: bool) -> bool {
        let ordered_udp = id & ORDERED_UDP_STREAM != 0;
        let Some(lease) = self.budget.try_flow_for(ordered_udp) else {
            return false;
        };
        self.open_lease(id, open, lease);
        true
    }
    fn open_lease(&mut self, id: u32, open: bool, lease: Arc<Lease>) {
        let mut stream = Stream::new(open, lease);
        stream.send.ordered_udp_gap_repair =
            id & ORDERED_UDP_STREAM != 0 && self.native_return && self.game_events.is_none();
        self.streams.insert(id, stream);
        self.turns.push_back(id);
        self.stats.opened += 1;
    }
    fn service_commands(&mut self) {
        for _ in 0..MAX_TCP_FLOWS * 2 {
            let command = self
                .registration
                .as_mut()
                .and_then(|r| r.commands.try_recv().ok());
            let Some(command) = command else {
                break;
            };
            self.command(command);
        }
        let retired = self
            .registration
            .as_ref()
            .is_some_and(|r| r.channel.closed.load(Ordering::Acquire));
        let cancelled: Vec<_> = self
            .streams
            .iter()
            .filter(|(_, s)| {
                retired
                    || s.cancel
                        .as_ref()
                        .is_some_and(|c| c.cancelled.load(Ordering::Acquire))
            })
            .map(|(id, _)| *id)
            .collect();
        for id in cancelled {
            self.reset(id, "aggregate flow cancelled or generation retired");
        }
    }
    fn command(&mut self, command: Command) {
        match command {
            Command::Open {
                target,
                ordered_udp,
                early_reply,
                initial,
                lease,
                cancel,
                reply,
                done,
            } => {
                if cancel.cancelled.load(Ordering::Acquire)
                    || self
                        .registration
                        .as_ref()
                        .is_none_or(|r| r.channel.closed.load(Ordering::Acquire))
                {
                    return;
                }
                let Some(id) = self.next_id(true, ordered_udp) else {
                    let _ = reply.send(Err(proxy::GENERAL_FAILURE));
                    return;
                };
                self.open_lease(id, false, lease);
                let stream = self.streams.get_mut(&id).expect("new stream");
                stream.cancel = Some(cancel);
                stream.open_reply = Some(reply);
                stream.completion = Some(done);
                stream.status_pending = true;
                stream.early_reply = early_reply;
                let mut header = target.encode();
                if ordered_udp {
                    header.insert(0, ORDERED_UDP);
                }
                // Coalesce 0-RTT initial payload (e.g., first DNS/QUIC datagram)
                // into the opening flight when it fits inside EARLY_OPEN_BYTES.
                if !initial.is_empty() && initial.len() <= EARLY_OPEN_BYTES as usize {
                    header.extend_from_slice(&initial);
                    self.stats.bytes_from_application += initial.len() as u64;
                }
                if !stream.push(&header) {
                    self.reset(id, "destination header budget exhausted");
                }
            }
            Command::Associate(tcp, port) => {
                if self.game_events.is_some()
                    && self
                        .registration
                        .as_ref()
                        .is_some_and(|r| !r.channel.closed.load(Ordering::Acquire))
                {
                    self.associate(tcp, port);
                } else {
                    self.tasks
                        .spawn(refuse(tcp, proxy::Kind::Socks, proxy::GENERAL_FAILURE));
                }
            }
            Command::Attach(id, stream) => {
                let valid = self.streams.get(&id).is_some_and(|s| {
                    (!s.status_pending || s.early_status_deadline.is_some())
                        && s.cancel
                            .as_ref()
                            .is_none_or(|c| !c.cancelled.load(Ordering::Acquire))
                }) && self
                    .registration
                    .as_ref()
                    .is_some_and(|r| !r.channel.closed.load(Ordering::Acquire));
                if valid {
                    self.attach(id, stream);
                } else {
                    stream.set_abort_linger();
                }
            }
        }
    }

    fn close(&mut self, id: u32) -> Option<Stream> {
        let s = self.streams.remove(&id)?;
        self.native_pending
            .retain(|entry| entry.decoded.stream_id != id);
        self.turns.retain(|t| *t != id);
        self.closed_duplicates += s.recv.duplicates();
        let final_ack = s.recv.final_ack().map(|ack| Frame::Ack(ack).encode());
        self.remember_closed(id, Instant::now(), final_ack);
        Some(s)
    }

    /// Refused IDs and completed streams share the same finite replay history.
    fn remember_closed(&mut self, id: u32, now: Instant, final_ack: Option<Vec<u8>>) {
        if !self.closed.contains_key(&id) {
            while self.closed.len() >= MAX_TOMBSTONES || self.closed_order.len() >= MAX_TOMBSTONES {
                let oldest = self
                    .closed_order
                    .pop_front()
                    .expect("closed stream history");
                self.closed.remove(&oldest);
            }
            self.closed_order.push_back(id);
        }
        self.closed.insert(id, (now, final_ack));
    }

    /// Replay responses must remain bounded even while sender admission is full.
    /// Live receive ACKs use their own defer_ack state and are not evicted here.
    fn queue_control(&mut self, flow: u32, payload: Vec<u8>) {
        if self.control.len() >= MAX_CONTROL {
            if let Some((_, pending)) = self
                .control
                .iter_mut()
                .find(|(pending, _)| *pending == flow)
            {
                *pending = payload;
                return;
            }
            self.control.pop_front();
        }
        self.control.push_back((flow, payload));
    }

    fn reset(&mut self, id: u32, reason: &str) {
        if let Some(mut s) = self.close(id) {
            debug!(stream = id, reason, "stream reset");
            s.complete(Err(reason.to_owned()));
            s.abort();
            self.stats.reset_local += 1;
            // Two independent records; the peer also answers stale frames with RESET.
            for _ in 0..2 {
                self.queue_control(stream::data_flow(id), Frame::Reset.encode());
            }
        }
    }

    pub(super) fn handle(&mut self, wake: Wake) {
        self.service_commands();
        match wake {
            Wake::Io(event) => self.io(event),
            Wake::GameIo(event) => self.game_io(event),
            Wake::Accept(Ok((tcp, _))) => {
                if let Some(id) = self.next_id(false, false)
                    && self.open(id, true)
                {
                    self.attach(id, LocalStream::Tcp(tcp));
                }
            }
            Wake::ProxyAccept(Ok((mut tcp, _))) => {
                let events = self.events_tx.clone();
                self.tasks.spawn(async move {
                    if let Some(request) = proxy::handshake(&mut tcp).await {
                        let _ = events.send(Io::Proxied(tcp, request));
                    }
                });
            }
            Wake::Accept(Err(error)) | Wake::ProxyAccept(Err(error)) => {
                warn!(%error, "TCP accept failed");
                self.accept_paused_until = Some(Instant::now() + Duration::from_millis(100));
            }
            Wake::Queue | Wake::Timer => {}
        }
    }

    fn io(&mut self, event: Io) {
        match event {
            #[cfg(test)]
            Io::Read(id, data) => {
                if let Some(s) = self.streams.get_mut(&id) {
                    self.stats.bytes_from_application += data.len() as u64;
                    if !s.push(&data) {
                        self.reset(id, "TX budget exhausted");
                    }
                }
            }
            Io::ReadBudgeted(id, data, credit) => {
                if let Some(s) = self.streams.get_mut(&id) {
                    self.stats.bytes_from_application += data.len() as u64;
                    s.send.push_owned(data);
                    s.lease.retain_tx(credit);
                }
            }
            Io::ReadEnd(id) => {
                if let Some(s) = self.streams.get_mut(&id) {
                    s.send.finish();
                }
            }
            Io::Written(id, n) => {
                let window = self.window();
                if let Some(s) = self.streams.get_mut(&id) {
                    self.stats.bytes_to_application += n as u64;
                    s.recv.consumed(n as u64, window);
                    s.lease.release_rx(n);
                }
            }
            Io::Failed(id) => self.reset(id, "local socket failed"),
            Io::Connected(id, tcp) => self.attach(id, LocalStream::Tcp(tcp)),
            Io::Reached(id, tcp, bound) => self.reached(id, LocalStream::Tcp(tcp), bound),
            Io::OrderedUdpReached(id, target) => {
                if let Some(stream) = self.streams.get_mut(&id) {
                    let (memory, bound, relay) = target.into_relay();
                    stream.tasks.push(self.tasks.spawn(relay));
                    self.reached(id, LocalStream::Memory(memory), bound);
                }
            }
            Io::Refused(id, status) => {
                if let Some(s) = self.streams.get_mut(&id) {
                    debug!(stream = id, status, "proxy destination refused");
                    s.refused = true;
                    s.undelivered.clear();
                    let _ = s.push(&[status]);
                    s.send.finish();
                    self.stats.rejected += 1;
                }
            }
            Io::Proxied(tcp, request) if request.associate => {
                let port = match request.destination {
                    Destination::Ip(address) => address.port(),
                    Destination::Domain(_, port) => port,
                };
                self.associate(tcp, port);
            }
            Io::Associated(flow, socket, peer) => {
                if let Some(Association::Starting(task)) = self.associations.remove(&flow) {
                    self.associations
                        .insert(flow, Association::Client { socket, peer, task });
                }
            }
            Io::Datagram(flow, payload) => {
                if let Some(Association::Server { last, .. }) = self.associations.get_mut(&flow) {
                    *last = Instant::now();
                }
                self.queue_datagram(flow, payload);
            }
            Io::DatagramDropped => self.stats.udp_datagrams_dropped += 1,
            Io::Unassociated(flow) => {
                let client = matches!(
                    self.associations.remove(&flow),
                    Some(Association::Client { .. } | Association::Starting(_))
                );
                if client {
                    // Unreliable: two copies; the server also retires it when idle.
                    for _ in 0..2 {
                        self.queue_datagram(flow, Vec::new());
                    }
                }
            }
            Io::Proxied(tcp, request) => {
                let tcp_streams = self
                    .streams
                    .keys()
                    .filter(|id| **id & ORDERED_UDP_STREAM == 0)
                    .count();
                if tcp_streams >= MAX_TCP_FLOWS {
                    self.stats.rejected += 1;
                    self.tasks
                        .spawn(refuse(tcp, request.kind, proxy::GENERAL_FAILURE));
                    return;
                }
                let Some(id) = self.next_id(true, false) else {
                    self.tasks
                        .spawn(refuse(tcp, request.kind, proxy::GENERAL_FAILURE));
                    return;
                };
                if !self.open(id, false) {
                    self.tasks
                        .spawn(refuse(tcp, request.kind, proxy::GENERAL_FAILURE));
                    return;
                }
                let s = self.streams.get_mut(&id).expect("opened");
                if !s.push(&request.destination.encode()) || !s.push(&request.early) {
                    self.reset(id, "proxy header budget exhausted");
                    return;
                }
                self.stats.bytes_from_application += request.early.len() as u64;
                s.status_pending = true;
                // Reply at once, so application data follows the destination
                // header without waiting a tunnel round trip. A refused
                // destination later resets the local connection.
                let events = self.events_tx.clone();
                let owner = s.lease.clone();
                self.tasks.spawn(async move {
                    let _owner = owner;
                    let mut tcp = tcp;
                    // An abort before attach must not look like a clean end.
                    let _ = socket2::SockRef::from(&tcp).set_linger(Some(Duration::ZERO));
                    let _ = events.send(
                        match tcp.write_all(&proxy::reply(request.kind, proxy::OK)).await {
                            Ok(()) => Io::Connected(id, tcp),
                            Err(_) => Io::Failed(id),
                        },
                    );
                });
            }
        }
    }

    /// Client: start a UDP association for a SOCKS5 UDP ASSOCIATE request.
    fn associate(&mut self, tcp: TcpStream, port: u16) {
        if self.associations.len() >= associate::MAX_ASSOCIATIONS
            || self.next_association + 1 >= associate::FLAG
        {
            self.stats.rejected += 1;
            self.tasks
                .spawn(refuse(tcp, proxy::Kind::Socks, proxy::GENERAL_FAILURE));
            return;
        }
        self.next_association += 1;
        let flow = associate::FLAG | self.next_association;
        let events = self.association_events();
        let task = self.tasks.spawn(associate::client(
            flow,
            tcp,
            port,
            events,
            self.max_message_bytes,
        ));
        self.associations.insert(flow, Association::Starting(task));
        self.stats.udp_associations += 1;
    }

    fn queue_datagram(&mut self, flow: u32, payload: Vec<u8>) {
        self.queue_datagram_at(flow, payload, None);
    }
    fn queue_datagram_at(&mut self, flow: u32, payload: Vec<u8>, created: Option<Instant>) {
        let limit = if self.game_events.is_some() {
            DATAGRAM_QUEUE / 2
        } else {
            DATAGRAM_QUEUE
        };
        if payload.len() > self.max_message_bytes || self.datagrams.len() >= limit {
            self.stats.udp_datagrams_dropped += 1;
            return;
        }
        if created.is_some_and(|at| at.elapsed() >= self.datagram_lifetime) {
            self.stats.udp_datagrams_dropped += 1;
            self.stats.udp_datagrams_io_expired += 1;
            return;
        }
        self.datagrams.push_back((flow, payload, created));
    }

    /// An association record from the peer.
    fn datagram(&mut self, record: Record) {
        let flow = record.flow;
        if self.listeners.proxy.is_some() || self.registration.is_some() {
            // Client: a reply for the SOCKS client.
            if let Some(Association::Client { socket, peer, .. }) = self.associations.get(&flow)
                && !record.payload.is_empty()
                && let Some(peer) = *peer.lock().expect("association peer")
            {
                self.stats.udp_datagrams_from_tunnel += 1;
                if socket
                    .try_send_to(&associate::to_client(&record.payload), peer)
                    .is_err()
                {
                    self.stats.udp_datagrams_dropped += 1;
                }
            }
            return;
        }
        if !self.targets.allow_associations {
            self.stats.udp_datagrams_dropped += 1;
            return;
        }
        let Some(access) = self.targets.proxy else {
            return;
        };
        if record.payload.is_empty() {
            if let Some(association) = self.associations.remove(&flow) {
                association.task().abort();
            }
            return;
        }
        if !self.associations.contains_key(&flow) {
            if self.associations.len() >= associate::MAX_ASSOCIATIONS {
                self.stats.udp_datagrams_dropped += 1;
                return;
            }
            let gateway = self.targets.proxy_gateway.clone();
            let permit = if let Some(gateway) = &gateway {
                let Ok(permit) = gateway.reserve_udp_association() else {
                    self.stats.udp_datagrams_dropped += 1;
                    return;
                };
                Some(permit)
            } else {
                None
            };
            let (datagrams, receiver) = mpsc::channel(associate::CHANNEL);
            let events = self.association_events();
            let limit = self.max_message_bytes;
            let task = self.tasks.spawn(async move {
                let _permit = permit;
                associate::server(flow, access.allow_private, receiver, events, limit, gateway)
                    .await;
            });
            self.associations.insert(
                flow,
                Association::Server {
                    datagrams,
                    last: Instant::now(),
                    task,
                },
            );
            self.stats.udp_associations += 1;
        }
        if let Some(Association::Server {
            datagrams, last, ..
        }) = self.associations.get_mut(&flow)
        {
            *last = Instant::now();
            self.stats.udp_datagrams_from_tunnel += 1;
            if datagrams.try_send(record.payload).is_err() {
                self.stats.udp_datagrams_dropped += 1;
            }
        }
    }

    /// Client stream identifiers; addressed streams set `ADDRESSED` and ordered
    /// reliable UDP streams additionally set `ORDERED_UDP_STREAM`.
    fn next_id(&mut self, addressed: bool, ordered_udp: bool) -> Option<u32> {
        if self.next_stream + 1 >= ORDERED_UDP_STREAM {
            warn!("stream identifiers exhausted; refusing local connection");
            self.stats.rejected += 1;
            return None;
        }
        self.next_stream += 1;
        let mut id = self.next_stream;
        if addressed {
            id |= ADDRESSED;
        }
        if ordered_udp {
            id |= ORDERED_UDP_STREAM;
        }
        Some(id)
    }

    /// Open a peer-initiated stream if this session accepts its kind.
    fn accept_stream(&mut self, id: u32, now: Instant) -> bool {
        let addressed = id & ADDRESSED != 0;
        let ordered_udp = id & ORDERED_UDP_STREAM != 0;
        let accepted = if ordered_udp {
            addressed && self.targets.proxy.is_some()
        } else if addressed {
            self.targets.proxy.is_some()
        } else {
            self.targets.fixed.is_some()
        };
        if let Some((_, Some(ack))) = self.closed.get(&id) {
            // The peer missed the final acknowledgment of a completed stream.
            let ack = ack.clone();
            self.queue_control(stream::ack_flow(id), ack);
            self.stats.acks_sent += 1;
            return false;
        }
        if !accepted || self.closed.contains_key(&id) {
            // Stale, unnegotiated, or peer-opened toward a client.
            self.queue_control(stream::data_flow(id), Frame::Reset.encode());
            return false;
        }
        let kind_count = self
            .streams
            .keys()
            .filter(|existing| (**existing & ORDERED_UDP_STREAM != 0) == ordered_udp)
            .count();
        let kind_limit = if ordered_udp {
            MAX_UDP_FLOWS
        } else {
            MAX_TCP_FLOWS
        };
        if kind_count >= kind_limit {
            self.stats.rejected += 1;
            self.remember_closed(id, now, None);
            self.queue_control(stream::data_flow(id), Frame::Reset.encode());
            return false;
        }
        if !self.open(id, false) {
            self.queue_control(stream::data_flow(id), Frame::Reset.encode());
            return false;
        }
        let s = self.streams.get_mut(&id).expect("opened");
        match self.targets.fixed.filter(|_| !addressed) {
            Some(target) => {
                let events = self.events_tx.clone();
                let owner = s.lease.clone();
                s.tasks.push(self.tasks.spawn(async move {
                    let _owner = owner;
                    match timeout(CONNECT_TIMEOUT, TcpStream::connect(target)).await {
                        Ok(Ok(tcp)) => {
                            let _ = events.send(Io::Connected(id, tcp));
                        }
                        _ => {
                            let _ = events.send(Io::Failed(id));
                        }
                    }
                }));
            }
            None => s.header = Some(Vec::new()),
        }
        true
    }

    fn reached(&mut self, id: u32, stream: LocalStream, bound: SocketAddr) {
        if let Some(s) = self.streams.get_mut(&id) {
            let mut response = vec![proxy::OK];
            response.extend(Destination::Ip(bound).encode());
            if !s.push(&response) {
                self.reset(id, "status header budget exhausted");
                return;
            }
            self.attach(id, stream);
        }
    }

    /// Handle in-order bytes: destination headers and status bytes first.
    fn arrived(&mut self, id: u32, ready: Delivery) {
        let window = self.window();
        let allow_private = self.targets.proxy.is_some_and(|p| p.allow_private);
        let Some(s) = self.streams.get_mut(&id) else {
            return;
        };
        if s.header.is_none() && !s.status_pending {
            s.deliver(ready);
            s.finish_writes();
            return;
        }
        // A destination or status header may itself span a repaired hole.
        let mut ready = ready.into_vec();
        if let Some(header) = &mut s.header {
            header.append(&mut ready);
            let ordered = usize::from(header.first() == Some(&ORDERED_UDP));
            if !header.is_empty() && (ordered != 0) != (id & ORDERED_UDP_STREAM != 0) {
                return self.reset(id, "mismatched ordered UDP stream flag");
            }
            match Destination::decode(&header[ordered..]) {
                Ok(None) if s.recv.fin_received() => {
                    return self.reset(id, "incomplete destination");
                }
                Ok(None) => return,
                Err(()) => return self.reset(id, "malformed destination"),
                Ok(Some((destination, used))) => {
                    let used = used + ordered;
                    let mut header = s.header.take().expect("header");
                    ready = header.split_off(used);
                    s.recv.consumed(used as u64, window);
                    s.lease.release_rx(used);
                    let events = self.events_tx.clone();
                    let owner = s.lease.clone();
                    let gateway = self.targets.proxy_gateway.clone();
                    s.tasks.push(self.tasks.spawn(async move {
                        let _owner = owner;
                        let event = if ordered != 0 {
                            match crate::runtime::proxy::ordered_udp::connect(
                                destination,
                                allow_private,
                                gateway,
                            )
                            .await
                            {
                                Ok(target) => Io::OrderedUdpReached(id, target),
                                Err(status) => Io::Refused(id, status),
                            }
                        } else {
                            match proxy::connect(destination, allow_private).await {
                                Ok(tcp) => match tcp.local_addr() {
                                    Ok(bound) => Io::Reached(id, tcp, bound),
                                    Err(_) => Io::Failed(id),
                                },
                                Err(status) => Io::Refused(id, status),
                            }
                        };
                        let _ = events.send(event);
                    }));
                }
            }
        }
        if s.status_pending {
            s.status_header.append(&mut ready);
            let Some(&status) = s.status_header.first() else {
                if s.recv.fin_received() {
                    self.reset(id, "missing destination status");
                }
                return;
            };
            if status != proxy::OK {
                if let Some(reply) = s.open_reply.take() {
                    let _ = reply.send(Err(status));
                }
                self.reset(id, "proxy destination refused");
                return;
            }
            match Destination::decode(&s.status_header[1..]) {
                Ok(Some((Destination::Ip(bound), used))) => {
                    let used = used + 1;
                    ready = s.status_header.split_off(used);
                    s.status_header.clear();
                    s.status_pending = false;
                    s.early_status_deadline = None;
                    s.recv.consumed(used as u64, window);
                    s.lease.release_rx(used);
                    s.grant_reads();
                    if let Some(reply) = s.open_reply.take() {
                        let _ = reply.send(Ok((id, bound)));
                    }
                }
                Ok(None)
                    if !s.recv.fin_received() && s.status_header.len() <= proxy::MAX_HEADER + 1 =>
                {
                    return;
                }
                _ => {
                    self.reset(id, "malformed destination bound address");
                    return;
                }
            }
        }
        s.deliver(ready.into());
        s.finish_writes();
    }

    fn admissions(&mut self) {
        for sent in self.gauge.take_sent() {
            let (id, start, transmission) = sent.identity;
            if let Some(s) = self.streams.get_mut(&id) {
                if start == 0
                    && self.native_return
                    && self.game_events.is_none()
                    && id & ORDERED_UDP_STREAM == 0
                {
                    s.recv.request_opening_credit();
                }
                if let Some(reliable) = sent.reliable {
                    s.send.admitted_reliable_with_ect(
                        start,
                        transmission,
                        sent.path,
                        sent.rtt,
                        sent.expected_rtt,
                        sent.at,
                        reliable,
                    );
                } else {
                    s.send
                        .admitted(start, transmission, sent.path, sent.rtt, sent.at);
                }
                // A published session can still have no usable path. Reply only
                // after the first destination record was admitted by Quinn.
                if start == 0
                    && s.early_reply
                    && let Some(reply) = s.open_reply.take()
                {
                    s.early_status_deadline = Some(sent.at + proxy::CONNECT_TIMEOUT + sent.rtt * 2);
                    if reply.send(Ok((id, SocketAddr::from(([0; 4], 0))))).is_err() {
                        self.reset(id, "aggregate open abandoned");
                    }
                }
            }
        }
    }

    /// Apply one stream record. Call `flush` after a batch of records.
    pub(super) fn receive(&mut self, record: Record) {
        // Admission metadata must arrive before an ACK samples the segment.
        self.admissions();
        if associate::is_flow(record.flow) {
            return self.datagram(record);
        }
        let Some(id) = stream::stream_id(record.flow) else {
            return;
        };
        let Some(mut frame) = Frame::decode(&record.payload) else {
            self.reset(id, "malformed frame");
            return;
        };
        self.receive_frame(id, &mut frame, false);
    }

    pub(super) fn receive_native(&mut self, mut incoming: native_return::Incoming) {
        self.admissions();
        let size = match &incoming.decoded.frame {
            Frame::Data { data, .. } => data.len() as u64,
            _ => 0,
        };
        match self.receive_frame(
            incoming.decoded.stream_id,
            &mut incoming.decoded.frame,
            true,
        ) {
            Receive::Deferred => self.native_pending.push_back(incoming),
            Receive::Accepted => self.stats.native_return_accepted_bytes += size,
            Receive::Duplicate | Receive::Closed => {}
        }
    }

    fn retry_native(&mut self) {
        for _ in 0..self.native_pending.len() {
            let Some(incoming) = self.native_pending.pop_front() else {
                break;
            };
            self.receive_native(incoming);
        }
    }

    pub(super) fn native_credit_watch(&self) -> Arc<Notify> {
        self.budget.receive_credit()
    }

    pub(super) fn has_pending_native(&self) -> bool {
        !self.native_pending.is_empty()
    }

    fn receive_frame(&mut self, id: u32, frame: &mut Frame, native: bool) -> Receive {
        let now = Instant::now();
        match frame {
            Frame::Reset => {
                if let Some(mut s) = self.close(id) {
                    s.complete(Err("peer reset stream".to_owned()));
                    s.abort();
                    self.stats.reset_peer += 1;
                }
                Receive::Closed
            }
            Frame::Ack(ack) => {
                let Some(s) = self.streams.get_mut(&id) else {
                    return Receive::Closed;
                };
                self.stats.acks_received += 1;
                match s.send.on_ack(ack, now) {
                    Some((released, spurious)) => {
                        s.lease.release_tx(released as usize);
                        self.stats.spurious_retransmit_reports += u64::from(spurious);
                        s.grant_reads();
                        Receive::Accepted
                    }
                    None => {
                        self.reset(id, "invalid acknowledgment");
                        Receive::Closed
                    }
                }
            }
            Frame::Data { offset, fin, data } => {
                if !self.streams.contains_key(&id) && !self.accept_stream(id, now) {
                    return Receive::Closed;
                }
                let (offset, fin) = (*offset, *fin);
                // QUIC acknowledges native downloads. Coalesce regular progress
                // ACKs when their timers multiply across a busy download session.
                // Game keeps its existing ACK timing. Window updates, ACK
                // requests and FIN still bypass the delay.
                let shared = self.streams.len() >= 32
                    || (native
                        && self.game_events.is_none()
                        && self.streams.len() >= SHARED_NATIVE_ACK_FLOWS);
                let s = self.streams.get_mut(&id).expect("stream");
                s.recv
                    .set_bulk_ack_spacing(shared && s.recv.cumulative() >= INTERACTIVE_BYTES);
                let additional = s.recv.additional_bytes(offset, data.len());
                let range_slot = if s.recv.needs_range(offset, data.len()) {
                    match self.budget.range_slots.clone().try_acquire_owned() {
                        Ok(slot) => Some(slot),
                        Err(_) => return Receive::Deferred,
                    }
                } else {
                    None
                };
                let progress = offset <= s.recv.cumulative()
                    && offset + data.len() as u64 > s.recv.cumulative();
                let Some(credit) = s.lease.rx.try_take(additional, progress) else {
                    return Receive::Deferred;
                };
                let duplicate = additional == 0 && (!fin || s.recv.fin_received());
                match s.recv.on_data(offset, fin, std::mem::take(data), now) {
                    Ok(ready) => {
                        if let Some(slot) = range_slot {
                            s.range_slots.push(self.budget.retain_range(slot));
                        }
                        s.range_slots.truncate(s.recv.range_count());
                        if s.range_slots.capacity() > 256.max(s.range_slots.len().saturating_mul(4))
                        {
                            s.range_slots.shrink_to(s.range_slots.len().max(256));
                        }
                        if tracing::enabled!(tracing::Level::DEBUG) {
                            if !ready.is_empty()
                                && let Some(started) = s.delivery_blocked_since.take()
                                && now.saturating_duration_since(started)
                                    >= Duration::from_millis(20)
                            {
                                debug!(stream=id, blocked_ms=now.saturating_duration_since(started).as_secs_f64()*1000.0,
                                    released_bytes=ready.len(), receive=?s.recv.receive_diagnostics(),
                                    "stream receive hole released");
                            }
                            if s.recv.receive_diagnostics().2 > 0 {
                                s.delivery_blocked_since.get_or_insert(now);
                            }
                        }
                        s.lease.retain_rx(credit);
                        self.arrived(id, ready);
                        if duplicate {
                            Receive::Duplicate
                        } else {
                            Receive::Accepted
                        }
                    }
                    Err(violation) => {
                        self.reset(
                            id,
                            if violation == stream::Violation::FlowControl {
                                "flow-control violation"
                            } else {
                                "final-size violation"
                            },
                        );
                        Receive::Closed
                    }
                }
            }
        }
    }

    pub(super) fn expedite_paced_udp_heads(&mut self, paths: &super::Paths) {
        let now = Instant::now();
        if now < self.next_paced_udp_check {
            return;
        }
        self.next_paced_udp_check = now + Duration::from_millis(40);
        if !self.streams.values().any(|s| s.send.has_paced_udp_head()) {
            return;
        }
        let paths = paths.lock().expect("paths lock");
        if paths.len() < 2 {
            return;
        }
        let mut hints = [None; super::MAX_PATHS];
        for path in paths.iter() {
            let Some(writer) = path.native_writer(true) else {
                continue;
            };
            let owner = writer.recovery_owner();
            if !owner.load(Ordering::Acquire) || !path.open() {
                continue;
            }
            let backlog = path.conn.stream_send_backlog();
            let rtt = path.conn.rtt_hint().max(Duration::from_millis(20));
            let retransmit_wait = backlog
                .pacing_cap
                .filter(|_| backlog.reserved_retransmit >= 2 * native_return::PAYLOAD as u64)
                .map_or(Duration::ZERO, |cap| {
                    Duration::from_micros(
                        backlog.reserved_retransmit.saturating_mul(1_000_000) / cap.max(1),
                    )
                });
            let room = writer.tx.capacity();
            let copy_queue_wait = if room > 0
                && writer.loss_permille() < 120
                && !path.conn.probing_rtt_hint()
                && backlog.reserved_retransmit == 0
            {
                let staged =
                    (writer.tx.max_capacity() - room) as u64 * native_return::PAYLOAD as u64;
                let queued = backlog.unsent.saturating_add(staged);
                if queued == 0 {
                    Some(Duration::ZERO)
                } else {
                    let external_bps = backlog
                        .pacing_cap
                        .map_or(u64::MAX, |cap| cap.saturating_mul(8));
                    path.conn.pacing_rate_bps_hint().map(|bps| {
                        Duration::from_micros(
                            queued.saturating_mul(8_000_000) / bps.min(external_bps).max(1),
                        )
                    })
                }
            } else {
                None
            };
            hints[usize::from(path.id)] = Some(stream::PacedUdpPath {
                owner,
                rtt,
                min_rtt: path.conn.min_rtt_hint().max(Duration::from_millis(20)),
                capped_flight: backlog.pacing_cap.is_some() && backlog.in_flight > 0,
                retransmit_wait,
                copy_queue_wait,
            });
        }
        for s in self.streams.values_mut() {
            s.send.expedite_paced_udp_head(now, &hints);
        }
    }

    /// Run timers, retransmit, send acknowledgments and new data, retire streams.
    pub(super) fn flush(&mut self, out: &mut Out) {
        if self.game_events.is_some() {
            // Game datagrams have their own ingress queue. Submit them before
            // scanning TCP streams and generating their acknowledgments.
            self.flush_datagrams(out);
        }
        self.retry_native();
        self.service_commands();
        let now = Instant::now();
        self.admissions();
        for (id, start, transmission) in self.gauge.take_dropped() {
            if let Some(s) = self.streams.get_mut(&id)
                && s.send.locally_dropped(start, transmission)
            {
                self.stats.local_drop_retransmits += 1;
                self.drain.dropped();
            }
        }
        let mut failed = Vec::new();
        let mut done = Vec::new();
        for (id, s) in &mut self.streams {
            if s.send.on_timeout(now) {
                self.stats.probe_timeouts += 1;
            }
            if s.early_status_deadline.is_some_and(|at| now >= at) {
                failed.push((*id, "proxy destination status timed out"));
            } else if s.send.failed(now) {
                failed.push((*id, "peer stopped acknowledging"));
            } else if s.refused && s.send.finished() {
                failed.push((*id, "proxy destination refused"));
            } else if s.send.finished() && s.recv.finished() && s.write_finished {
                done.push(*id);
            }
        }
        for (id, reason) in failed {
            self.reset(id, reason);
        }
        let window = self.window();
        for id in done {
            // The peer's FIN may have arrived in this batch: acknowledge it
            // before the stream retires, or the peer retransmits it.
            if let Some(ack) = self
                .streams
                .get_mut(&id)
                .and_then(|s| s.recv.take_ack(now, window))
            {
                self.queue_control(stream::ack_flow(id), Frame::Ack(ack).encode());
                self.stats.acks_sent += 1;
            }
            // The writer finishes its own shutdown; the reader already ended.
            if let Some(mut stream) = self.close(id) {
                stream.complete(Ok(()));
                self.stats.completed += 1;
            }
        }
        // Live progress and window ACKs get the next available slot even if
        // a peer continuously replenishes rejected-ID replay responses.
        for (id, s) in &mut self.streams {
            if let Some(ack) = s.recv.take_ack(now, window) {
                if out.enqueue(stream::ack_flow(*id), Frame::Ack(ack).encode(), None) {
                    self.stats.acks_sent += 1;
                } else {
                    s.recv.defer_ack();
                }
            }
        }
        while let Some((flow, payload)) = self.control.pop_front() {
            if !out.enqueue(flow, payload.clone(), None) {
                self.control.push_front((flow, payload));
                break;
            }
        }
        if self.game_events.is_none() {
            self.flush_datagrams(out);
        }
        self.associations
            .retain(|_, association| match association {
                Association::Server { last, task, .. }
                    if now.saturating_duration_since(*last) >= associate::IDLE =>
                {
                    task.abort();
                    false
                }
                _ => true,
            });
        self.pump(out, now);
        // Finished tasks stay in the set until reaped.
        while self.tasks.try_join_next().is_some() {}
        self.closed
            .retain(|_, (at, _)| now.saturating_duration_since(*at) < TOMBSTONE);
        self.closed_order.retain(|id| self.closed.contains_key(id));
        if now.saturating_duration_since(self.published) >= PUBLISH_EVERY {
            self.publish(now);
        }
    }

    fn flush_datagrams(&mut self, out: &mut Out) {
        while let Some((flow, payload, created)) = self.datagrams.pop_front() {
            if created.is_some_and(|at| at.elapsed() >= self.datagram_lifetime) {
                self.stats.udp_datagrams_dropped += 1;
                self.stats.udp_datagrams_staging_expired += 1;
                continue;
            }
            let admitted = match created {
                Some(at) => out.datagram_at(flow, payload.clone(), self.max_message_bytes, at),
                None => out.datagram(flow, payload.clone(), self.max_message_bytes),
            };
            if !admitted {
                self.datagrams.push_front((flow, payload, created));
                break;
            }
            if !payload.is_empty() {
                self.stats.udp_datagrams_to_tunnel += 1;
            }
        }
    }

    pub(super) fn set_payload_limit(&mut self, limit: usize) {
        self.payload_limit = limit;
    }

    fn pump(&mut self, out: &mut Out, now: Instant) {
        if self.blocked_until.is_some_and(|at| now < at) {
            return;
        }
        self.blocked_until = None;
        self.drain.sample(self.gauge.admitted(), now);
        let limit = self.drain.limit(self.lifetime);
        self.gauge.set_low_water(limit / 2);
        let mut idle = 0;
        // A bulk-filled admission watermark (including one 32 KiB native record
        // overshoot) must not hide a short interactive request before it
        // reaches the sender's existing per-flow fair queue. Bulk keeps the
        // original limit and all wire budgets remain shared.
        let interactive_cap = (2 * self.payload_limit) as u64;
        let interactive_limit = limit
            + if self.native_return {
                native_return::PAYLOAD
            } else {
                0
            }
            + 2 * self.payload_limit;
        let ordinary_native = self.native_return && self.game_events.is_none();
        while self.gauge.queued() < interactive_limit && idle < self.turns.len() {
            let id = self.turns.pop_front().expect("turn");
            self.turns.push_back(id);
            let s = self.streams.get_mut(&id).expect("stream turn");
            let ordered_udp = ordinary_native && id & ORDERED_UDP_STREAM != 0;
            // Short repairs near the cumulative gap keep their lane across
            // local retries, without treating a local retry as path loss.
            let interactive_repair =
                ordered_udp && s.send.short_udp_repair_ready(now, super::MAX_PAYLOAD);
            let above_bulk_watermark = self.gauge.queued() >= limit
                && s.send.written() - s.send.retained_from() > interactive_cap;
            if above_bulk_watermark && !interactive_repair {
                idle += 1;
                continue;
            }
            let before_splits = s.send.pmtu_splits;
            let reliable_rescue = self.native_return && s.send.head_probe_is_reliable();
            let buffered = s.send.written() - s.send.retained_from();
            // Let the first DATAGRAM bypass a busy writer in either direction.
            // A paced upload can drain between reads. Once started, keep
            // full records on H3 even after a cumulative ACK clears the flight.
            let short = if ordinary_native && !ordered_udp {
                // After the initial interactive window, even a half record
                // would take many separate DATAGRAMs on a paced connection.
                let bulk = if s.send.written() > INTERACTIVE_BYTES {
                    stream::RELIABLE_SEGMENT / 2
                } else {
                    stream::RELIABLE_SEGMENT
                };
                buffered < bulk as u64
                    || (buffered <= INTERACTIVE_BYTES && !s.send.has_started_data())
            } else {
                buffered <= INTERACTIVE_BYTES
            };
            let interactive = !reliable_rescue && short;
            let transmit = if self.native_return && !interactive {
                s.send.poll_transmit_reliable(now, self.payload_limit)
            } else {
                // Short responses must fit the DATAGRAM lane: otherwise they
                // wait behind an already queued native bulk response body.
                let payload = if self.native_return {
                    self.payload_limit.min(super::MAX_PAYLOAD)
                } else {
                    self.payload_limit
                };
                s.send.poll_transmit_sized(now, payload)
            };
            let Some(t) = transmit else {
                idle += 1;
                continue;
            };
            self.stats.pmtu_splits += s.send.pmtu_splits - before_splits;
            let payload = t.payload;
            let data_len = (payload.len() - stream::DATA_HEADER) as u64;
            self.stats.max_data_segment_bytes = self.stats.max_data_segment_bytes.max(data_len);
            idle = 0;
            // A short DATAGRAM's first repair can escape the native writer's
            // in-order backlog, while only near-head repairs use the mux reserve.
            let interactive = interactive
                || interactive_repair
                || (ordered_udp && t.first_datagram_repair && payload.len() <= super::MAX_PAYLOAD);
            self.stats.local_small_retry_frames +=
                u64::from(t.local_retry && payload.len() <= super::LATENCY_RECORD_BYTES);
            let hold = (t.transmission > 0).then(|| {
                let (avoid, avoid_mask) = if interactive || t.head_copy {
                    (t.avoid_path, t.avoid_mask)
                } else {
                    (None, 0)
                };
                self.gauge.hold_with_avoid_mask(
                    id,
                    t.start,
                    t.transmission,
                    if ordered_udp {
                        t.network_attempt
                    } else {
                        t.transmission
                    },
                    payload.len(),
                    interactive,
                    t.local_retry,
                    avoid,
                    avoid_mask,
                )
            });
            if !out.enqueue(stream::data_flow(id), payload, hold) {
                // The unadmitted hold reports this transmission as dropped.
                self.blocked_until = Some(now + RETRY_FULL);
                break;
            }
            if above_bulk_watermark {
                tracing::debug!(target: "braidpath::ordered_udp_repair", flow = id,
                    local_retry = t.local_retry, "short UDP repair admitted above bulk watermark");
            }
            self.stats.segments_sent += 1;
            self.stats.tail_probes_queued += u64::from(t.tail_probe);
            self.stats.head_copies_queued += u64::from(t.head_copy);
            if t.retransmission {
                self.stats.retransmitted_segments += 1;
                self.stats.retransmitted_bytes += data_len;
            }
        }
    }

    /// Scalar counters only, on the existing slow status tick. Idle sessions
    /// stay silent, and a closed stream publishes its final byte counters.
    pub(super) fn report_progress(&mut self) {
        let current = (
            self.stats.bytes_from_application,
            self.stats.bytes_to_application,
            self.stats.retransmitted_bytes,
            self.stats.reset_local + self.stats.reset_peer,
        );
        if self.streams.is_empty() && current == self.reported {
            return;
        }
        self.reported = current;
        info!(
            session = %self.scope.session,
            direction = self.scope.direction,
            active = self.streams.len(),
            app_read_bytes = current.0,
            app_written_bytes = current.1,
            retransmitted_bytes = current.2,
            resets = current.3,
            pending_io = self.events.len(),
            queued_bytes = self.gauge.queued(),
            duplicate_bytes = self.stats.duplicate_bytes_received,
            "stream transfer progress"
        );
    }

    fn publish(&mut self, now: Instant) {
        self.published = now;
        self.stats.active = self.streams.len() as u64;
        self.stats.pending_io_events =
            (self.events.len() + self.game_events.as_ref().map_or(0, |rx| rx.len())) as u64;
        self.stats.local_sender_queued_bytes = self.gauge.queued() as u64;
        let mut gauges = [0u64; 5];
        for stream in self.streams.values() {
            let (retained, unsent, blocked) = stream.send.pending_data();
            gauges[0] += retained;
            gauges[1] += unsent;
            gauges[2] += u64::from(blocked);
            gauges[3] += stream.recv.buffered();
            gauges[4] += stream.recv.receive_diagnostics().2;
        }
        self.stats.send_retained_bytes = gauges[0];
        self.stats.send_unsent_bytes = gauges[1];
        self.stats.send_window_blocked_streams = gauges[2];
        self.stats.receive_buffered_bytes = gauges[3];
        self.stats.receive_out_of_order_bytes = gauges[4];
        self.stats.duplicate_bytes_received = self.closed_duplicates
            + self
                .streams
                .values()
                .map(|s| s.recv.duplicates())
                .sum::<u64>();
        let snapshot = self.stats.clone();
        self.scope.update(|d| {
            d.tcp_streams = Some(snapshot.clone());
            d.tcp_streams_sampled_at = Some(now);
            // Automatic FEC snapshots belong only to the session, not the
            // aggregate scope also visited by update(). Log that scope once.
            if tracing::enabled!(tracing::Level::DEBUG)
                && let Some(fec) = &d.automatic_fec
            {
                debug!(fec=?fec,
                    original_bytes=d.symbols.originals_quinn_admitted_bytes,
                    repair_bytes=d.symbols.repairs_quinn_admitted_bytes,
                    originals_expired=d.symbols.originals_expired_dropped,
                    originals_ingress_expired=d.symbols.originals_ingress_expired_dropped,
                    originals_queue_dropped=d.symbols.originals_queue_full_dropped,
                    "stream sender coding progress");
            }
        });
        if tracing::enabled!(tracing::Level::DEBUG) {
            debug!(stats=?self.stats, budget=?self.budget.pressure(), "stream mux progress");
            for (id, s) in &self.streams {
                debug!(
                    stream = id,
                    written = s.send.written(),
                    retained_from = s.send.retained_from(),
                    peer_limit = s.send.limit(),
                    send_finished = s.send.finished(),
                    receive_finished = s.recv.finished(),
                    writer_finished = s.write_finished,
                    pending_io = self.events.len(),
                    local_queued_bytes = self.gauge.queued(),
                    recovery = ?s.send.recovery_state(),
                    recovery_detail = ?s.send.recovery_diagnostics(now),
                    receive = ?s.recv.receive_diagnostics(),
                    next_deadline_ms = ?s.send.next_deadline(now).map(|at| at.saturating_duration_since(now).as_millis()),
                    "stream progress"
                );
            }
        }
    }

    pub(super) fn close_all(&mut self) {
        for (_, association) in self.associations.drain() {
            association.task().abort();
        }
        let ids: Vec<u32> = self.streams.keys().copied().collect();
        for id in ids {
            if let Some(mut s) = self.close(id) {
                s.complete(Err("aggregate session ended".to_owned()));
                s.abort();
                self.stats.reset_local += 1;
            }
        }
        self.registration.take();
        self.publish(Instant::now());
        self.tasks.abort_all();
        while self.events.try_recv().is_ok() {}
    }
}
impl Drop for Mux {
    fn drop(&mut self) {
        self.close_all();
    }
}

/// Answer a local proxy client that cannot be connected, then close.
async fn refuse(mut tcp: TcpStream, kind: proxy::Kind, status: u8) {
    if tcp.write_all(&proxy::reply(kind, status)).await.is_ok() {
        let _ = tcp.shutdown().await;
    }
}

async fn read_loop(
    id: u32,
    mut read: LocalRead,
    reads: Arc<Semaphore>,
    events: mpsc::UnboundedSender<Io>,
    lease: Arc<Lease>,
) {
    use bytes::BufMut;
    let mut buffer = Vec::new();
    loop {
        let Ok(first) = reads.acquire().await else {
            return;
        };
        first.forget();
        // Only this task takes permits, so the available count cannot shrink.
        let extra = reads.available_permits().min(READ_CHUNK - 1);
        if extra > 0 {
            reads
                .try_acquire_many(extra as u32)
                .expect("reader-owned permits")
                .forget();
        }
        let capacity = extra + 1;
        // Wait for socket readiness before reserving shared TX credit.
        // A memory stream must obtain its credit only after a successful read.
        let credit = if let LocalRead::Tcp(tcp) = &read {
            if tcp.readable().await.is_err() {
                let _ = events.send(Io::Failed(id));
                return;
            }
            Some(lease.tx.take(capacity).await)
        } else {
            None
        };
        if buffer.capacity() < capacity {
            buffer = buffers::take(capacity);
        }
        let mut dest = (&mut buffer).limit(capacity);
        let result = match &mut read {
            LocalRead::Tcp(tcp) => tcp.try_read_buf(&mut dest),
            LocalRead::Memory(stream) => stream.read_buf(&mut dest).await,
        };
        let n = match result {
            Ok(0) => {
                let _ = events.send(Io::ReadEnd(id));
                return;
            }
            Ok(n) => n,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                reads.add_permits(capacity);
                continue;
            }
            Err(_) => {
                let _ = events.send(Io::Failed(id));
                return;
            }
        };
        reads.add_permits(capacity - n);
        let credit = match credit {
            Some(mut reservation) => {
                reservation.truncate(n);
                reservation
            }
            None => lease.tx.take(n).await,
        };
        // Transfer the allocation for a full read. Small reads must not
        // hold an entire read buffer in the unbounded event channel.
        let data = if n == buffer.capacity() {
            std::mem::take(&mut buffer)
        } else {
            let data = buffer.clone();
            buffer.clear();
            data
        };
        if let Some(rate) = &lease.rate {
            rate.acquire(n).await;
        }
        if events.send(Io::ReadBudgeted(id, data, credit)).is_err() {
            return;
        }
    }
}

/// Ends with FIN only after an explicit finish; any other end is an RST, never
/// a FIN that could make a truncated stream look complete.
async fn write_loop(
    id: u32,
    mut write: LocalWrite,
    mut ops: mpsc::UnboundedReceiver<WriteOp>,
    reset: Arc<Notify>,
    events: mpsc::UnboundedSender<Io>,
    lease: Arc<Lease>,
) {
    let mut pending = None;
    let finished = loop {
        let op = tokio::select! {
            biased;
            _ = reset.notified() => break false,
            op = async { match pending.take() {
                Some(op) => Some(op),
                None => ops.recv().await,
            } } => op,
        };
        match op {
            Some(WriteOp::Data(mut data)) => {
                // Drain only bytes already ready, at most one write chunk.
                // Never wait for another frame or move bytes across FIN.
                while data.len() < READ_CHUNK {
                    match ops.try_recv() {
                        Ok(WriteOp::Data(next)) if next.len() <= READ_CHUNK - data.len() => {
                            data.append(next);
                        }
                        Ok(next) => {
                            pending = Some(next);
                            break;
                        }
                        Err(_) => break,
                    }
                }
                let started = tracing::enabled!(tracing::Level::DEBUG).then(Instant::now);
                let written = tokio::select! {
                    biased;
                    _ = reset.notified() => break false,
                    written = async {
                        match &mut write {
                            LocalWrite::Tcp(tcp) => {
                                write_payload(id, tcp, &data, &lease, &events).await
                            }
                            LocalWrite::Memory(stream) => {
                                write_payload(id, stream, &data, &lease, &events).await
                            }
                        }
                    } => written,
                };
                if written.is_err() {
                    let _ = events.send(Io::Failed(id));
                    break false;
                }
                if let Some(started) = started
                    && started.elapsed() >= Duration::from_millis(20)
                {
                    debug!(
                        stream = id,
                        blocked_ms = started.elapsed().as_secs_f64() * 1000.0,
                        bytes = data.len(),
                        rate_limited = lease.rate.is_some(),
                        "stream local write delayed"
                    );
                }
                data.recycle();
            }
            Some(WriteOp::Finish) => {
                let ok = match &mut write {
                    LocalWrite::Tcp(tcp) => tcp.shutdown().await.is_ok(),
                    LocalWrite::Memory(stream) => stream.shutdown().await.is_ok(),
                };
                break ok;
            }
            None => break false,
        }
    };
    if !finished && let LocalWrite::Tcp(tcp) = write {
        let _ = socket2::SockRef::from(tcp.as_ref()).set_linger(Some(Duration::ZERO));
        tcp.forget();
    }
}

async fn write_payload<W: tokio::io::AsyncWrite + Unpin>(
    id: u32,
    write: &mut W,
    data: &Delivery,
    lease: &Lease,
    events: &mpsc::UnboundedSender<Io>,
) -> io::Result<()> {
    // Both the host rate bucket and the receive-credit return cadence are
    // bounded by READ_CHUNK, including after a large reordering gap closes.
    let mut chunks = data.chunks();
    let mut rest = chunks.next().unwrap_or_default();
    while !rest.is_empty() {
        let mut slices = [io::IoSlice::new(&[]); 8];
        let mut bytes = 0;
        let mut count = 0;
        while !rest.is_empty() && bytes < READ_CHUNK && count < slices.len() {
            let (head, tail) = rest.split_at(rest.len().min(READ_CHUNK - bytes));
            slices[count] = io::IoSlice::new(head);
            count += 1;
            bytes += head.len();
            rest = if tail.is_empty() {
                chunks.next().unwrap_or_default()
            } else {
                tail
            };
        }
        if let Some(rate) = &lease.rate {
            rate.acquire(bytes).await;
        }
        let mut remaining = &mut slices[..count];
        while remaining.len() > 1 {
            let n = write.write_vectored(remaining).await?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            io::IoSlice::advance_slices(&mut remaining, n);
        }
        if let Some(last) = remaining.first() {
            write.write_all(last).await?;
        }
        events
            .send(Io::Written(id, bytes))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "stream mux ended"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn game_udp_io_bypasses_tcp_completions_and_keeps_tcp_progress() {
        let metrics = crate::runtime::stats::Metrics::new("client");
        let mut normal = Mux::new(
            Listeners::default(),
            Targets::default(),
            &proxy_policy(),
            metrics.scope("normal-io", crate::runtime::stats::FORWARD),
        );
        for _ in 0..128 {
            normal.events_tx.send(Io::Written(0, 0)).unwrap();
        }
        normal
            .events_tx
            .send(Io::Datagram(associate::FLAG | 1, vec![7; 128]))
            .unwrap();
        normal.service_io();
        assert!(
            normal.datagrams.is_empty(),
            "the ordinary FIFO retains its ordering"
        );

        let mut p = proxy_policy();
        p.game_mode = true;
        let mut game = Mux::new(
            Listeners::default(),
            Targets::default(),
            &p,
            metrics.scope("game-io", crate::runtime::stats::FORWARD),
        );
        for _ in 0..128 {
            game.events_tx.send(Io::Written(0, 0)).unwrap();
        }
        // This is ordering coverage; the separate expiry case owns the clock boundary.
        let created = Instant::now() + Duration::from_secs(30);
        for _ in 0..=GAME_DATAGRAMS_PER_TURN {
            game.game_events_tx
                .as_ref()
                .unwrap()
                .try_send(associate::QueuedIo {
                    event: Io::Datagram(associate::FLAG | 1, vec![7; 128]),
                    created,
                    enqueued: created,
                })
                .unwrap();
        }
        game.service_io();
        assert_eq!(
            game.datagrams.front(),
            Some(&(associate::FLAG | 1, vec![7; 128], Some(created)))
        );
        assert_eq!(
            game.events.len(),
            127,
            "a TCP completion also makes progress"
        );
        assert_eq!(game.datagrams.len(), GAME_DATAGRAMS_PER_TURN);
        assert_eq!(game.game_events.as_ref().unwrap().len(), 1);
        assert_eq!(
            game.stats.udp_io_events_prioritized,
            GAME_DATAGRAMS_PER_TURN as u64
        );
        assert_eq!(
            game.game_events_tx.as_ref().unwrap().max_capacity() + DATAGRAM_QUEUE / 2,
            DATAGRAM_QUEUE
        );
    }

    #[test]
    fn game_udp_expires_in_socket_io_and_staging_without_refreshing_its_clock() {
        let metrics = crate::runtime::stats::Metrics::new("client");
        let mut p = proxy_policy();
        p.game_mode = true;
        let scope = metrics.scope("game-staging-deadline", crate::runtime::stats::FORWARD);
        let mut game = Mux::new(Listeners::default(), Targets::default(), &p, scope.clone());
        let old = Instant::now() - Duration::from_millis(10);
        game.game_io(associate::QueuedIo {
            event: Io::Datagram(associate::FLAG | 1, vec![7; 128]),
            created: old,
            enqueued: old + Duration::from_millis(3),
        });
        assert!(game.datagrams.is_empty());
        assert_eq!(game.stats.udp_datagrams_dropped, 1);
        assert_eq!(game.stats.udp_datagrams_io_expired, 1);
        assert_eq!(game.stats.udp_datagrams_staging_expired, 0);
        assert_eq!(game.stats.udp_io_reserve_us_max, 3000);
        assert_eq!(
            game.stats.udp_io_dispatch_us_max,
            game.stats.udp_io_wait_us_max - 3000
        );
        game.game_io(associate::QueuedIo {
            event: Io::Datagram(associate::FLAG | 1, vec![7; 128]),
            created: old,
            enqueued: old + Duration::from_millis(2),
        });
        assert!(game.datagrams.is_empty());
        assert_eq!(game.stats.udp_datagrams_dropped, 2);
        assert_eq!(game.stats.udp_datagrams_io_expired, 2);
        assert_eq!(
            game.stats.udp_io_reserve_us_max, 3000,
            "retain the larger capacity wait"
        );
        assert_eq!(
            game.stats.udp_io_dispatch_us_max,
            game.stats.udp_io_wait_us_max - 2000
        );
        game.datagrams
            .push_back((associate::FLAG | 1, vec![7; 128], Some(old)));
        let super::super::ingress::Channels {
            tx,
            game_tx,
            mut game_rx,
            ..
        } = super::super::ingress::channels(true);
        let mut next_id = 0;
        game.flush(&mut Out {
            tx: &tx,
            game_tx: game_tx.as_ref(),
            next_id: &mut next_id,
            scope: &scope,
            small_threshold: 0,
        });
        assert!(game.datagrams.is_empty());
        assert_eq!(game.stats.udp_datagrams_dropped, 3);
        assert_eq!(game.stats.udp_datagrams_io_expired, 2);
        assert_eq!(game.stats.udp_datagrams_staging_expired, 1);
        assert!(game_rx.as_mut().unwrap().try_recv().is_err());
        assert_eq!(next_id, 0, "expired datagrams never obtain record IDs");

        // Size and capacity retain priority over expiry and count one drop each.
        game.queue_datagram_at(
            associate::FLAG | 1,
            vec![0; game.max_message_bytes + 1],
            Some(old),
        );
        assert_eq!(game.stats.udp_datagrams_dropped, 4);
        assert_eq!(game.stats.udp_datagrams_io_expired, 2);
        game.datagrams.resize_with(DATAGRAM_QUEUE / 2, || {
            (associate::FLAG | 1, Vec::new(), None)
        });
        game.queue_datagram_at(associate::FLAG | 1, vec![7; 128], Some(old));
        assert_eq!(game.stats.udp_datagrams_dropped, 5);
        assert_eq!(game.stats.udp_datagrams_io_expired, 2);
        assert_eq!(game.stats.udp_datagrams_staging_expired, 1);
        assert_eq!(game.datagrams.len(), DATAGRAM_QUEUE / 2);
    }

    #[test]
    fn game_udp_fragments_keep_the_socket_receive_timestamp() {
        let super::super::ingress::Channels {
            tx,
            game_tx,
            mut game_rx,
            ..
        } = super::super::ingress::channels(true);
        let metrics = crate::runtime::stats::Metrics::new("client");
        let scope = metrics.scope("game-fragment-clock", crate::runtime::stats::FORWARD);
        let mut next_id = 0;
        let created = Instant::now() - Duration::from_millis(2);
        let mut out = Out {
            tx: &tx,
            game_tx: game_tx.as_ref(),
            next_id: &mut next_id,
            scope: &scope,
            small_threshold: 0,
        };
        assert!(out.datagram_at(associate::FLAG | 1, vec![7; 1200], 4096, created));
        let rx = game_rx.as_mut().unwrap();
        assert_eq!(rx.len(), 2);
        for _ in 0..2 {
            assert_eq!(rx.try_recv().unwrap().created, created);
        }
    }

    #[test]
    fn game_udp_fragments_reserve_their_lane_atomically_behind_full_tcp() {
        let super::super::ingress::Channels {
            tx,
            mut rx,
            game_tx,
            mut game_rx,
        } = super::super::ingress::channels(true);
        let game = game_tx.as_ref().unwrap();
        let metrics = crate::runtime::stats::Metrics::new("client");
        let scope = metrics.scope("game-fragments", crate::runtime::stats::FORWARD);
        let mut next_id = 0;
        for _ in 0..tx.max_capacity() {
            let mut out = Out {
                tx: &tx,
                game_tx: Some(game),
                next_id: &mut next_id,
                scope: &scope,
                small_threshold: 0,
            };
            assert!(out.enqueue(stream::data_flow(1), vec![9; 1000], None));
        }
        let tcp_slots = rx.len();
        let before = next_id;
        let payload = vec![7; 1200];
        let mut out = Out {
            tx: &tx,
            game_tx: Some(game),
            next_id: &mut next_id,
            scope: &scope,
            small_threshold: 0,
        };
        assert!(out.datagram(associate::FLAG | 1, payload.clone(), 4096));
        assert_eq!(rx.len(), tcp_slots);
        let game_rx = game_rx.as_mut().unwrap();
        assert_eq!(game_rx.len(), 2);
        let mut assembly = super::super::messages::Reassembly::new(4096, Duration::from_secs(1));
        let first = game_rx.try_recv().unwrap().record.into_datagram();
        let second = game_rx.try_recv().unwrap().record.into_datagram();
        assert_eq!(first.id, before + 1);
        assert_eq!(second.id, before + 2);
        assert!(assembly.receive(first, Instant::now()).is_none());
        assert_eq!(
            assembly.receive(second, Instant::now()).unwrap().0.payload,
            payload
        );
        for _ in 0..game.max_capacity() - 1 {
            assert!(out.datagram(associate::FLAG | 1, vec![3; 128], 4096));
        }
        assert!(!out.datagram(associate::FLAG | 1, vec![7; 1200], 4096));
        assert_eq!(
            game_rx.len(),
            game.max_capacity() - 1,
            "no partial fragmented message leaks into the lane"
        );
        assert!(rx.try_recv().is_ok());
    }
    use crate::runtime::{MAX_PATHS, stats};

    #[tokio::test]
    async fn short_read_reuses_storage_without_exceeding_the_next_grant() {
        let budget = Arc::new(Budget::default());
        let lease = budget.try_flow().unwrap();
        let reads = Arc::new(Semaphore::new(READ_CHUNK));
        let (events, mut rx) = mpsc::unbounded_channel();
        let (mut peer, stream) = tokio::io::duplex(READ_CHUNK * 2);
        let (read, _write) = LocalStream::Memory(stream).split();
        let task = tokio::spawn(read_loop(7, read, reads.clone(), events, lease));
        timeout(Duration::from_secs(3), async {
            peer.write_all(&[1; 17]).await.unwrap();
            for (len, value) in [(17, 1), (READ_CHUNK - 17, 2), (17, 2)] {
                let Some(Io::ReadBudgeted(7, data, credit)) = rx.recv().await else {
                    panic!("expected local input");
                };
                assert_eq!(data, vec![value; len]);
                assert_eq!(credit.len(), len);
                if value == 1 {
                    assert!(data.capacity() < READ_CHUNK);
                    peer.write_all(&vec![2; READ_CHUNK]).await.unwrap();
                    peer.shutdown().await.unwrap();
                } else if len > 17 {
                    reads.add_permits(18);
                }
            }
            assert!(matches!(rx.recv().await, Some(Io::ReadEnd(7))));
            task.await.unwrap();
        })
        .await
        .unwrap();
        assert_eq!(budget.snapshot(), (0, 0));
    }

    #[tokio::test]
    async fn ready_write_batches_coalesce_without_delaying_or_crossing_fin() {
        for finish_before_tail in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (client, accepted) = tokio::join!(
                TcpStream::connect(listener.local_addr().unwrap()),
                listener.accept()
            );
            let mut peer = client.unwrap();
            let (_read, write) = accepted.unwrap().0.into_split();
            let budget = Arc::new(Budget::default());
            let lease = budget.try_flow().unwrap();
            let (ops, input) = mpsc::unbounded_channel();
            let (events, mut output) = mpsc::unbounded_channel();
            let expected = if finish_before_tail {
                vec![7; 512]
            } else {
                vec![7; READ_CHUNK]
            };
            let total = expected.len() + usize::from(finish_before_tail) * 512;
            lease.retain_rx(lease.rx.try_take(total, false).unwrap());
            if finish_before_tail {
                ops.send(WriteOp::Data(vec![7; 512].into())).unwrap();
                ops.send(WriteOp::Finish).unwrap();
                ops.send(WriteOp::Data(vec![9; 512].into())).unwrap();
            } else {
                for _ in 0..READ_CHUNK / 512 {
                    ops.send(WriteOp::Data(vec![7; 512].into())).unwrap();
                }
                ops.send(WriteOp::Finish).unwrap();
            }
            drop(ops);
            let task = tokio::spawn(write_loop(
                1,
                LocalWrite::Tcp(write),
                input,
                Arc::new(Notify::new()),
                events,
                lease.clone(),
            ));
            let mut received = Vec::new();
            timeout(Duration::from_secs(3), peer.read_to_end(&mut received))
                .await
                .unwrap()
                .unwrap();
            task.await.unwrap();
            assert_eq!(received, expected);
            let mut batches = 0;
            while let Ok(event) = output.try_recv() {
                let Io::Written(1, n) = event else {
                    panic!("unexpected write event")
                };
                lease.release_rx(n);
                batches += 1;
            }
            assert_eq!(
                batches, 1,
                "already queued small frames should make one bounded write batch"
            );
            assert_eq!(
                budget.snapshot().1,
                total - expected.len(),
                "only written bytes release credit"
            );
            drop(lease);
            assert_eq!(budget.snapshot(), (0, 0));
        }
    }

    fn proxy_policy() -> Policy {
        Policy {
            game_mode: false,
            native_return: false,
            max_message_bytes: 1000,
            streams: false,
            proxy: true,
            adaptive: false,
            capacity_probe_bps: 0,
            probe_guided_recovery: false,
            latency_target_ms: 20,
            group_rates: [10_000_000; MAX_PATHS],
            receiver_feedback: true,
            quality_schedule: false,
            fec: 0,
            fec_repairs: 1,
            small_fec_bytes: 0,
            mixed_fec: false,
            redundancy: 0,
            rate: 10_000_000,
            block_ms: 25,
            queue_ms: 100,
        }
    }

    #[tokio::test]
    async fn oversized_peer_window_resets_the_flow_without_overflowing_read_credit() {
        let policy = proxy_policy();
        let metrics = stats::Metrics::new("client");
        let mut mux = Mux::new(
            Listeners::default(),
            Targets::default(),
            &policy,
            metrics.scope("bad-window", stats::FORWARD),
        );
        assert!(mux.open(1, false));
        mux.streams.get_mut(&1).unwrap().reads = Some(Arc::new(Semaphore::new(0)));
        mux.receive(Record {
            flow: stream::ack_flow(1),
            id: 1,
            payload: Frame::Ack(stream::Ack {
                limit: u64::MAX,
                ..Default::default()
            })
            .encode(),
        });
        assert!(mux.streams.is_empty());
        assert_eq!(mux.stats.reset_local, 1);
        assert_eq!(mux.budget.snapshot(), (0, 0));
    }

    #[tokio::test]
    async fn a_failed_flow_attach_resets_the_accepted_socket() {
        for pre_closed in [true, false] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (client, peer) = tokio::join!(
                TcpStream::connect(listener.local_addr().unwrap()),
                listener.accept()
            );
            let tcp = client.unwrap();
            let (mut peer, _) = peer.unwrap();
            let (commands, receiver) = mpsc::channel(1);
            drop(receiver);
            let channel = Arc::new(Channel {
                commands,
                wake: Arc::new(Notify::new()),
                closed: AtomicBool::new(pre_closed),
            });
            let budget = Arc::new(Budget::default());
            let lease = budget.flow().await;
            let flow = Flow {
                channel: channel.clone(),
                id: 1,
                bound: "0.0.0.0:0".parse().unwrap(),
                completion: None,
                _cancel: CancelGuard(Arc::new(Cancel {
                    cancelled: AtomicBool::new(false),
                    wake: channel.wake.clone(),
                })),
                _lease: lease,
            };
            assert!(flow.run(tcp).await.is_err());
            let error = timeout(Duration::from_secs(1), peer.read(&mut [0; 1]))
                .await
                .unwrap()
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
            assert_eq!(budget.snapshot(), (0, 0));
        }
    }

    #[test]
    fn connector_registration_rechecks_a_close_between_creation_and_publication() {
        for close_before_publish in [true, false] {
            let connector = Connector::new(Arc::new(Budget::default()));
            // The channel captured stopped=false, before the competing close.
            let (commands, _receiver) = mpsc::channel(1);
            let channel = Arc::new(Channel {
                commands,
                wake: Arc::new(Notify::new()),
                closed: AtomicBool::new(false),
            });
            if close_before_publish {
                connector.close();
            }
            connector.publish_channel(&channel);
            if !close_before_publish {
                connector.close();
            }
            assert!(connector.is_closed());
            assert!(channel.closed.load(Ordering::Acquire));
            assert!(connector.0.active.borrow().is_none());
        }
    }

    #[tokio::test]
    async fn production_aggregate_rejects_legacy_udp_associations_before_socket_or_dns_work() {
        let policy = proxy_policy();
        let metrics = stats::Metrics::new("server");
        let budget = Arc::new(Budget::default());
        let mut mux = Mux::server(
            Targets {
                fixed: None,
                proxy: Some(proxy::Access {
                    allow_private: true,
                }),
                allow_associations: false,
                proxy_gateway: None,
            },
            &policy,
            metrics.scope("no-legacy-udp", stats::RETURN),
            budget.clone(),
        )
        .unwrap();
        let mut payload = Destination::Ip("127.0.0.1:9".parse().unwrap()).encode();
        payload.push(7);
        for id in 1..=128 {
            mux.receive(Record {
                flow: associate::FLAG | id,
                id: u64::from(id),
                payload: payload.clone(),
            });
        }
        assert!(mux.associations.is_empty());
        assert!(mux.tasks.is_empty());
        assert_eq!(mux.stats.udp_associations, 0);
        assert_eq!(mux.stats.udp_datagrams_dropped, 128);
        assert_eq!(budget.snapshot(), (0, 0));
    }

    #[tokio::test]
    async fn partial_vectored_writes_across_records_release_only_completed_chunks() {
        let budget = Arc::new(Budget::default());
        let lease = budget.try_flow().unwrap();
        let mut data = Delivery::default();
        for i in 0..7 {
            data.append(vec![i; 23_000].into());
        }
        let expected = data.chunks().flatten().copied().collect::<Vec<_>>();
        // The first write stops inside the second record. The credit
        // boundary splits the third one, independently of socket capacity.
        let (mut write, mut read) = tokio::io::duplex(30_001);
        let (events, mut rx) = mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            write_payload(9, &mut write, &data, &lease, &events)
                .await
                .unwrap();
        });
        let mut received = Vec::new();
        timeout(Duration::from_secs(3), read.read_to_end(&mut received))
            .await
            .unwrap()
            .unwrap();
        task.await.unwrap();
        assert_eq!(received, expected);
        for part in expected.chunks(READ_CHUNK) {
            assert!(matches!(rx.try_recv(), Ok(Io::Written(9, n)) if n == part.len()));
        }
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn reassembled_write_larger_than_rate_burst_makes_bounded_progress() {
        use tokio::io::AsyncReadExt;

        let budget = Budget::with_rate(Arc::new(crate::runtime::proxy::Rate::new(64_000)));
        let lease = budget.try_flow().unwrap();
        let size = READ_CHUNK * 3;
        let (mut writer, mut reader) = tokio::io::duplex(size);
        let (events, mut received) = mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            write_payload(1, &mut writer, &vec![7; size].into(), &lease, &events)
                .await
                .unwrap();
        });
        // The minimum burst grants two chunks. The reassembled block is larger
        // than that burst, so the third chunk must wait for newly earned credit.
        for _ in 0..2 {
            let event = timeout(Duration::from_secs(1), received.recv())
                .await
                .expect("initial bounded writes stalled")
                .unwrap();
            assert!(matches!(event, Io::Written(1, READ_CHUNK)));
        }
        assert!(!task.is_finished());
        assert!(received.try_recv().is_err());
        tokio::time::advance(Duration::from_secs(9)).await;
        timeout(Duration::from_secs(1), task)
            .await
            .expect("a block larger than the burst never completed")
            .unwrap();
        assert!(matches!(
            received.recv().await,
            Some(Io::Written(1, READ_CHUNK))
        ));
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes).await.unwrap();
        assert_eq!(bytes, vec![7; size]);
        assert_eq!(budget.snapshot(), (0, 0));
    }

    #[test]
    fn addressed_stream_ids_survive_data_and_ack_flow_tags() {
        for id in [1, ADDRESSED | 1, ADDRESSED | (associate::FLAG - 1)] {
            let data = stream::data_flow(id);
            let ack = stream::ack_flow(id);
            assert_eq!(stream::stream_id(data), Some(id));
            assert_eq!(stream::stream_id(ack), Some(id));
            assert_eq!(stream::stream_id(data).unwrap() & ADDRESSED, id & ADDRESSED);
            assert_eq!(stream::stream_id(ack).unwrap() & ADDRESSED, id & ADDRESSED);
            assert!(!stream::is_ack_flow(data));
            assert!(stream::is_ack_flow(ack));
            assert!(!associate::is_flow(data));
            assert!(!associate::is_flow(ack));
        }
    }

    fn budget_mux(budget: Arc<Budget>) -> Mux {
        let metrics = stats::Metrics::new("budget-test");
        let mut mux = Mux::new(
            Listeners::default(),
            Targets::default(),
            &test_policy(),
            metrics.scope("budget", stats::FORWARD),
        );
        mux.budget = budget;
        mux
    }
    fn test_policy() -> Policy {
        crate::runtime::mesh::tests::policy()
    }
    fn incoming(id: u32, frame: Frame) -> Record {
        Record {
            flow: stream::data_flow(id),
            id: 1,
            payload: frame.encode(),
        }
    }

    #[test]
    fn native_tcp_offers_budgeted_credit_once_when_the_open_is_admitted() {
        for (native, game, id, expect_offer) in [
            (true, false, 1, true),
            (true, false, ADDRESSED | 1, true),
            (true, false, ADDRESSED | ORDERED_UDP_STREAM | 1, false),
            (true, true, 1, false),
            (false, false, 1, false),
        ] {
            let mut policy = test_policy();
            policy.native_return = native;
            policy.game_mode = game;
            let mut mux = Mux::new(
                Listeners::default(),
                Targets::default(),
                &policy,
                stats::Metrics::new("open-credit").scope("test", stats::FORWARD),
            );
            assert!(mux.open(id, false));
            let now = Instant::now();
            let window = mux.window();
            for attempt in 1..=2 {
                let open = mux.gauge.hold(id, 0, attempt, 10, true, false);
                open.admitted(0, Duration::from_millis(100), now);
                mux.admissions();
                let ack = mux.streams.get_mut(&id).unwrap().recv.take_ack(now, window);
                if expect_offer && attempt == 1 {
                    let ack = ack.expect("opening credit");
                    assert_eq!((ack.cumulative, ack.limit), (0, window));
                    let mut peer = stream::Sender::new(false);
                    assert!(peer.on_ack(&ack, now).is_some());
                    assert_eq!(peer.limit(), window);
                } else {
                    assert!(ack.is_none());
                }
            }
        }
    }

    #[test]
    fn idle_connections_do_not_reduce_a_downloads_advertised_window() {
        let budget = Arc::new(Budget::default());
        let mut mux = budget_mux(budget.clone());
        for id in 1..=97 {
            assert!(mux.open(id, false));
        }
        for offset in 0..16 {
            mux.receive(incoming(
                1,
                Frame::Data {
                    offset,
                    fin: false,
                    data: vec![7],
                },
            ));
        }
        mux.io(Io::Written(1, 16));
        let (tx, mut rx) = mpsc::channel(8);
        let scope = mux.scope.clone();
        mux.flush(&mut Out {
            game_tx: None,
            tx: &tx,
            next_id: &mut 0,
            scope: &scope,
            small_threshold: 0,
        });
        let item = rx.try_recv().expect("download progress ACK");
        assert_eq!(item.record.flow, stream::ack_flow(1));
        let Some(Frame::Ack(ack)) = Frame::decode(&item.record.payload) else {
            panic!("expected ACK")
        };
        assert_eq!(
            ack.limit - ack.cumulative,
            stream::MAX_WINDOW,
            "96 idle sockets must not reduce the active download to a small flight"
        );
        drop(mux);
        assert_eq!(budget.snapshot(), (0, 0));
    }

    #[test]
    fn advertised_windows_share_the_host_budget_between_receiving_flows() {
        let budget = Arc::new(Budget::default());
        let mut mux = budget_mux(budget.clone());
        for id in 1..=99 {
            assert!(mux.open(id, false));
        }
        for id in 1..=3 {
            for offset in 0..16 {
                mux.receive(incoming(
                    id,
                    Frame::Data {
                        offset,
                        fin: false,
                        data: vec![7],
                    },
                ));
            }
        }
        let (tx, mut rx) = mpsc::channel(8);
        let scope = mux.scope.clone();
        mux.flush(&mut Out {
            game_tx: None,
            tx: &tx,
            next_id: &mut 0,
            scope: &scope,
            small_threshold: 0,
        });
        let mut limits = Vec::new();
        while let Ok(item) = rx.try_recv() {
            let Some(Frame::Ack(ack)) = Frame::decode(&item.record.payload) else {
                panic!("expected ACK")
            };
            limits.push(ack.limit);
        }
        assert_eq!(limits.len(), 3);
        assert!(
            limits.iter().all(|n| *n == (32 * 1024 * 1024) / 3),
            "{limits:?}"
        );
        let mut other_session = budget_mux(budget.clone());
        assert!(other_session.open(100, false));
        other_session.receive(incoming(
            100,
            Frame::Data {
                offset: 0,
                fin: false,
                data: vec![1],
            },
        ));
        assert_eq!(mux.window(), 8 * 1024 * 1024);
        assert_eq!(
            other_session.window(),
            mux.window(),
            "sessions share host receive credit"
        );
        drop(other_session);
        assert_eq!(mux.window(), (32 * 1024 * 1024) / 3);
        drop(mux);
        assert_eq!(budget.snapshot(), (0, 0));
    }

    #[test]
    fn late_record_delivery_requires_a_still_admitted_stream() {
        let budget = Arc::new(Budget::default());
        let mut mux = budget_mux(budget.clone());
        assert!(mux.open(1, false));
        let scope = mux.scope.clone();
        let mut decoder = crate::runtime::wire::Receiver::default();
        let advance = Record {
            flow: 0,
            id: 1_000_000,
            payload: vec![1],
        };
        decoder
            .receive(
                &crate::runtime::wire::plain(&advance).unwrap(),
                Instant::now(),
            )
            .unwrap();
        let packet = crate::runtime::wire::plain(&incoming(
            1,
            Frame::Data {
                offset: 0,
                fin: false,
                data: vec![7],
            },
        ))
        .unwrap();
        for _ in 0..2 {
            let records =
                super::super::receive_records(&mut decoder, &scope, 0, &packet, Some(&mux));
            assert_eq!(records.len(), 1);
            for record in records {
                mux.receive(record);
            }
        }
        assert_eq!(mux.streams[&1].recv.cumulative(), 1);
        assert_eq!(mux.streams[&1].recv.duplicates(), 1);
        assert_eq!(mux.streams[&1].undelivered.concat(), [7]);
        drop(mux.close(1).unwrap());
        assert!(
            super::super::receive_records(&mut decoder, &scope, 0, &packet, Some(&mux)).is_empty(),
            "a late opener must not recreate a completed or reset stream"
        );
        assert_eq!(decoder.late_stream_records, 2);
        assert_eq!(
            decoder.originals, 1,
            "late records are not counted as new unique records"
        );
        assert_eq!(budget.snapshot(), (0, 0));
    }

    #[test]
    fn range_metadata_remains_charged_after_unrelated_prefix_writes() {
        let mut budget = Budget::default();
        budget.range_slots = Arc::new(Semaphore::new(2));
        let budget = Arc::new(budget);
        let mut blocked = budget_mux(budget.clone());
        let mut other = budget_mux(budget.clone());
        assert!(blocked.open(1, false));
        assert!(other.open(2, false));
        for offset in [100, 200] {
            blocked.receive(incoming(
                1,
                Frame::Data {
                    offset,
                    fin: false,
                    data: vec![7],
                },
            ));
        }
        blocked.receive(incoming(
            1,
            Frame::Data {
                offset: 0,
                fin: false,
                data: vec![7; 10],
            },
        ));
        blocked.io(Io::Written(1, 10));
        // FIFO byte credits can now consist of one partial prefix credit,
        // but both out-of-order range nodes must still occupy host slots.
        assert_eq!(blocked.streams[&1].recv.receive_diagnostics().3, 2);
        other.receive(incoming(
            2,
            Frame::Data {
                offset: 300,
                fin: false,
                data: vec![8],
            },
        ));
        assert_eq!(other.streams[&2].recv.additional_bytes(300, 1), 1);
        assert!(other.streams.contains_key(&2));
        // Filling the head frees an actual range node without needing a new
        // slot, so another session can immediately accept its deferred data.
        blocked.receive(incoming(
            1,
            Frame::Data {
                offset: 10,
                fin: false,
                data: vec![7; 90],
            },
        ));
        assert_eq!(blocked.streams[&1].recv.cumulative(), 101);
        other.receive(incoming(
            2,
            Frame::Data {
                offset: 300,
                fin: false,
                data: vec![8],
            },
        ));
        assert_eq!(other.streams[&2].recv.additional_bytes(300, 1), 0);
        blocked.reset(1, "test cleanup");
        other.reset(2, "test cleanup");
        assert_eq!(budget.range_slots.available_permits(), 2);
        assert_eq!(budget.snapshot(), (0, 0));
    }

    async fn native_test_frame(
        id: u32,
        offset: u64,
        fin: bool,
        data: &[u8],
    ) -> super::super::native_return::Incoming {
        use super::super::native_return::{Decoder, Incoming};
        let payload = Frame::Data {
            offset,
            fin,
            data: data.to_vec(),
        }
        .encode();
        let mut wire = Vec::new();
        wire.extend((payload.len() as u32).to_be_bytes());
        wire.extend(stream::data_flow(id).to_be_bytes());
        wire.extend(0u64.to_be_bytes());
        wire.extend(payload);
        Incoming::new(
            Decoder::default()
                .next(&mut wire.as_slice())
                .unwrap()
                .unwrap(),
            Arc::new(Semaphore::new(1)),
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn parallel_native_download_coalesces_acks_and_preserves_requests_and_fin() {
        for (count, game) in [
            (1, false),
            (SHARED_NATIVE_ACK_FLOWS - 1, false),
            (SHARED_NATIVE_ACK_FLOWS, false),
            (SHARED_NATIVE_ACK_FLOWS, true),
        ] {
            let mut policy = test_policy();
            policy.game_mode = game;
            let mut mux = Mux::new(
                Listeners::default(),
                Targets::default(),
                &policy,
                stats::Metrics::new("ack-spacing").scope("ack-spacing", stats::FORWARD),
            );
            for id in 1..=count {
                assert!(mux.open(id as u32, false));
            }
            let chunk = vec![1; INTERACTIVE_BYTES as usize / 2];
            mux.receive_native(native_test_frame(1, 0, false, &chunk).await);
            mux.receive_native(native_test_frame(1, chunk.len() as u64, false, &chunk).await);

            // Seed the previous ACK at a controlled instant so the check
            // depends on spacing rather than on elapsed test execution time.
            let last = Instant::now() + Duration::from_secs(1);
            let recv = &mut mux.streams.get_mut(&1).unwrap().recv;
            assert!(recv.take_ack(last, stream::INITIAL_WINDOW).is_some());
            mux.receive_native(native_test_frame(1, INTERACTIVE_BYTES, false, &chunk).await);
            assert_eq!(
                mux.streams[&1]
                    .recv
                    .ack_pending(last + Duration::from_millis(8)),
                game || count < SHARED_NATIVE_ACK_FLOWS
            );

            let end = INTERACTIVE_BYTES + chunk.len() as u64;
            mux.receive(incoming(
                1,
                Frame::Data {
                    offset: end,
                    fin: false,
                    data: Vec::new(),
                },
            ));
            let recv = &mut mux.streams.get_mut(&1).unwrap().recv;
            assert_eq!(
                recv.take_ack(last, stream::INITIAL_WINDOW)
                    .unwrap()
                    .cumulative,
                end
            );

            mux.receive_native(native_test_frame(1, end, true, b"").await);
            let recv = &mut mux.streams.get_mut(&1).unwrap().recv;
            assert_eq!(
                recv.take_ack(last, stream::INITIAL_WINDOW)
                    .unwrap()
                    .cumulative,
                end + 1
            );
        }
    }

    #[tokio::test]
    async fn native_receive_retries_after_other_flow_releases_credit() {
        let budget = Arc::new(Budget::default());
        let mut mux = budget_mux(budget.clone());
        assert!(mux.open(1, false));
        assert!(mux.open(2, false));
        let lease = mux.streams[&1].lease.clone();
        lease.retain_rx(lease.rx.try_take(32 * 1024 * 1024, false).unwrap());
        mux.receive_native(native_test_frame(2, 3, false, b"def").await);
        assert_eq!(mux.streams[&2].recv.additional_bytes(3, 3), 3);
        lease.release_rx(32 * 1024 * 1024);
        mux.retry_native();
        mux.receive_native(native_test_frame(2, 0, false, b"abc").await);
        mux.receive_native(native_test_frame(2, 6, true, b"").await);
        assert_eq!(mux.streams[&2].undelivered.concat(), b"abcdef");
        mux.io(Io::Written(2, 6));
        assert!(mux.streams[&2].recv.finished());
        drop(mux);
        drop(lease);
        assert_eq!(budget.snapshot(), (0, 0));
    }

    #[tokio::test]
    async fn native_receive_retries_after_filling_a_gap_releases_a_range_slot() {
        let mut budget = Budget::default();
        budget.range_slots = Arc::new(Semaphore::new(1));
        let budget = Arc::new(budget);
        let mut mux = budget_mux(budget.clone());
        assert!(mux.open(1, false));
        assert!(mux.open(2, false));
        mux.receive_native(native_test_frame(2, 1, false, b"b").await);
        mux.receive_native(native_test_frame(2, 3, true, b"d").await);
        assert_eq!(budget.range_slots.available_permits(), 0);
        mux.receive_native(native_test_frame(2, 0, false, b"a").await);
        mux.retry_native();
        mux.receive_native(native_test_frame(2, 2, false, b"c").await);
        assert_eq!(mux.streams[&2].undelivered.concat(), b"abcd");
        mux.io(Io::Written(2, 4));
        assert!(mux.streams[&2].recv.finished());
        drop(mux);
        assert_eq!(budget.range_slots.available_permits(), 1);
        assert_eq!(budget.snapshot(), (0, 0));
    }

    #[tokio::test]
    async fn native_receive_returns_staging_slots_on_reset() {
        let mut budget = Budget::default();
        budget.range_slots = Arc::new(Semaphore::new(0));
        let budget = Arc::new(budget);
        let mut mux = budget_mux(budget.clone());
        assert!(mux.open(1, false));
        let tail = native_test_frame(1, 3, true, b"def").await;
        mux.receive_native(tail);
        assert!(mux.has_pending_native());
        mux.receive(incoming(1, Frame::Reset));
        assert!(!mux.has_pending_native());
        assert_eq!(budget.snapshot(), (0, 0));
    }

    #[test]
    fn host_rx_pressure_drops_unaccepted_ranges_but_admits_the_cumulative_hole() {
        let budget = Arc::new(Budget::default());
        let mut blocked = budget_mux(budget.clone());
        let mut recovering = budget_mux(budget.clone());
        assert!(blocked.open(1, false));
        assert!(recovering.open(2, false));
        recovering.receive(incoming(
            2,
            Frame::Data {
                offset: 10,
                fin: false,
                data: vec![1; 10],
            },
        ));
        let lease = &blocked.streams[&1].lease;
        lease.retain_rx(lease.rx.try_take(32 * 1024 * 1024 - 10, false).unwrap());
        recovering.receive(incoming(
            2,
            Frame::Data {
                offset: 20,
                fin: false,
                data: vec![1; 10],
            },
        ));
        assert_eq!(
            recovering.streams[&2].recv.additional_bytes(20, 10),
            10,
            "dropped data must not enter SACK state"
        );
        recovering.receive(incoming(
            2,
            Frame::Data {
                offset: 0,
                fin: false,
                data: vec![1; 10],
            },
        ));
        assert_eq!(recovering.streams[&2].recv.cumulative(), 20);
        assert_eq!(budget.snapshot().1, 32 * 1024 * 1024 + 10);
        recovering.receive(incoming(
            2,
            Frame::Data {
                offset: 0,
                fin: false,
                data: vec![1; 20],
            },
        ));
        assert_eq!(
            budget.snapshot().1,
            32 * 1024 * 1024 + 10,
            "duplicate bytes have no second charge"
        );
        recovering.io(Io::Written(2, 20));
        assert_eq!(budget.snapshot().1, 32 * 1024 * 1024 - 10);
        drop(recovering);
        drop(blocked);
        assert_eq!(budget.snapshot(), (0, 0));
    }

    #[test]
    fn refused_id_flood_stays_bounded_and_live_ack_resumes_after_output_pressure() {
        let budget = Arc::new(Budget::default());
        let mut mux = budget_mux(budget.clone());
        mux.targets.fixed = Some("127.0.0.1:1".parse().unwrap());
        for id in 1..=MAX_TCP_FLOWS as u32 {
            assert!(mux.open(id, false));
        }
        mux.receive(incoming(
            1,
            Frame::Data {
                offset: 0,
                fin: true,
                data: vec![9],
            },
        ));
        let (tx, mut rx) = mpsc::channel(1);
        tx.try_send(QueuedRecord {
            record: Record {
                flow: 0,
                id: 0,
                payload: Vec::new(),
            }
            .into(),
            created: Instant::now(),
            hold: None,
        })
        .unwrap();
        let scope = mux.scope.clone();
        let mut next_id = 0;
        let first = MAX_TCP_FLOWS as u32 + 1;
        let last = first + MAX_TOMBSTONES as u32 + MAX_CONTROL as u32;
        for id in first..=last {
            assert!(!mux.accept_stream(id, Instant::now()));
        }
        for _ in 0..MAX_TOMBSTONES {
            assert!(!mux.accept_stream(last, Instant::now()));
        }
        assert!(
            !mux.closed.contains_key(&first),
            "old rejected IDs must be evicted"
        );
        assert!(
            mux.closed.contains_key(&last),
            "recent rejected IDs retain their replay boundary"
        );
        assert_eq!(mux.closed.len(), MAX_TOMBSTONES);
        assert_eq!(mux.closed_order.len(), MAX_TOMBSTONES);
        assert!(mux.control.len() <= MAX_CONTROL);
        mux.flush(&mut Out {
            game_tx: None,
            tx: &tx,
            next_id: &mut next_id,
            scope: &scope,
            small_threshold: 0,
        });
        assert!(
            mux.streams[&1].recv.ack_pending(Instant::now()),
            "a full sender must defer the live ACK"
        );
        rx.try_recv().unwrap();
        let mut acknowledged = false;
        for turn in 0..=MAX_CONTROL {
            assert!(!mux.accept_stream(last + turn as u32 + 1, Instant::now()));
            mux.flush(&mut Out {
                game_tx: None,
                tx: &tx,
                next_id: &mut next_id,
                scope: &scope,
                small_threshold: 0,
            });
            while let Ok(item) = rx.try_recv() {
                if stream::is_ack_flow(item.record.flow)
                    && stream::stream_id(item.record.flow) == Some(1)
                {
                    let Some(Frame::Ack(ack)) = Frame::decode(&item.record.payload) else {
                        panic!("expected live stream ACK");
                    };
                    assert_eq!(ack.cumulative, 2);
                    acknowledged = true;
                }
            }
            if acknowledged {
                break;
            }
        }
        assert!(
            acknowledged,
            "continuous rejected-ID traffic cannot steal every slot from the active flow's ACK"
        );
        assert!(mux.streams.contains_key(&1));
        drop(mux);
        assert_eq!(budget.snapshot(), (0, 0));
    }

    #[test]
    fn repeated_and_expired_closed_ids_do_not_accumulate_fifo_entries() {
        let mut mux = budget_mux(Arc::new(Budget::default()));
        let now = Instant::now();
        for id in 0..MAX_TOMBSTONES as u32 {
            mux.remember_closed(id, now, None);
        }
        for _ in 0..MAX_TOMBSTONES * 2 {
            mux.remember_closed(7, now, None);
        }
        assert_eq!(mux.closed_order.len(), mux.closed.len());
        let expired = now - TOMBSTONE - Duration::from_secs(1);
        for id in 0..MAX_TOMBSTONES as u32 {
            mux.remember_closed(id, expired, None);
        }
        let (tx, _rx) = mpsc::channel(1);
        let scope = mux.scope.clone();
        let mut next_id = 0;
        mux.flush(&mut Out {
            game_tx: None,
            tx: &tx,
            next_id: &mut next_id,
            scope: &scope,
            small_threshold: 0,
        });
        assert!(mux.closed.is_empty());
        assert!(mux.closed_order.is_empty());
        for id in 10_000..10_000 + MAX_TOMBSTONES as u32 * 2 {
            mux.remember_closed(id, now, None);
        }
        assert!(!mux.closed.contains_key(&10_000));
        assert!(
            mux.closed
                .contains_key(&(10_000 + MAX_TOMBSTONES as u32 * 2 - 1))
        );
        assert_eq!(mux.closed_order.len(), MAX_TOMBSTONES);
    }

    #[test]
    fn cumulative_ack_releases_tx_credit_and_duplicate_ack_does_not_release_more() {
        let budget = Arc::new(Budget::default());
        let mut mux = budget_mux(budget.clone());
        assert!(mux.open(1, false));
        assert!(mux.streams.get_mut(&1).unwrap().push(&vec![1; 1000]));
        let now = Instant::now();
        while mux
            .streams
            .get_mut(&1)
            .unwrap()
            .send
            .poll_transmit(now)
            .is_some()
        {}
        for (cumulative, retained) in [(990, 10), (990, 10), (1000, 0)] {
            mux.receive(incoming(
                1,
                Frame::Ack(stream::Ack {
                    cumulative,
                    limit: stream::INITIAL_WINDOW,
                    duplicate_bytes: 0,
                    ranges: Vec::new(),
                }),
            ));
            assert_eq!(budget.snapshot(), (1, retained));
        }
        drop(mux);
        assert_eq!(budget.snapshot(), (0, 0));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn cancelled_open_reclaims_credit_even_when_the_command_queue_is_full() {
        let budget = Arc::new(Budget::default());
        let connector = Connector::new(budget.clone());
        let metrics = stats::Metrics::new("cancel-test");
        let mut mux = Mux::client(
            Listeners::default(),
            &test_policy(),
            metrics.scope("cancel", stats::FORWARD),
            Some(connector.clone()),
        )
        .unwrap();
        let target = Destination::Ip("127.0.0.1:1".parse().unwrap());
        let clone = connector.clone();
        let request = tokio::spawn(async move { clone.open(target, false).await });
        while budget.snapshot().0 == 0 {
            tokio::task::yield_now().await;
        }
        let filler = budget.try_flow().unwrap();
        let channel = mux.registration.as_ref().unwrap().channel.clone();
        while channel.commands.capacity() > 0 {
            let (reply, _) = oneshot::channel();
            let (done, _) = oneshot::channel();
            channel
                .commands
                .try_send(Command::Open {
                    target: Destination::Ip("127.0.0.1:1".parse().unwrap()),
                    ordered_udp: false,
                    early_reply: false,
                    initial: Vec::new(),
                    lease: filler.clone(),
                    cancel: Arc::new(Cancel {
                        cancelled: AtomicBool::new(true),
                        wake: channel.wake.clone(),
                    }),
                    reply,
                    done,
                })
                .ok()
                .unwrap();
        }
        request.abort();
        assert!(
            request
                .await
                .err()
                .expect("cancelled open task")
                .is_cancelled()
        );
        mux.service_commands();
        drop(filler);
        assert!(mux.streams.is_empty());
        assert_eq!(budget.snapshot(), (0, 0));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn addressed_status_preserves_bound_and_application_tail_and_old_generations_close() {
        let budget = Arc::new(Budget::default());
        let connector = Connector::new(budget.clone());
        let metrics = stats::Metrics::new("generation-test");
        let mut mux = Mux::client(
            Listeners::default(),
            &test_policy(),
            metrics.scope("old", stats::FORWARD),
            Some(connector.clone()),
        )
        .unwrap();
        let clone = connector.clone();
        let request = tokio::spawn(async move {
            clone
                .open(Destination::Ip("127.0.0.1:1".parse().unwrap()), false)
                .await
        });
        while budget.snapshot().0 == 0 {
            tokio::task::yield_now().await;
        }
        mux.service_commands();
        let id = *mux.streams.keys().next().unwrap();
        let bound: SocketAddr = "127.0.0.1:1234".parse().unwrap();
        let mut response = vec![proxy::OK];
        response.extend(Destination::Ip(bound).encode());
        response.extend(b"payload");
        mux.receive(incoming(
            id,
            Frame::Data {
                offset: 0,
                fin: false,
                data: response,
            },
        ));
        let flow = request.await.unwrap().unwrap();
        assert_eq!(flow.bound(), bound);
        assert_eq!(mux.streams[&id].undelivered.concat(), b"payload");
        let new_mux = Mux::client(
            Listeners::default(),
            &test_policy(),
            metrics.scope("new", stats::FORWARD),
            Some(connector.clone()),
        )
        .unwrap();
        assert!(flow.channel.closed.load(Ordering::Acquire));
        drop(flow);
        mux.service_commands();
        assert!(mux.streams.is_empty());
        assert!(new_mux.streams.is_empty());
        drop(mux);
        drop(new_mux);
        assert_eq!(budget.snapshot(), (0, 0));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn refused_addressed_open_preserves_the_remote_socks_status() {
        let budget = Arc::new(Budget::default());
        let connector = Connector::new(budget.clone());
        let metrics = stats::Metrics::new("refused-test");
        let mut mux = Mux::client(
            Listeners::default(),
            &test_policy(),
            metrics.scope("refused", stats::FORWARD),
            Some(connector.clone()),
        )
        .unwrap();
        let request = tokio::spawn(async move {
            connector
                .open(Destination::Ip("127.0.0.1:1".parse().unwrap()), false)
                .await
        });
        while budget.snapshot().0 == 0 {
            tokio::task::yield_now().await;
        }
        mux.service_commands();
        let id = *mux.streams.keys().next().unwrap();
        mux.receive(incoming(
            id,
            Frame::Data {
                offset: 0,
                fin: true,
                data: vec![proxy::REFUSED],
            },
        ));
        let error = request.await.unwrap().err().expect("refused destination");
        assert_eq!(error.downcast_ref::<OpenError>().unwrap().0, proxy::REFUSED);
        assert!(mux.streams.is_empty());
        drop(mux);
        assert_eq!(budget.snapshot(), (0, 0));
    }

    async fn early_addressed_flow(
        budget: &Arc<Budget>,
        metrics: &stats::Metrics,
    ) -> (Mux, Flow, u64) {
        let connector = Connector::new(budget.clone());
        let mut mux = Mux::client(
            Listeners::default(),
            &test_policy(),
            metrics.scope("early", stats::FORWARD),
            Some(connector.clone()),
        )
        .unwrap();
        let target = Destination::Ip("127.0.0.1:1".parse().unwrap());
        let header_len = target.encode().len() as u64;
        let request = tokio::spawn(async move { connector.open(target, true).await });
        timeout(Duration::from_secs(1), async {
            while mux.streams.is_empty() {
                mux.service_commands();
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(
            !request.is_finished(),
            "an enqueued header is not an admitted send"
        );
        let id = *mux.streams.keys().next().unwrap();
        let sent = mux.gauge.hold(id, 0, 1, header_len as usize, true, false);
        sent.admitted(0, Duration::from_millis(150), Instant::now());
        drop(sent);
        mux.admissions();
        let flow = timeout(Duration::from_secs(1), request)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(flow.bound(), SocketAddr::from(([0; 4], 0)));
        assert_eq!(flow.id, id);
        (mux, flow, header_len)
    }

    #[tokio::test]
    async fn early_addressed_open_pipelines_bytes_and_resets_on_refusal() {
        let budget = Arc::new(Budget::default());
        let metrics = stats::Metrics::new("early-open-test");
        let (mut mux, flow, header_len) = early_addressed_flow(&budget, &metrics).await;
        let id = flow.id;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (application, accepted) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        let mut application = application.unwrap();
        let running = tokio::spawn(flow.run(accepted.unwrap().0));
        let first_bytes = b"first application bytes";
        application.write_all(first_bytes).await.unwrap();
        application.shutdown().await.unwrap();
        timeout(Duration::from_secs(1), async {
            while mux.streams[&id].send.written() == header_len {
                mux.service_io();
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(mux.streams[&id].status_pending);
        assert_eq!(
            mux.streams[&id].send.written(),
            header_len + first_bytes.len() as u64
        );
        mux.receive(incoming(
            id,
            Frame::Data {
                offset: 0,
                fin: true,
                data: vec![proxy::REFUSED],
            },
        ));
        assert!(running.await.unwrap().is_err());
        let error = timeout(Duration::from_secs(1), application.read(&mut [0; 1]))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        assert!(mux.streams.is_empty());
        assert_eq!(budget.snapshot(), (0, 0));
    }

    #[tokio::test]
    async fn early_addressed_open_resets_when_refused_before_attach() {
        let budget = Arc::new(Budget::default());
        let metrics = stats::Metrics::new("early-refusal-test");
        let (mut mux, flow, _) = early_addressed_flow(&budget, &metrics).await;
        mux.receive(incoming(
            flow.id,
            Frame::Data {
                offset: 0,
                fin: true,
                data: vec![proxy::REFUSED],
            },
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (application, accepted) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        let running = tokio::spawn(flow.run(accepted.unwrap().0));
        timeout(Duration::from_secs(1), async {
            while !running.is_finished() {
                mux.service_commands();
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(running.await.unwrap().is_err());
        mux.service_commands();
        let error = timeout(
            Duration::from_secs(1),
            application.unwrap().read(&mut [0; 1]),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(budget.snapshot(), (0, 0));
    }

    #[tokio::test]
    async fn early_addressed_open_limits_pending_upload_and_preserves_response_fin() {
        let budget = Arc::new(Budget::default());
        let metrics = stats::Metrics::new("early-open-window-test");
        let (mut mux, flow, header_len) = early_addressed_flow(&budget, &metrics).await;
        let id = flow.id;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (application, accepted) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        let mut application = application.unwrap();
        let running = tokio::spawn(flow.run(accepted.unwrap().0));
        let upload = vec![42; EARLY_OPEN_BYTES as usize + 1];
        application.write_all(&upload).await.unwrap();
        application.shutdown().await.unwrap();
        timeout(Duration::from_secs(1), async {
            while mux.streams[&id].send.written() < header_len + EARLY_OPEN_BYTES {
                mux.service_io();
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(mux.streams[&id].granted, EARLY_OPEN_BYTES);
        assert_eq!(
            mux.streams[&id].send.written(),
            header_len + EARLY_OPEN_BYTES
        );

        let mut response = vec![proxy::OK];
        response.extend(Destination::Ip("127.0.0.1:1234".parse().unwrap()).encode());
        let body = vec![17; 4096];
        response.extend(&body);
        mux.receive(incoming(
            id,
            Frame::Data {
                offset: 0,
                fin: true,
                data: response,
            },
        ));
        timeout(Duration::from_secs(1), async {
            while mux.streams[&id].send.written() < header_len + upload.len() as u64 {
                mux.service_io();
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let mut received = Vec::new();
        timeout(
            Duration::from_secs(1),
            application.read_to_end(&mut received),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(received, body);
        running.abort();
        let _ = running.await;
        mux.service_commands();
        assert!(mux.streams.is_empty());
    }

    #[test]
    fn a_half_closed_sender_does_not_release_unwritten_receive_credit() {
        let budget = Budget::default();
        let lease = budget.try_flow().unwrap();
        let now = Instant::now();
        let mut send = stream::Sender::new(false);
        let mut recv = stream::Receiver::default();
        lease.retain_tx(lease.tx.try_take(3, true).unwrap());
        send.push(b"out");
        send.finish();
        let sent = send.poll_transmit(now).unwrap();
        assert!(matches!(sent.decoded(), Frame::Data { fin: true, .. }));
        lease.retain_rx(lease.rx.try_take(4, true).unwrap());
        assert_eq!(
            recv.on_data(0, true, b"back".to_vec(), now)
                .unwrap()
                .into_vec(),
            b"back"
        );
        let (released, _) = send
            .on_ack(
                &stream::Ack {
                    cumulative: 4,
                    limit: stream::INITIAL_WINDOW,
                    duplicate_bytes: 0,
                    ranges: Vec::new(),
                },
                now,
            )
            .unwrap();
        assert_eq!(released, 3, "virtual FIN has no byte credit");
        lease.release_tx(released as usize);
        assert!(send.finished());
        assert!(!recv.finished());
        assert_eq!(budget.snapshot(), (1, 4));
        recv.consumed(4, stream::INITIAL_WINDOW);
        lease.release_rx(4);
        assert!(recv.finished());
        assert_eq!(budget.snapshot(), (1, 0));
        drop(lease);
        assert_eq!(budget.snapshot(), (0, 0));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn native_tcp_keeps_bulk_records_across_acks_and_bypasses_short_writes() {
        for (direction, game_mode) in [
            (stats::RETURN, false),
            (stats::FORWARD, false),
            (stats::RETURN, true),
            (stats::FORWARD, true),
        ] {
            let mut policy = proxy_policy();
            policy.native_return = true;
            policy.game_mode = game_mode;
            let scope = stats::Metrics::new("peer").scope("native-mixed", direction);
            let mut mux = Mux::new(
                Listeners::default(),
                Targets::default(),
                &policy,
                scope.clone(),
            );
            mux.set_payload_limit(stream::RELIABLE_PAYLOAD);
            for (id, size) in [(1, 8192), (2, 128 * 1024), (3, stream::RELIABLE_SEGMENT)] {
                assert!(mux.open(id, false));
                mux.streams.get_mut(&id).unwrap().send.push(&vec![7; size]);
            }
            let (tx, mut rx) = mpsc::channel(32);
            let mut out = Out {
                game_tx: None,
                tx: &tx,
                next_id: &mut 0,
                scope: &scope,
                small_threshold: 0,
            };
            mux.pump(&mut out, Instant::now());
            let mut seen = 0u8;
            let mut medium_segments = Vec::new();
            while let Ok(item) = rx.try_recv() {
                let id = stream::stream_id(item.record.flow).unwrap();
                let interactive = item.hold.as_ref().unwrap().interactive();
                if id == 3 && !game_mode {
                    let Frame::Data { offset, data, .. } =
                        Frame::decode(&item.record.payload).unwrap()
                    else {
                        panic!("expected a data segment");
                    };
                    medium_segments.push((offset, data.len(), interactive));
                } else if id == 2 {
                    assert!(!interactive);
                    assert_eq!(item.record.payload.len(), stream::RELIABLE_PAYLOAD);
                } else {
                    assert!(interactive);
                    assert!(item.record.payload.len() <= crate::runtime::MAX_PAYLOAD);
                }
                seen |= 1 << id;
            }
            assert_eq!(
                seen, 0b1110,
                "all streams must make progress for {direction}"
            );
            if !game_mode {
                assert_eq!(
                    medium_segments,
                    [
                        (0, stream::MAX_SEGMENT, true),
                        (
                            stream::MAX_SEGMENT as u64,
                            stream::RELIABLE_SEGMENT - stream::MAX_SEGMENT,
                            false,
                        )
                    ]
                );

                // Remove the other flows, including the unsent bulk backlog.
                drop(mux.close(1).unwrap());
                drop(mux.close(2).unwrap());
                // Drain the flight between writes. A paced transfer must
                // keep using native records, but a short write can bypass.
                for (size, count, interactive) in [
                    (READ_CHUNK, 2, false),
                    (stream::RELIABLE_SEGMENT / 2, 1, false),
                    (512, 1, true),
                ] {
                    let send = &mut mux.streams.get_mut(&3).unwrap().send;
                    let ack = stream::Ack {
                        cumulative: send.written(),
                        limit: stream::INITIAL_WINDOW,
                        ..Default::default()
                    };
                    send.on_ack(&ack, Instant::now()).unwrap();
                    assert_eq!(send.retained_from(), send.written());
                    send.push(&vec![8; size]);
                    for _ in 0..count {
                        // Release the queue reservation between native records.
                        mux.pump(&mut out, Instant::now());
                        let item = rx.try_recv().unwrap();
                        assert_eq!(item.record.flow, stream::data_flow(3));
                        assert_eq!(item.hold.unwrap().interactive(), interactive);
                        assert_eq!(
                            item.record.payload.len(),
                            stream::DATA_HEADER + size / count
                        );
                    }
                    assert!(rx.try_recv().is_err());
                }
            }
        }
    }

    #[tokio::test]
    async fn short_udp_head_repair_bypasses_a_full_native_watermark() {
        let id = ADDRESSED | ORDERED_UDP_STREAM | 1;
        let mut policy = proxy_policy();
        policy.native_return = true;
        let scope = stats::Metrics::new("peer").scope("ordered-udp-head-repair", stats::FORWARD);
        let mut mux = Mux::new(
            Listeners::default(),
            Targets::default(),
            &policy,
            scope.clone(),
        );
        mux.set_payload_limit(native_return::PAYLOAD);
        assert!(mux.open(id, false));
        let send = &mut mux.streams.get_mut(&id).unwrap().send;
        let now = Instant::now();
        let original = [7; 768];
        send.push(&original);
        let sent = send.poll_transmit(now).unwrap();
        send.admitted(0, sent.transmission, 0, Duration::from_millis(100), now);
        let later = now + Duration::from_millis(300);
        send.on_timeout(later);
        send.push(&vec![9; 80 * 1024]);
        assert!(send.written() - send.retained_from() > INTERACTIVE_BYTES);
        let queued_bulk =
            mux.gauge
                .hold(2, 0, 1, MIN_QUEUED + native_return::PAYLOAD, false, false);
        let (tx, mut rx) = mpsc::channel(8);
        let mut out = Out {
            game_tx: None,
            tx: &tx,
            next_id: &mut 0,
            scope: &scope,
            small_threshold: 0,
        };
        mux.pump(&mut out, later);
        let repair = rx.try_recv().expect("head repair");
        let hold = repair.hold.unwrap();
        assert!(hold.interactive());
        assert_eq!(hold.avoid_path(), Some(0));
        let Some(Frame::Data { offset, data, .. }) = Frame::decode(&repair.record.payload) else {
            panic!("expected UDP repair");
        };
        assert_eq!(offset, 0);
        assert_eq!(data, original);
        assert!(rx.try_recv().is_err(), "bulk watermark remains in force");
        let attempt = hold.transmission();
        drop(hold);
        let send = &mut mux.streams.get_mut(&id).unwrap().send;
        assert!(send.locally_dropped(0, attempt));
        mux.pump(&mut out, later);
        let retry = rx.try_recv().expect("short repair still fits the reserve");
        assert_eq!(retry.record.payload, repair.record.payload);
        let retry_hold = retry.hold.as_ref().unwrap();
        assert!(retry_hold.interactive() && retry_hold.local_retry());
        assert_eq!(retry_hold.avoid_path(), None);
        assert_eq!(retry_hold.avoid_mask(), 0);
        let mut coding_policy = policy.clone();
        coding_policy.fec = crate::runtime::automatic_fec::AUTO;
        coding_policy.redundancy = 30;
        let mut encoder = super::super::coding::RecordEncoder::new(&coding_policy).unwrap();
        encoder.set_fec(0).unwrap();
        let mut coded = crate::runtime::outbound::Queue::default();
        super::super::encode_input(
            retry,
            &mut encoder,
            &coding_policy,
            &mut coded,
            &mut Default::default(),
            &scope,
        );
        assert_eq!(coded.len(), 2, "a local requeue adds no FEC repair copies");
        drop(coded);
        assert!(rx.try_recv().is_err(), "bulk watermark remains in force");
        drop(queued_bulk);
        mux.pump(&mut out, later);
        let bulk = rx.try_recv().expect("native backlog");
        assert!(bulk.record.payload.len() > crate::runtime::MAX_PAYLOAD);
        assert!(!bulk.hold.unwrap().interactive());
    }

    #[tokio::test]
    async fn short_udp_repairs_after_the_head_bypass_the_native_watermark() {
        let id = ADDRESSED | ORDERED_UDP_STREAM | 1;
        let mut policy = proxy_policy();
        policy.native_return = true;
        let scope = stats::Metrics::new("peer").scope("ordered-udp-near-repair", stats::FORWARD);
        let mut mux = Mux::new(
            Listeners::default(),
            Targets::default(),
            &policy,
            scope.clone(),
        );
        mux.set_payload_limit(native_return::PAYLOAD);
        assert!(mux.open(id, false));
        let send = &mut mux.streams.get_mut(&id).unwrap().send;
        let now = Instant::now();
        let mut offset = 0;
        let segment = stream::MAX_SEGMENT as u64;
        let distant = 768 + 33 * segment;
        for size in std::iter::once(768).chain(std::iter::repeat_n(stream::MAX_SEGMENT, 34)) {
            send.push(&vec![7; size]);
            let sent = send.poll_transmit(now).unwrap();
            send.admitted(
                offset,
                sent.transmission,
                0,
                Duration::from_millis(100),
                now,
            );
            offset += size as u64;
        }
        let ack = stream::Ack {
            cumulative: 0,
            limit: stream::INITIAL_WINDOW,
            duplicate_bytes: 0,
            ranges: vec![(768 + 3 * segment, distant)],
        };
        assert!(
            send.on_ack(&ack, now + Duration::from_millis(100))
                .is_some()
        );
        let later = now + Duration::from_millis(300);
        send.on_timeout(later);
        send.push(&vec![9; 80 * 1024]);
        let queued_bulk =
            mux.gauge
                .hold(2, 0, 1, MIN_QUEUED + native_return::PAYLOAD, false, false);
        let (tx, mut rx) = mpsc::channel(8);
        mux.pump(
            &mut Out {
                game_tx: None,
                tx: &tx,
                next_id: &mut 0,
                scope: &scope,
                small_threshold: 0,
            },
            later,
        );
        for expected in [0, 768, 768 + segment, 768 + 2 * segment] {
            let repair = rx.try_recv().expect("repair near the cumulative hole");
            let hold = repair.hold.unwrap();
            assert!(hold.interactive());
            assert_eq!(hold.avoid_path(), Some(0));
            let Some(Frame::Data { offset, .. }) = Frame::decode(&repair.record.payload) else {
                panic!("expected UDP repair");
            };
            assert_eq!(offset, expected);
        }
        assert!(
            rx.try_recv().is_err(),
            "the rest waits behind the bulk watermark"
        );
        drop(queued_bulk);
        mux.pump(
            &mut Out {
                game_tx: None,
                tx: &tx,
                next_id: &mut 0,
                scope: &scope,
                small_threshold: 0,
            },
            later,
        );
        let repair = rx
            .try_recv()
            .expect("first repair of a later short DATAGRAM");
        assert!(
            repair.hold.unwrap().interactive(),
            "first repair stays on DATAGRAM"
        );
        let Some(Frame::Data { offset, .. }) = Frame::decode(&repair.record.payload) else {
            panic!("expected UDP repair");
        };
        assert_eq!(offset, distant);
        let bulk = rx.try_recv().expect("new bulk uses the native carrier");
        assert!(bulk.record.payload.len() > crate::runtime::MAX_PAYLOAD);
        assert!(!bulk.hold.unwrap().interactive());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn bulk_local_backpressure_cannot_hide_a_tiny_interactive_record() {
        let policy = Policy {
            game_mode: false,
            native_return: false,
            max_message_bytes: 1000,
            streams: true,
            proxy: false,
            fec_repairs: 1,
            adaptive: true,
            capacity_probe_bps: 0,
            probe_guided_recovery: false,
            latency_target_ms: 20,
            group_rates: [80_000_000; MAX_PATHS],
            receiver_feedback: true,
            quality_schedule: true,
            fec: super::super::super::automatic_fec::AUTO,
            small_fec_bytes: 0,
            mixed_fec: false,
            redundancy: 30,
            rate: 80_000_000,
            block_ms: 25,
            queue_ms: 100,
        };
        policy.validate().unwrap();
        let metrics = stats::Metrics::new("client");
        let scope = metrics.scope("interactive-ingress", stats::FORWARD);
        let mut mux = Mux::new(
            Listeners::default(),
            Targets::default(),
            &policy,
            scope.clone(),
        );
        mux.open(1, false);
        mux.open(2, false);
        mux.streams
            .get_mut(&1)
            .unwrap()
            .send
            .push(&vec![7; READ_CHUNK]);
        mux.streams.get_mut(&2).unwrap().send.push(&[9; 64]);
        // These represent bulk records already waiting on actual admission.
        let held = mux.gauge.hold(1, 0, 1, MIN_QUEUED, false, false);
        let (tx, mut rx) = mpsc::channel(32);
        let mut next_id = 0;
        let mut out = Out {
            game_tx: None,
            tx: &tx,
            next_id: &mut next_id,
            scope: &scope,
            small_threshold: 0,
        };
        mux.pump(&mut out, Instant::now());
        let first = rx
            .try_recv()
            .expect("the tiny stream must enter while the bulk watermark is full");
        assert_eq!(first.record.flow, stream::data_flow(2));
        assert_eq!(
            Frame::decode(&first.record.payload),
            Some(Frame::Data {
                offset: 0,
                fin: false,
                data: vec![9; 64]
            })
        );
        assert!(
            rx.try_recv().is_err(),
            "bulk must retain its original bound"
        );
        assert_eq!(mux.streams[&1].send.retained_from(), 0);
        // A burst of tiny streams remains globally bounded.
        for id in 3..40 {
            mux.open(id, false);
            mux.streams.get_mut(&id).unwrap().send.push(&[9; 128]);
        }
        mux.pump(&mut out, Instant::now());
        assert!(mux.gauge.queued() <= MIN_QUEUED + 3 * stream::MAX_SEGMENT);
        drop(first);
        drop(held);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn interactive_one_kib_reply_bypasses_native_record_overshoot() {
        let policy = Policy {
            game_mode: true,
            native_return: true,
            max_message_bytes: 4096,
            streams: true,
            proxy: true,
            fec_repairs: 1,
            adaptive: true,
            capacity_probe_bps: 0,
            probe_guided_recovery: false,
            latency_target_ms: 10,
            group_rates: [80_000_000; MAX_PATHS],
            receiver_feedback: true,
            quality_schedule: true,
            fec: super::super::super::automatic_fec::AUTO,
            small_fec_bytes: 0,
            mixed_fec: false,
            redundancy: 30,
            rate: 80_000_000,
            block_ms: 3,
            queue_ms: 100,
        };
        policy.validate().unwrap();
        let metrics = stats::Metrics::new("server");
        let scope = metrics.scope("mixed-interactive", stats::RETURN);
        let mut mux = Mux::new(
            Listeners::default(),
            Targets::default(),
            &policy,
            scope.clone(),
        );
        mux.set_payload_limit(crate::runtime::MAX_PAYLOAD);
        mux.open(1, false);
        mux.open(2, false);
        mux.streams
            .get_mut(&1)
            .unwrap()
            .send
            .push(&vec![7; native_return::PAYLOAD * 2]);
        mux.streams.get_mut(&2).unwrap().send.push(&[9; 1024]);
        // Simulate one queued 32 KiB native record overshooting the bulk watermark.
        let held = mux
            .gauge
            .hold(1, 0, 1, MIN_QUEUED + native_return::PAYLOAD, false, false);
        let (tx, mut rx) = mpsc::channel(32);
        let mut next_id = 0;
        let mut out = Out {
            game_tx: None,
            tx: &tx,
            next_id: &mut next_id,
            scope: &scope,
            small_threshold: 0,
        };
        mux.pump(&mut out, Instant::now());
        let mut received = 0usize;
        while let Ok(item) = rx.try_recv() {
            assert_eq!(
                item.record.flow,
                stream::data_flow(2),
                "bulk remains bounded"
            );
            if let Some(Frame::Data { data, .. }) = Frame::decode(&item.record.payload) {
                received += data.len();
            }
        }
        assert_eq!(
            received, 1024,
            "1 KiB interactive reply must bypass a queued native record"
        );
        assert_eq!(mux.streams[&1].send.retained_from(), 0);
        drop(held);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn socket_reads_and_eof_progress_while_wire_input_stays_ready() {
        let policy = Policy {
            game_mode: false,
            native_return: false,
            max_message_bytes: 1000,
            streams: true,
            proxy: false,
            fec_repairs: 1,
            adaptive: false,
            capacity_probe_bps: 0,
            probe_guided_recovery: false,
            latency_target_ms: 20,
            group_rates: [10_000_000; MAX_PATHS],
            receiver_feedback: false,
            quality_schedule: false,
            fec: 0,
            small_fec_bytes: 0,
            mixed_fec: false,
            redundancy: 0,
            rate: 10_000_000,
            block_ms: 25,
            queue_ms: 100,
        };
        let metrics = stats::Metrics::new("client");
        let scope = metrics.scope("io-progress", stats::FORWARD);
        let mut mux = Mux::new(
            Listeners::default(),
            Targets::default(),
            &policy,
            scope.clone(),
        );
        mux.open(1, false);
        mux.events_tx.send(Io::Read(1, vec![7; 64])).unwrap();
        mux.events_tx.send(Io::ReadEnd(1)).unwrap();
        let (wire_tx, wire_rx) = mpsc::channel::<()>(1);
        wire_tx.try_send(()).unwrap();
        let (tx, mut rx) = mpsc::channel(4);
        let mut next_id = 0;
        let mut out = Out {
            game_tx: None,
            tx: &tx,
            next_id: &mut next_id,
            scope: &scope,
            small_threshold: 0,
        };
        for remaining in [1, 0] {
            // The actor's higher-priority wire input never becomes Pending.
            // Each turn must nevertheless service one local completion.
            assert!(!wire_rx.is_empty());
            mux.service_io();
            assert_eq!(
                mux.events.len(),
                remaining,
                "local I/O must progress one event per turn"
            );
            mux.flush(&mut out);
        }
        assert_eq!(
            Frame::decode(&rx.try_recv().unwrap().record.payload),
            Some(Frame::Data {
                offset: 0,
                fin: false,
                data: vec![7; 64]
            })
        );
        assert_eq!(
            Frame::decode(&rx.try_recv().unwrap().record.payload),
            Some(Frame::Data {
                offset: 64,
                fin: true,
                data: Vec::new()
            }),
            "half-close must leave the application queue even during continuous wire traffic"
        );
        mux.service_io(); // An empty local queue is nonblocking.
    }
}
