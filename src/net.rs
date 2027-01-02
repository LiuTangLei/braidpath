pub mod egress;
use crate::*;
use bytes::{Buf, Bytes};
use quinn::{
    Connection, Endpoint, TransportConfig,
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
};
use socket2::{Domain, Socket, Type};
use std::{
    fs,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};
use tokio::net::UdpSocket;

const ALPN: &[u8] = b"braidpath/1";
const H3: &[u8] = b"h3";
pub const INITIAL_RTT: Duration = Duration::from_millis(80);
pub const ACK_DELAY: Duration = Duration::from_millis(8);
pub const DATAGRAM_ACK_DELAY: Duration = Duration::from_millis(18);
pub const RECEIVE_WINDOW: u32 = 32 << 20;
pub const HANDSHAKE_WINDOW: u32 = 4 * wire::BLOCK as u32;
pub const OPENING_WINDOW: u32 = 24 * wire::BLOCK as u32;

#[derive(Clone, Default, Debug, PartialEq, Eq, Hash)]
pub struct Uplink {
    pub ip: Option<IpAddr>,
    pub device: Option<String>,
    pub group: usize,
}

pub fn wildcard(addr: SocketAddr) -> SocketAddr {
    if addr.is_ipv4() {
        SocketAddr::from(([0; 4], 0))
    } else {
        SocketAddr::from(([0; 16], 0))
    }
}

#[cfg(target_os = "macos")]
fn interface_index(name: &str) -> Result<std::num::NonZeroU32> {
    std::num::NonZeroU32::new(nix::net::if_::if_nametoindex(name)?)
        .context("invalid interface index")
}

// Diagnose typos before the proxy starts accepting local requests. Bind
// each new connection by name so reconnecting can pick up a new index.
pub fn check_interface(name: &str) -> Result<()> {
    ensure!(!name.is_empty(), "empty interface name");
    #[cfg(target_os = "linux")]
    Socket::new(Domain::IPV4, Type::DGRAM, None)?.bind_device(Some(name.as_bytes()))?;
    #[cfg(target_os = "macos")]
    interface_index(name)?;
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    bail!("--interface needs Linux or macOS. Use --source-ip on this platform");
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    Ok(())
}

pub fn socket(addr: SocketAddr, device: Option<&str>) -> Result<std::net::UdpSocket> {
    let fd = Socket::new(Domain::for_address(addr), Type::DGRAM, None)?;
    if addr.is_ipv6() {
        fd.set_only_v6(!addr.ip().is_unspecified())?;
    }
    if let Some(_name) = device {
        #[cfg(target_os = "linux")]
        fd.bind_device(Some(_name.as_bytes()))?;
        #[cfg(target_os = "macos")]
        {
            let index = interface_index(_name)?;
            if addr.is_ipv4() {
                fd.bind_device_by_index_v4(Some(index))?;
            } else {
                fd.bind_device_by_index_v6(Some(index))?;
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        check_interface(_name)?;
    }
    for size in [8 << 20, 2 << 20, 1 << 19] {
        if fd.set_recv_buffer_size(size).is_ok() && fd.set_send_buffer_size(size).is_ok() {
            break;
        }
    }
    fd.set_nonblocking(true)?;
    fd.bind(&addr.into())?;
    Ok(fd.into())
}
pub fn udp(addr: SocketAddr) -> Result<UdpSocket> {
    Ok(UdpSocket::from_std(socket(addr, None)?)?)
}
// A shared Windows UDP listener may receive WSAECONNRESET for an
// earlier reply to a client that has already closed its port. This
// only concerns that datagram. Connected upstream sockets still
// propagate their own failures to the owning flow.
pub async fn recv_shared(
    socket: &UdpSocket,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr)> {
    loop {
        match socket.recv_from(buf).await {
            Err(e) if cfg!(windows) && e.raw_os_error() == Some(10054) => continue,
            result => return result,
        }
    }
}
// Discover the usable UDP size independently in each direction. The
// first binary-search candidate from QUIC's 1200 byte minimum fits a
// 1500 byte IPv4 link. Larger frames require end-to-end probe ACKs.
const MAX_PROBE: u16 = 2 * (1500 - 20 - 8) - 1200;
fn endpoint() -> Result<quinn::EndpointConfig> {
    let mut cfg = quinn::EndpointConfig::default();
    cfg.max_udp_payload_size(MAX_PROBE)?;
    Ok(cfg)
}
// A transparent relay can fragment a large probe on its last hop.
// The ACK then proves reassembly, not a larger path MTU. Advertise no
// more than our route can carry. Look up the route without sending a
// packet or connecting the endpoint that Quinn will own.
#[cfg(target_os = "linux")]
fn route_payload(local: SocketAddr, remote: SocketAddr, device: Option<&str>) -> Result<u16> {
    use rustix::net::sockopt;
    let route = socket(local, device)?;
    route.connect(remote)?;
    let mtu = if remote.is_ipv4() {
        sockopt::ip_mtu(&route)?
    } else {
        sockopt::ipv6_mtu(&route)?
    };
    Ok(receive_payload(remote, mtu))
}

#[cfg(any(target_os = "linux", test))]
fn receive_payload(remote: SocketAddr, mtu: u32) -> u16 {
    let headers = if remote.is_ipv4() { 20 + 8 } else { 40 + 8 };
    mtu.saturating_sub(headers)
        .clamp(1200, u32::from(MAX_PROBE)) as u16
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Traffic {
    Stream,
    Datagram { game: bool },
    Game,
    Web,
}
fn transport(traffic: Traffic, webtransport_stream: bool) -> TransportConfig {
    let game = matches!(traffic, Traffic::Game | Traffic::Datagram { game: true });
    let mut t = TransportConfig::default();
    if webtransport_stream {
        // A receive batch at the gateway can acknowledge a later packet
        // before the rest of a burst. Keep Quinn's time-based loss timer
        // for short flights and tolerate a batch of packet reordering.
        t.packet_threshold(32);
    }
    let mut discovery = quinn::MtuDiscoveryConfig::default();
    discovery.upper_bound(MAX_PROBE);
    t.mtu_discovery_config(Some(discovery));
    let mut ack = quinn::AckFrequencyConfig::default();
    // Leave enough time for an interactive reply to carry its own ACK.
    // Batch ACKs on bulk flights, keeping prompt loss feedback for gaps.
    ack.ack_eliciting_threshold(6u32.into()).max_ack_delay(Some(
        if matches!(traffic, Traffic::Datagram { .. }) {
            // Fixed UDP has its own lane. Allow a reply to carry the ACK,
            // even if the application emits just one packet per frame.
            DATAGRAM_ACK_DELAY
        } else {
            ACK_DELAY
        },
    ));
    // Quinn can renew per-stream credit after reading 1/8 of the
    // window. Let a whole BraidPath record, including its headers,
    // finish first on either transport. Start WebTransport with a smaller
    // connection grant. MAX_DATA cannot be taken back on a short
    // link. After admission the client can enlarge it immediately.
    let stream_window = if traffic == Traffic::Stream {
        9 * wire::BLOCK as u32
    } else {
        128 << 10
    };
    t.max_concurrent_bidi_streams(1024u32.into())
        .max_concurrent_uni_streams(
            if matches!(traffic, Traffic::Web) {
                8u32
            } else {
                1024
            }
            .into(),
        )
        .stream_receive_window(stream_window.into())
        .receive_window(if webtransport_stream {
            HANDSHAKE_WINDOW.into()
        } else {
            RECEIVE_WINDOW.into()
        })
        .send_window(16 << 20)
        .initial_rtt(INITIAL_RTT)
        .max_idle_timeout(Some(Duration::from_secs(12).try_into().unwrap()))
        .keep_alive_interval(Some(Duration::from_secs(2)))
        .ack_frequency_config(Some(ack))
        .datagram_receive_buffer_size(Some(2 << 20))
        .datagram_send_buffer_size(if game { 16 << 10 } else { 256 << 10 })
        .congestion_controller_factory(Arc::new(congestion::Adaptive));
    t
}
// A busy application task can exhaust a small kernel queue before
// the next receive poll. Isolate just the socket and endpoint driver,
// leaving connection processing on the worker pool.
#[derive(Debug)]
pub(crate) struct Receiver(Option<tokio::runtime::Runtime>);

// Some embedded Linux systems handle most receive interrupts on
// one CPU. Keep that CPU available to the NIC during a file transfer,
// without widening the current affinity or changing other threads.
#[cfg(target_os = "linux")]
fn receive_cpu(stats: &str) -> Option<usize> {
    let mut rows = stats.lines();
    let header = rows.next()?;
    let counts = rows.find_map(|line| line.trim_start().strip_prefix("NET_RX:"))?;
    let mut peak = (0, 0);
    let mut total = 0;
    for (index, value) in counts.split_whitespace().enumerate() {
        let n = value.parse::<u64>().ok()?;
        total += n;
        if n > peak.1 {
            peak = (index, n);
        }
    }
    if total < 1024 || peak.1 * 3 <= total * 2 {
        return None;
    }
    header
        .split_whitespace()
        .nth(peak.0)?
        .strip_prefix("CPU")?
        .parse()
        .ok()
}

#[derive(Clone, Copy)]
pub(crate) enum ReceiverKind {
    Stream,
    Datagram,
}

#[cfg(target_os = "linux")]
fn receiver_cpus(
    mut cpus: rustix::thread::CpuSet,
    network: usize,
    kind: ReceiverKind,
) -> Option<rustix::thread::CpuSet> {
    use rustix::thread::CpuSet;
    if cpus.count() < 4 || network >= CpuSet::MAX_CPU || !cpus.is_set(network) {
        return None;
    }
    cpus.unset(network);
    // Keep the mixed client's latency-sensitive socket off the bulk
    // receive worker. Both drivers inherit the process's allowed CPUs.
    let reserved = (0..CpuSet::MAX_CPU).find(|&i| cpus.is_set(i))?;
    match kind {
        ReceiverKind::Stream => cpus.unset(reserved),
        ReceiverKind::Datagram => {
            cpus.clear();
            cpus.set(reserved);
        }
    }
    Some(cpus)
}

impl Receiver {
    pub(crate) fn client(_kind: ReceiverKind, enabled: bool) -> Result<Self> {
        let mut builder = tokio::runtime::Builder::new_multi_thread();
        #[cfg(target_os = "linux")]
        builder.on_thread_start(move || {
            use rustix::thread::{sched_getaffinity, sched_setaffinity};
            if let Ok(cpus) = sched_getaffinity(None)
                && let Ok(stats) = std::fs::read_to_string("/proc/softirqs")
                && let Some(cpu) = receive_cpu(&stats)
                && let Some(cpus) = receiver_cpus(cpus, cpu, _kind)
            {
                let _ = sched_setaffinity(None, &cpus);
            }
        });
        Self::build(enabled, &mut builder)
    }

    fn new(isolate: bool) -> Result<Self> {
        Self::build(isolate, &mut tokio::runtime::Builder::new_multi_thread())
    }

    fn build(isolate: bool, builder: &mut tokio::runtime::Builder) -> Result<Self> {
        if !isolate {
            return Ok(Self(None));
        }
        let runtime = builder
            .worker_threads(1)
            .event_interval(5)
            .thread_name("braidpath-udp")
            .enable_all()
            .build()?;
        Ok(Self(Some(runtime)))
    }

    pub(crate) fn enter(&self) -> Option<tokio::runtime::EnterGuard<'_>> {
        self.0.as_ref().map(tokio::runtime::Runtime::enter)
    }
}

impl Drop for Receiver {
    fn drop(&mut self) {
        // The listener can be dropped inside another async context.
        if let Some(runtime) = self.0.take() {
            runtime.shutdown_background();
        }
    }
}
pub struct Listener {
    pub endpoint: Endpoint,
    _receiver: Receiver,
}

#[cfg(test)]
pub fn server(addr: SocketAddr, id: &credentials::Identity) -> Result<Listener> {
    listen(socket(addr, None)?, server_tls(&id.cert, &id.key)?, false)
}

pub fn server_tls(cert: &str, key: &str) -> Result<rustls::ServerConfig> {
    let certs = rustls_pemfile::certs(&mut cert.as_bytes()).collect::<std::io::Result<Vec<_>>>()?;
    let key =
        rustls_pemfile::private_key(&mut key.as_bytes())?.context("expected a private key")?;
    Ok(
        rustls::ServerConfig::builder_with_provider(
            rustls::crypto::ring::default_provider().into(),
        )
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?,
    )
}

pub fn listen(
    socket: std::net::UdpSocket,
    mut tls: rustls::ServerConfig,
    h3_only: bool,
) -> Result<Listener> {
    // Stateful tickets are consumed once. No shared or persistent ticket keys.
    tls.session_storage = rustls::server::ServerSessionMemoryCache::new(4096);
    tls.max_early_data_size = u32::MAX;
    tls.alpn_protocols = if h3_only {
        vec![H3.to_vec()]
    } else {
        vec![ALPN.to_vec(), H3.to_vec()]
    };
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    server.transport_config(Arc::new(transport(Traffic::Stream, false)));
    let receiver = Receiver::new(socket2::SockRef::from(&socket).recv_buffer_size()? < 1 << 20)?;
    let endpoint = {
        let _scope = receiver.enter();
        Endpoint::new(
            endpoint()?,
            Some(server),
            socket,
            Arc::new(egress::Driver::default()),
        )?
    };
    Ok(Listener {
        endpoint,
        _receiver: receiver,
    })
}

pub fn pem_roots(pem: &str) -> Result<rustls::RootCertStore> {
    let mut roots = rustls::RootCertStore::empty();
    for item in rustls_pemfile::certs(&mut pem.as_bytes()) {
        roots.add(item?)?;
    }
    ensure!(!roots.is_empty(), "no trusted certificate");
    Ok(roots)
}

pub fn trust_roots(ca: Option<&Path>) -> Result<rustls::RootCertStore> {
    match ca {
        Some(path) => pem_roots(&fs::read_to_string(path)?),
        None => Ok(webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect()),
    }
}

#[derive(Clone)]
pub struct Dialer {
    driver: Arc<egress::Driver>,
    config: quinn::ClientConfig,
    probe: Option<Arc<quinn::ClientConfig>>,
    endpoint: quinn::EndpointConfig,
    pub early_data: Arc<wire::EarlyData>,
}
pub fn peer_profile(tls: WebTransportTls, pem: &str) -> Result<WebTransportProfile> {
    tls(WebTransportTrust::Authority(pem_roots(pem)?))
}

impl Dialer {
    pub fn native(roots: rustls::RootCertStore, traffic: Traffic) -> Result<Self> {
        Self::with_roots(roots, traffic, false)
    }

    #[cfg(test)]
    pub fn new(trust: &str, traffic: Traffic) -> Result<Self> {
        Self::with_protocol(trust, traffic, traffic == Traffic::Web)
    }
    #[cfg(test)]
    pub fn with_protocol(trust: &str, traffic: Traffic, h3: bool) -> Result<Self> {
        Self::with_roots(pem_roots(trust)?, traffic, h3)
    }
    fn with_roots(roots: rustls::RootCertStore, traffic: Traffic, h3: bool) -> Result<Self> {
        let mut tls = rustls::ClientConfig::builder_with_provider(
            rustls::crypto::ring::default_provider().into(),
        )
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
        tls.enable_early_data = traffic != Traffic::Web;
        tls.alpn_protocols = vec![if h3 { H3 } else { ALPN }.to_vec()];
        let webtransport_stream = h3 && traffic == Traffic::Stream;
        let tuning = Arc::new(transport(traffic, webtransport_stream));
        let configure = |tls| -> Result<_> {
            let mut config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
            config.transport_config(tuning.clone());
            Ok(config)
        };
        let probe = if h3 {
            let mut fresh = tls.clone();
            fresh.resumption = rustls::client::Resumption::disabled();
            Some(Arc::new(configure(fresh)?))
        } else {
            None
        };
        let config = configure(tls)?;
        let endpoint = Self::dial_endpoint(traffic == Traffic::Stream)?;
        Ok(Self {
            driver: Arc::new(egress::Driver {
                receiver: webtransport_stream.then(Default::default),
            }),
            config,
            probe,
            endpoint,
            early_data: Arc::default(),
        })
    }
    pub fn chrome(profile: &crate::WebTransportProfile, traffic: Traffic) -> Result<Self> {
        let mut config = quinn::ClientConfig::new(profile.crypto.clone());
        let streams = traffic == Traffic::Stream;
        let mut tuning = transport(traffic, streams);
        let mut endpoint = Self::dial_endpoint(true)?;
        (profile.configure)(&mut tuning, &mut endpoint, streams)?;
        let tuning = Arc::new(tuning);
        config.transport_config(tuning.clone());
        let mut probe = quinn::ClientConfig::new(profile.probe_crypto.clone());
        probe.transport_config(tuning);
        Ok(Self {
            driver: Arc::new(egress::Driver {
                receiver: streams.then(Default::default),
            }),
            config,
            probe: Some(Arc::new(probe)),
            endpoint,
            early_data: Arc::default(),
        })
    }
    fn dial_endpoint(dedicated: bool) -> Result<quinn::EndpointConfig> {
        let mut cfg = endpoint()?;
        // One dial owns its ephemeral port. A return packet needs no
        // client CID (RFC 9000 §5.1). Never share this socket or listen on it.
        if dedicated {
            cfg.cid_generator(|| Box::new(quinn_proto::RandomConnectionIdGenerator::new(0)));
        }
        Ok(cfg)
    }
    pub async fn dial(
        &self,
        remote: SocketAddr,
        name: &str,
        uplink: &Uplink,
    ) -> Result<Connection> {
        Ok(timeout(Duration::from_secs(4), self.start(remote, name, uplink)?).await??)
    }
    pub async fn open(&self, remote: SocketAddr, name: &str, uplink: &Uplink) -> Result<Opening> {
        match self.start(remote, name, uplink)?.into_0rtt() {
            Ok((conn, accepted)) => Ok(Opening {
                conn,
                web: None,
                early: Some((accepted, self.early_data.clone())),
            }),
            Err(c) => Ok(Opening::ready(timeout(Duration::from_secs(4), c).await??)),
        }
    }
    pub async fn probe(&self, remote: SocketAddr, name: &str, uplink: &Uplink) -> Result<Opening> {
        let config = self.probe.as_deref().context("no H3 probe configuration")?;
        let connection = self.start_with(config, remote, name, uplink)?;
        Ok(Opening::ready(
            timeout(Duration::from_secs(4), connection).await??,
        ))
    }
    fn start(&self, remote: SocketAddr, name: &str, uplink: &Uplink) -> Result<quinn::Connecting> {
        self.start_with(&self.config, remote, name, uplink)
    }
    fn start_with(
        &self,
        config: &quinn::ClientConfig,
        remote: SocketAddr,
        name: &str,
        uplink: &Uplink,
    ) -> Result<quinn::Connecting> {
        let local = uplink
            .ip
            .map(|ip| SocketAddr::new(ip, 0))
            .unwrap_or_else(|| wildcard(remote));
        ensure!(
            local.is_ipv4() == remote.is_ipv4(),
            "different address families"
        );
        let socket = socket(local, uplink.device.as_deref())?;
        let endpoint = {
            // Share a single receive worker across the WebTransport
            // stream paths. A full bulk flight can exceed a 1 MiB queue.
            let _scope = if let Some(slot) = &self.driver.receiver {
                // A low system limit calls for a dedicated reader even
                // if this socket is allowed a larger burst buffer. Leave
                // the busiest receive CPU free for network interrupts.
                let small = socket2::SockRef::from(&socket).recv_buffer_size()? <= 1 << 20;
                #[cfg(target_os = "linux")]
                if small {
                    let _ =
                        rustix::net::sockopt::set_socket_recv_buffer_size_force(&socket, 2 << 20);
                }
                if slot.get().is_none() {
                    let _ = slot.set(Receiver::client(ReceiverKind::Stream, small)?);
                }
                slot.get().and_then(Receiver::enter)
            } else {
                None
            };
            let endpoint = self.endpoint.clone();
            #[cfg(target_os = "linux")]
            let endpoint = {
                let mut cfg = endpoint;
                if cfg.get_max_udp_payload_size() == u64::from(MAX_PROBE)
                    && let Ok(limit) = route_payload(local, remote, uplink.device.as_deref())
                {
                    cfg.max_udp_payload_size(limit)?;
                }
                cfg
            };
            Endpoint::new(endpoint, None, socket, self.driver.clone())?
        };
        Ok(endpoint.connect_with(config.clone(), remote, name)?)
    }
}

enum Web {
    Prepared(
        web_transport_quinn::PreparedSession,
        Option<(Arc<wire::EarlyData>, bool)>,
    ),
    Qualified(Box<web_transport_quinn::Session>),
}

// Only HTTP/3 SETTINGS may precede WebTransport handshake confirmation.
pub struct Opening {
    web: Option<Web>,
    conn: Connection,
    early: Option<(quinn::ZeroRttAccepted, Arc<wire::EarlyData>)>,
}
impl Opening {
    // Compare both candidates after SETTINGS. Neither the primary
    // nor the backup sends credentials before it wins the race.
    pub async fn confirm_web(mut self) -> Result<Self> {
        self.web = Some(self.prepare_web().await?);
        Ok(self)
    }

    async fn prepare_web(&mut self) -> Result<Web> {
        if let Some(web) = self.web.take() {
            return Ok(web);
        }
        if let Some((accepted, stats)) = self.early.take() {
            // A timeout can consume a ticket without ever reaching CONNECT.
            // Count it as an attempt, never as an observed rejection.
            stats.attempt();
            let (prepared, result) =
                web_transport_quinn::Session::resume(self.conn.clone(), accepted).await?;
            Ok(Web::Prepared(prepared, Some((stats, result))))
        } else {
            let prepared = web_transport_quinn::PreparedSession::open(self.conn.clone()).await?;
            Ok(Web::Prepared(prepared, None))
        }
    }

    pub async fn transport(
        self,
        name: &str,
        secret: &str,
        request: wire::Request,
    ) -> Result<(web_transport_quinn::Session, wire::Reply)> {
        let (session, reply, _) = self
            .transport_with_open(name, secret, request, None)
            .await?;
        Ok((session, reply))
    }

    pub async fn transport_with_open(
        mut self,
        name: &str,
        secret: &str,
        request: wire::Request,
        first: Option<bytes::Bytes>,
    ) -> Result<(
        web_transport_quinn::Session,
        wire::Reply,
        Option<web_transport_quinn::RecvStream>,
    )> {
        let url = url::Url::parse(&format!(
            "https://{name}:{}/transport",
            self.conn.remote_address().port()
        ))?;
        let mut req = web_transport_quinn::proto::ConnectRequest::new(url);
        let mut auth = http::HeaderValue::from_str(&format!("Bearer {secret}"))?;
        auth.set_sensitive(true);
        req.headers.insert(http::header::AUTHORIZATION, auth);
        req.headers
            .insert("bp-admission", serde_json::to_string(&request)?.parse()?);
        let mut stage = "SETTINGS";
        timeout(Duration::from_secs(6), async {
            let (session, receipt) = match self.prepare_web().await? {
                Web::Qualified(session) => {
                    stage = "attach";
                    let mut tx = session.open_uni().await?;
                    tx.write_all(req.headers["bp-admission"].as_bytes()).await?;
                    tx.finish()?;
                    (*session, None)
                }
                Web::Prepared(prepared, outcome) => {
                    stage = "CONNECT";
                    let session = prepared.connect_with_stream(req, first).await?;
                    if let Some((stats, result)) = outcome {
                        stats.record(result);
                    }
                    session
                }
            };
            stage = "reply stream";
            let mut rx = session.accept_uni().await?;
            stage = "reply body";
            let data = rx.read_to_end(wire::MAX_CONTROL).await?;
            let reply = serde_json::from_slice(&data)?;
            ensure!(!matches!(reply, wire::Reply::Denied), "request refused");
            Ok((session, reply, receipt))
        })
        .await
        .with_context(|| format!("WebTransport {stage} timed out"))?
    }
    pub fn qualified(session: web_transport_quinn::Session) -> Self {
        Self {
            conn: Connection::clone(&session),
            early: None,
            web: Some(Web::Qualified(Box::new(session))),
        }
    }
    pub fn live(&self) -> bool {
        self.conn.close_reason().is_none()
    }
    pub fn ready(conn: Connection) -> Self {
        Self {
            conn,
            early: None,
            web: None,
        }
    }
    pub async fn exchange(
        self,
        secret: &str,
        request: wire::Request,
    ) -> Result<(Connection, wire::Reply)> {
        let Self { conn, early, .. } = self;
        let reply = wire::admit(&conn, secret, request, early).await?;
        Ok((conn, reply))
    }
}
pub fn is_web(conn: &Connection) -> bool {
    conn.handshake_data()
        .and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .is_some_and(|d| d.protocol.as_deref() == Some(H3))
}
pub async fn web(conn: Connection) -> Result<()> {
    let mut h3 = h3::server::Connection::new(h3_quinn::Connection::new(conn)).await?;
    while let Some(req) = h3.accept().await? {
        let (req, mut stream) = req.resolve_request().await?;
        let ok = req.method() == http::Method::GET && req.uri().path() == "/";
        let response = http::Response::builder()
            .status(if ok { 200 } else { 404 })
            .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .body(())?;
        stream.send_response(response).await?;
        if ok {
            stream
                .send_data(Bytes::from_static(
                    concat!("BraidPath ", env!("CARGO_PKG_VERSION"), "\n").as_bytes(),
                ))
                .await?;
        }
        stream.finish().await?;
    }
    Ok(())
}
pub async fn get(
    entrance: SocketAddr,
    name: String,
    ca: PathBuf,
    tls: WebTransportTls,
) -> Result<()> {
    let config = Dialer::chrome(
        &tls(WebTransportTrust::Origin {
            name: &name,
            ca: Some(&ca),
        })?,
        Traffic::Web,
    )?;
    let conn = config.dial(entrance, &name, &Uplink::default()).await?;
    let (mut driver, mut client) = h3::client::new(h3_quinn::Connection::new(conn)).await?;
    tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
    let mut stream = client
        .send_request(http::Request::get(format!("https://{name}/")).body(())?)
        .await?;
    // A complete response can race the optional frame written by finish.
    // STOP_SENDING(H3_NO_ERROR) only ends the request side (RFC 9114 §4.1).
    match stream.finish().await {
        Ok(())
        | Err(h3::error::StreamError::RemoteTerminate {
            code: h3::error::Code::H3_NO_ERROR,
            ..
        }) => {}
        Err(e) => return Err(e.into()),
    }
    let response = stream.recv_response().await?;
    ensure!(
        response.status().is_success(),
        "HTTP status {}",
        response.status()
    );
    while let Some(mut buf) = stream.recv_data().await? {
        print!(
            "{}",
            String::from_utf8_lossy(&buf.copy_to_bytes(buf.remaining()))
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receive_limit_accounts_for_the_ip_family_and_the_local_route() {
        let v4 = SocketAddr::from(([192, 0, 2, 1], 443));
        let v6 = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 443));
        assert_eq!(receive_payload(v4, 1500), 1472);
        assert_eq!(receive_payload(v4, 1492), 1464);
        assert_eq!(receive_payload(v6, 1500), 1452);
        assert_eq!(receive_payload(v6, 1280), 1232);
        assert_eq!(receive_payload(v4, 9000), MAX_PROBE);
        assert_eq!(receive_payload(v6, 1200), 1200);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn binds_both_families_to_the_named_interface() -> Result<()> {
        let index = std::num::NonZeroU32::new(nix::net::if_::if_nametoindex("lo0")?);
        let v4 = Socket::from(socket("0.0.0.0:0".parse()?, Some("lo0"))?);
        let v6 = Socket::from(socket("[::]:0".parse()?, Some("lo0"))?);
        assert_eq!(v4.device_index_v4()?, index);
        assert_eq!(v6.device_index_v6()?, index);
        check_interface("lo0")?;
        assert!(check_interface("bp-no-link").is_err());
        assert!(socket("0.0.0.0:0".parse()?, Some("bp-no-link")).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn dedicated_stream_dials_omit_the_client_cid() -> Result<()> {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
        for (traffic, h3, empty) in [
            (Traffic::Stream, true, true),
            (Traffic::Stream, false, true),
            (Traffic::Datagram { game: false }, true, false),
            (Traffic::Web, true, false),
        ] {
            let dial = Dialer::with_protocol(&cert.cert.pem(), traffic, h3)?;
            let receiver = udp("127.0.0.1:0".parse()?)?;
            let remote = receiver.local_addr()?;
            let start = || dial.start(remote, "localhost", &Uplink::default());
            let _first = start()?;
            let _second = start()?;
            assert_eq!(
                dial.driver
                    .receiver
                    .as_ref()
                    .and_then(|r| r.get())
                    .is_some(),
                h3 && traffic == Traffic::Stream
            );
            let mut buf = [0; 2048];
            let mut ports = std::collections::HashSet::new();
            timeout(Duration::from_secs(2), async {
                while ports.len() < 2 {
                    let (n, from) = receiver.recv_from(&mut buf).await?;
                    // Initial long header: flags, version, then two length-prefixed IDs.
                    let dcid = buf[5] as usize;
                    assert!(dcid >= 8 && n > 6 + dcid);
                    assert_eq!(buf[6 + dcid] == 0, empty);
                    ports.insert(from.port());
                }
                Ok::<_, std::io::Error>(())
            })
            .await??;
        }
        Ok(())
    }

    #[tokio::test]
    async fn small_socket_uses_a_separate_driver_and_shuts_down_in_async_context() -> Result<()> {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
        let dialer = Dialer::new(&cert.cert.pem(), Traffic::Stream)?;
        let id = credentials::Identity {
            cert: cert.cert.pem(),
            key: cert.signing_key.serialize_pem(),
            token: String::new(),
        };
        let socket = socket("127.0.0.1:0".parse()?, None)?;
        socket2::SockRef::from(&socket).set_recv_buffer_size(64 << 10)?;
        let listener = listen(socket, server_tls(&id.cert, &id.key)?, false)?;
        assert!(listener._receiver.0.is_some());
        let addr = listener.endpoint.local_addr()?;
        let uplink = Uplink::default();
        let (client, server) = timeout(Duration::from_secs(5), async {
            tokio::try_join!(dialer.dial(addr, "localhost", &uplink), async {
                Ok(listener.endpoint.accept().await.context("closed")?.await?)
            })
        })
        .await??;
        client.send_datagram(bytes::Bytes::from_static(b"one"))?;
        assert_eq!(
            timeout(Duration::from_secs(2), server.read_datagram()).await??,
            &b"one"[..]
        );
        drop((server, client, listener));
        Ok(())
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn only_one_dominant_network_cpu_is_excluded() {
        let header = " CPU0 CPU1 CPU4 CPU5\n  TIMER: 12 32100 53 78\n NET_RX:";
        assert_eq!(receive_cpu(&format!("{header} 10 0 4000 400")), Some(4));
        assert_eq!(receive_cpu(&format!("{header} 2000 1800 1000 400")), None);
        assert_eq!(receive_cpu(&format!("{header} 12 0 0 0")), None);
        assert_eq!(receive_cpu(""), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn receivers_use_disjoint_inherited_cpus_only_when_there_is_room() {
        use rustix::thread::CpuSet;
        let mut allowed = CpuSet::new();
        for i in [1, 3, 4, 6] {
            allowed.set(i);
        }
        let datagram = receiver_cpus(allowed, 4, ReceiverKind::Datagram).unwrap();
        let stream = receiver_cpus(allowed, 4, ReceiverKind::Stream).unwrap();
        assert_eq!(datagram.count(), 1);
        assert!(datagram.is_set(1));
        assert_eq!(stream.count(), 2);
        assert!(stream.is_set(3) && stream.is_set(6));
        assert!(receiver_cpus(allowed, 0, ReceiverKind::Stream).is_none());
        allowed.unset(6);
        assert!(receiver_cpus(allowed, 4, ReceiverKind::Datagram).is_none());
    }

    #[tokio::test]
    async fn stream_receiver_lives_until_the_last_connection_closes() -> Result<()> {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
        let dialer = Dialer::with_protocol(&cert.cert.pem(), Traffic::Stream, true)?;
        // Exercise the small-queue path even on a host with large buffers.
        dialer
            .driver
            .receiver
            .as_ref()
            .unwrap()
            .set(Receiver::new(true)?)
            .unwrap();
        let driver = Arc::downgrade(&dialer.driver);
        let listener = listen(
            socket("127.0.0.1:0".parse()?, None)?,
            server_tls(&cert.cert.pem(), &cert.signing_key.serialize_pem())?,
            true,
        )?;
        let addr = listener.endpoint.local_addr()?;
        let uplink = Uplink::default();
        let (client, server) = timeout(Duration::from_secs(5), async {
            tokio::try_join!(dialer.dial(addr, "localhost", &uplink), async {
                Ok(listener.endpoint.accept().await.context("closed")?.await?)
            })
        })
        .await??;
        drop(dialer);
        server.send_datagram(bytes::Bytes::from_static(b"after dial"))?;
        let received = timeout(Duration::from_secs(2), client.read_datagram()).await??;
        assert_eq!(received, &b"after dial"[..]);
        drop((server, client, listener));
        timeout(Duration::from_secs(3), async {
            while driver.strong_count() > 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await?;
        Ok(())
    }
    #[tokio::test]
    async fn first_stream_follows_settings_without_waiting_for_connect_reply() -> Result<()> {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
        let id = credentials::Identity {
            cert: cert.cert.pem(),
            key: cert.signing_key.serialize_pem(),
            token: String::new(),
        };
        let dial = Dialer::with_protocol(&id.cert, Traffic::Stream, true)?;
        let original = server("127.0.0.1:0".parse()?, &id)?;
        let restarted = server("127.0.0.1:0".parse()?, &id)?;
        for (listener, attempt) in [(&original, false), (&original, true), (&restarted, true)] {
            let addr = listener.endpoint.local_addr()?;
            let client = async {
                let opening = dial.open(addr, "localhost", &Uplink::default()).await?;
                assert_eq!(opening.early.is_some(), attempt);
                let (session, reply, rx) = opening
                    .transport_with_open(
                        "localhost",
                        "test",
                        wire::Request::Attach {
                            route: 1,
                            group: [9; 16],
                            game: false,
                            standby: false,
                        },
                        Some(Bytes::from_static(b"first")),
                    )
                    .await?;
                assert!(matches!(reply, wire::Reply::Attached { .. }));
                assert_eq!(rx.context("missing receipt")?.read_to_end(1).await?, [1]);
                Ok::<_, anyhow::Error>(session)
            };
            let peer = async {
                let conn = listener.endpoint.accept().await.context("no peer")?.await?;
                let req = web_transport_quinn::Request::accept(conn.clone()).await?;
                // Withhold the HTTP response until the stream has arrived. The
                // first request uses stream ID 0, followed by the app stream.
                let (mut tx, mut rx) = conn.accept_bi().await?;
                assert!(!rx.is_0rtt());
                assert_eq!(rx.read_to_end(32).await?, b"\x40\x41\x00first");
                let session = req.ok().await?;
                let mut reply = session.open_uni().await?;
                reply
                    .write_all(&serde_json::to_vec(&wire::Reply::Attached {
                        epoch: [2; 16],
                        queue_packets: 0,
                    })?)
                    .await?;
                reply.finish()?;
                tx.write_all(&[1]).await?;
                tx.finish()?;
                Ok::<_, anyhow::Error>(session)
            };
            timeout(Duration::from_secs(4), async {
                tokio::try_join!(client, peer)
            })
            .await??;
        }
        assert_eq!(
            dial.early_data.status(),
            serde_json::json!({"attempted":2,"accepted":1,"rejected":1})
        );
        Ok(())
    }

    #[tokio::test]
    async fn cold_then_early_then_rejected_admission() -> Result<()> {
        for traffic in [
            Traffic::Stream,
            Traffic::Game,
            Traffic::Datagram { game: false },
            Traffic::Datagram { game: true },
        ] {
            let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
            let id = credentials::Identity {
                cert: cert.cert.pem(),
                key: cert.signing_key.serialize_pem(),
                token: String::new(),
            };
            let dial = Dialer::new(&id.cert, traffic)?;
            let original = server("127.0.0.1:0".parse()?, &id)?;
            // Same identity but a fresh ticket store, as after restart.
            let restarted = server("127.0.0.1:0".parse()?, &id)?;
            for (listener, attempt, early) in [
                (&original, false, false),
                (&original, true, true),
                (&restarted, true, false),
            ] {
                let addr = listener.endpoint.local_addr()?;
                let client = async {
                    let opening = dial.open(addr, "localhost", &Uplink::default()).await?;
                    assert_eq!(opening.early.is_some(), attempt);
                    let (conn, reply) = opening
                        .exchange(
                            "test",
                            wire::Request::Attach {
                                group: [1; 16],
                                game: matches!(
                                    traffic,
                                    Traffic::Game | Traffic::Datagram { game: true }
                                ),
                                route: 1,
                                standby: false,
                            },
                        )
                        .await?;
                    assert!(matches!(reply, wire::Reply::Attached { .. }));
                    // A normal stream follows the admission exactly once.
                    let mut tx = conn.open_uni().await?;
                    tx.write_all(b"payload").await?;
                    tx.finish()?;
                    tx.stopped().await?;
                    Ok::<_, anyhow::Error>(conn)
                };
                let peer = async {
                    let incoming = listener
                        .endpoint
                        .accept()
                        .await
                        .context("no peer")?
                        .accept()?;
                    let (conn, done) = incoming
                        .into_0rtt()
                        .map_err(|_| anyhow::anyhow!("incoming"))?;
                    let (mut tx, mut rx) = conn.accept_bi().await?;
                    assert_eq!(rx.is_0rtt(), early);
                    let hello: wire::Hello = wire::read(&mut rx, 4096).await?;
                    assert!(matches!(hello.request, wire::Request::Attach { .. }));
                    wire::send(
                        &mut tx,
                        &wire::Reply::Attached {
                            epoch: [2; 16],
                            queue_packets: 0,
                        },
                    )
                    .await?;
                    done.await;
                    let mut data = conn.accept_uni().await?;
                    assert_eq!(data.read_to_end(16).await?, b"payload");
                    assert!(
                        timeout(Duration::from_millis(20), conn.accept_bi())
                            .await
                            .is_err()
                    );
                    Ok::<_, anyhow::Error>(conn)
                };
                timeout(Duration::from_secs(4), async {
                    tokio::try_join!(client, peer)
                })
                .await??;
            }
            assert_eq!(
                dial.early_data.status(),
                serde_json::json!({"attempted":2,"accepted":1,"rejected":1})
            );
        }
        Ok(())
    }
}
