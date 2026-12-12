use anyhow::{Context, Result, ensure};
use quinn::{
    ClientConfig, Endpoint, ServerConfig, TransportConfig,
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use socket2::{Domain, Protocol, Socket, Type};
use std::{fs, io::BufReader, net::SocketAddr, path::Path, sync::Arc, time::Duration};
use tracing::{info, warn};

mod tickets;

pub const MIN_DATAGRAM_SEND_BUFFER_BYTES: usize = 1200;
pub const DEFAULT_DATAGRAM_SEND_BUFFER_BYTES: usize = MIN_DATAGRAM_SEND_BUFFER_BYTES;
pub const MAX_DATAGRAM_SEND_BUFFER_BYTES: usize = 76_800;
const PROXY_SOCKET_BUFFER_BYTES: usize = 8 * 1024 * 1024;

/// Low-frequency native counters for active proxy transports. Payload and
/// retransmission bytes are deliberately separate from application goodput.
pub(crate) struct ProxyTelemetry {
    at: std::time::Instant,
    connection: Option<usize>,
    sent: u64,
    received: u64,
}
impl Default for ProxyTelemetry {
    fn default() -> Self {
        Self {
            at: std::time::Instant::now(),
            connection: None,
            sent: 0,
            received: 0,
        }
    }
}
impl ProxyTelemetry {
    pub(crate) fn report(&mut self, conn: &quinn::Connection, side: &'static str, exit: &str) {
        let id = conn.stable_id();
        let now = std::time::Instant::now();
        if self.connection == Some(id) && now.duration_since(self.at) < Duration::from_secs(5) {
            return;
        }
        let stats = conn.stats();
        if self.connection != Some(id) {
            self.sent = 0;
            self.received = 0;
        }
        let traffic = stats
            .udp_tx
            .bytes
            .saturating_sub(self.sent)
            .saturating_add(stats.udp_rx.bytes.saturating_sub(self.received));
        self.at = now;
        self.connection = Some(id);
        self.sent = stats.udp_tx.bytes;
        self.received = stats.udp_rx.bytes;
        if traffic < 64 * 1024 {
            return;
        }
        tracing::info!(
            side, exit, connection = id, peer = %conn.remote_address(),
            rtt_us = stats.path.rtt.as_micros() as u64, cwnd = stats.path.cwnd,
            sent_packets = stats.path.sent_packets, lost_packets = stats.path.lost_packets,
            lost_bytes = stats.path.lost_bytes, congestion_events = stats.path.congestion_events,
            udp_tx_bytes = stats.udp_tx.bytes, udp_rx_bytes = stats.udp_rx.bytes,
            pacing_bps = conn.congestion_state().metrics().pacing_rate,
            "proxy transport counters"
        );
    }
}

pub(crate) fn datagram_socket_buffers(socket: socket2::SockRef<'_>, scope: &'static str) {
    // Some platforms reject oversized requests; others accept and clamp them.
    // Leave the platform's buffer intact if even a 1 MiB request is refused.
    let request = |set: &dyn Fn(usize) -> std::io::Result<()>| {
        let mut requested = PROXY_SOCKET_BUFFER_BYTES;
        while set(requested).is_err() && requested > 1024 * 1024 {
            requested /= 2;
        }
    };
    request(&|bytes| socket.set_recv_buffer_size(bytes));
    request(&|bytes| socket.set_send_buffer_size(bytes));
    // Record what the OS granted so host-wide UDP drop counters can be
    // compared with this socket's actual limits.
    tracing::info!(
        scope,
        receive = ?socket.recv_buffer_size().ok(),
        send = ?socket.send_buffer_size().ok(),
        "UDP socket buffers"
    );
}

/// Server resumption tickets held for 0-RTT; each is single use.
const SERVER_TICKETS: usize = 4096;
/// Tickets per handshake. Every attempt spends one, including attempts that
/// fail during an outage, and a client keeps at most eight per server.
const TICKETS_PER_HANDSHAKE: usize = 4;
/// Kernel receive buffer requested for endpoint sockets. A bulk path arrives
/// in paced bursts near line rate; the platform default (768 KiB on macOS)
/// holds a few milliseconds of them, so a short scheduling gap drops
/// datagrams that the peer then counts as path loss.
const SOCKET_RECEIVE_BUFFER_BYTES: usize = 8 * 1024 * 1024;
/// Smallest request worth making when the platform refuses a larger one.
const MIN_SOCKET_RECEIVE_BUFFER_BYTES: usize = 1024 * 1024;

pub(crate) fn enlarge_receive_buffer(socket: socket2::SockRef<'_>) {
    static LIMITED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    let mut bytes = SOCKET_RECEIVE_BUFFER_BYTES;
    while socket.set_recv_buffer_size(bytes).is_err() && bytes > MIN_SOCKET_RECEIVE_BUFFER_BYTES {
        bytes /= 2;
    }
    let granted = socket.recv_buffer_size().ok();
    // Linux reports twice the granted payload space.
    if granted.is_some_and(|granted| granted < MIN_SOCKET_RECEIVE_BUFFER_BYTES)
        && !LIMITED.swap(true, std::sync::atomic::Ordering::Relaxed)
    {
        warn!(
            requested = bytes,
            granted,
            "UDP receive buffer is small; bursts may be dropped (raise net.core.rmem_max on Linux)"
        );
    }
    tracing::debug!(requested = bytes, granted, "UDP receive buffer");
}

fn client_crypto(ca: &Path) -> Result<Arc<QuicClientConfig>> {
    type Configs = Vec<(Vec<CertificateDer<'static>>, Arc<QuicClientConfig>)>;
    static CONFIGS: std::sync::Mutex<Configs> = std::sync::Mutex::new(Vec::new());
    let certificates = certificates(ca)?;
    let mut configs = CONFIGS.lock().expect("client TLS configurations");
    if let Some((_, config)) = configs.iter().find(|(c, _)| *c == certificates) {
        return Ok(config.clone());
    }
    let mut roots = rustls::RootCertStore::empty();
    for cert in certificates.iter().cloned() {
        roots.add(cert)?;
    }
    let mut tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.enable_early_data = true;
    let config = Arc::new(QuicClientConfig::try_from(tls)?);
    configs.push((certificates, config.clone()));
    Ok(config)
}

pub fn token(path: &Path) -> Result<String> {
    let s = fs::read_to_string(path).context("read token file")?;
    let s = s.trim();
    ensure!(
        s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()),
        "token must contain 64 hexadecimal characters"
    );
    Ok(s.to_owned())
}
pub fn certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let mut r = BufReader::new(fs::File::open(path)?);
    let certs = rustls_pemfile::certs(&mut r).collect::<std::io::Result<Vec<_>>>()?;
    ensure!(!certs.is_empty(), "empty certificate file");
    Ok(certs)
}
fn key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    rustls_pemfile::private_key(&mut BufReader::new(fs::File::open(path)?))?
        .context("missing private key")
}
/// BBR is an experimental implementation in the pinned Quinn release.
#[derive(Clone, Copy, Debug, Default, clap::ValueEnum)]
pub enum Congestion {
    #[default]
    Bbr,
    Cubic,
}

/// Explicit peer ACK-frequency requests for controlled directional comparisons.
/// The default preserves Quinn's existing behavior. Native recovery and BBR are
/// unchanged, and the peer can clamp or decline an extension request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum AckRequest {
    #[default]
    Unchanged,
    EveryTwo,
    EveryEight,
}
impl AckRequest {
    /// (ack-eliciting threshold, maximum requested delay ms, reordering threshold).
    pub fn request(self) -> Option<(u32, u64, u32)> {
        match self {
            Self::Unchanged => None,
            Self::EveryTwo => Some((1, 10, 2)),
            Self::EveryEight => Some((7, 10, 2)),
        }
    }

    pub fn apply(self, transport: &mut TransportConfig) {
        if let Some((threshold, delay, reorder)) = self.request() {
            let mut request = quinn::AckFrequencyConfig::default();
            request.ack_eliciting_threshold(threshold.into());
            request.max_ack_delay(Some(Duration::from_millis(delay)));
            request.reordering_threshold(reorder.into());
            transport.ack_frequency_config(Some(request));
        }
    }
}
pub fn config(congestion: Congestion) -> TransportConfig {
    let mut t = TransportConfig::default();
    match congestion {
        Congestion::Bbr => {
            t.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
        }
        Congestion::Cubic => {
            t.congestion_controller_factory(Arc::new(quinn::congestion::CubicConfig::default()));
        }
    }
    t.max_concurrent_bidi_streams(16u32.into());
    t.max_concurrent_uni_streams(8u32.into());
    t.datagram_receive_buffer_size(Some(256 * 1200));
    // Quinn cannot expire individual queued datagrams. Keep at most one maximum-
    // size BraidPath record (or a few small ones) beyond the application deadline
    // queue. This bounds hidden bytes, not residence time on a stalled path.
    t.datagram_send_buffer_size(DEFAULT_DATAGRAM_SEND_BUFFER_BYTES);
    t.max_idle_timeout(Some(
        Duration::from_secs(15)
            .try_into()
            .expect("constant timeout"),
    ));
    t.keep_alive_interval(Some(Duration::from_secs(3)));
    t.send_window(256 * 1024);
    t.receive_window((256u32 * 1024).into());
    t.stream_receive_window((16u32 * 1024).into());
    t
}

fn configure_endpoint(transport: &mut TransportConfig, native: bool) -> quinn::EndpointConfig {
    let mut endpoint = quinn::EndpointConfig::default();
    if native {
        transport.receive_window(super::tunnel::NATIVE_RETURN_WINDOW.into());
        transport.stream_receive_window(super::tunnel::NATIVE_RETURN_WINDOW.into());

        // Keep the normal Ethernet search intact. Each direction must confirm
        // the larger payload across the entire path before sending data at it.
        let limit = super::relay::MAX_DATAGRAM_BYTES;
        endpoint.max_udp_payload_size(limit).expect("relay MTU");
        let mut discovery = quinn::MtuDiscoveryConfig::default();
        discovery.extra_probe(limit);
        transport.mtu_discovery_config(Some(discovery));
    }
    endpoint
}

pub fn server(
    bind: SocketAddr,
    cert: &Path,
    key_path: &Path,
    congestion: Congestion,
) -> Result<Endpoint> {
    server_with_datagram_buffer(
        bind,
        cert,
        key_path,
        congestion,
        DEFAULT_DATAGRAM_SEND_BUFFER_BYTES,
    )
}

/// Server-side outgoing buffer for bounded reverse-direction measurements.
/// Bytes include Quinn metadata and do not bound datagram residence time.
pub fn server_with_datagram_buffer(
    bind: SocketAddr,
    cert: &Path,
    key_path: &Path,
    congestion: Congestion,
    datagram_send_buffer_bytes: usize,
) -> Result<Endpoint> {
    server_with_ack_request(
        bind,
        cert,
        key_path,
        congestion,
        datagram_send_buffer_bytes,
        AckRequest::Unchanged,
    )
}

pub fn server_tls(cert: &Path, key_path: &Path) -> Result<rustls::ServerConfig> {
    let mut tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certificates(cert)?, key(key_path)?)?;
    tls.alpn_protocols = vec![b"h3".to_vec(), super::tunnel::STREAM_ALPN.to_vec()];
    // 0-RTT. rustls accepts early data only with stateful resumption and takes
    // each ticket out of this store on use, so a replayed first flight cannot
    // have its early data accepted again. A restart forgets every ticket
    // unless the store is a journal (see `persistent_server_tls`).
    tls.max_early_data_size = u32::MAX;
    tls.session_storage = rustls::server::ServerSessionMemoryCache::new(SERVER_TICKETS);
    tls.send_tls13_tickets = TICKETS_PER_HANDSHAKE;
    Ok(tls)
}

pub fn persistent_server_tls(
    cert: &Path,
    key_path: &Path,
    journal: &Path,
) -> Result<rustls::ServerConfig> {
    let mut tls = server_tls(cert, key_path)?;
    let identity = certificates(cert)?.swap_remove(0);
    let store = tickets::Journal::open(journal, &identity, SERVER_TICKETS)?;
    info!(path = %journal.display(), tickets = store.len(), "resumption tickets loaded");
    tls.session_storage = Arc::new(store);
    Ok(tls)
}

pub fn server_with_ack_request(
    bind: SocketAddr,
    cert: &Path,
    key_path: &Path,
    congestion: Congestion,
    datagram_send_buffer_bytes: usize,
    ack_request: AckRequest,
) -> Result<Endpoint> {
    server_with_proxy(
        bind,
        cert,
        key_path,
        congestion,
        datagram_send_buffer_bytes,
        ack_request,
        false,
    )
}

pub(crate) fn server_with_proxy(
    bind: SocketAddr,
    cert: &Path,
    key_path: &Path,
    congestion: Congestion,
    datagram_send_buffer_bytes: usize,
    ack_request: AckRequest,
    proxy: bool,
) -> Result<Endpoint> {
    server_with_session_config(
        bind,
        cert,
        key_path,
        congestion,
        datagram_send_buffer_bytes,
        ack_request,
        proxy,
        None,
        false,
        false,
    )
}

/// Combine aggregate-session tickets with the independently authenticated proxy.
#[allow(clippy::too_many_arguments)]
pub(crate) fn server_with_session_config(
    bind: SocketAddr,
    cert: &Path,
    key_path: &Path,
    congestion: Congestion,
    datagram_send_buffer_bytes: usize,
    ack_request: AckRequest,
    proxy: bool,
    tickets: Option<&Path>,
    dual_stack: bool,
    native_stream: bool,
) -> Result<Endpoint> {
    ensure!(
        (MIN_DATAGRAM_SEND_BUFFER_BYTES..=MAX_DATAGRAM_SEND_BUFFER_BYTES)
            .contains(&datagram_send_buffer_bytes),
        "datagram send buffer must be 1200..76800 bytes"
    );
    let mut tls = match tickets {
        Some(journal) => persistent_server_tls(cert, key_path, journal).or_else(|error| {
            warn!(error = %format!("{error:#}"), "resumption tickets kept in memory only");
            server_tls(cert, key_path)
        })?,
        None => server_tls(cert, key_path)?,
    };
    // Native proxy requests retain their handshake and authentication boundary.
    // Aggregate sessions opt into early data only with their ticket journal.
    if proxy || tickets.is_none() {
        tls.max_early_data_size = 0;
    }
    let mut conf = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    let mut transport = config(congestion);
    transport.datagram_send_buffer_size(datagram_send_buffer_bytes);
    ack_request.apply(&mut transport);
    let endpoint_config = configure_endpoint(&mut transport, native_stream);
    conf.transport_config(Arc::new(transport));
    let socket = if dual_stack {
        let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_only_v6(false)?;
        socket.bind(&bind.into())?;
        socket.into()
    } else {
        std::net::UdpSocket::bind(bind)?
    };
    if proxy {
        datagram_socket_buffers(socket2::SockRef::from(&socket), "proxy");
    } else {
        enlarge_receive_buffer(socket2::SockRef::from(&socket));
    }
    Ok(Endpoint::new(
        endpoint_config,
        Some(conf),
        socket,
        Arc::new(quinn::TokioRuntime),
    )?)
}
pub fn client(
    remote: SocketAddr,
    ca: &Path,
    interface: Option<&str>,
    congestion: Congestion,
) -> Result<Endpoint> {
    client_bound(remote, ca, interface, congestion, None)
}

pub fn client_bound(
    remote: SocketAddr,
    ca: &Path,
    interface: Option<&str>,
    congestion: Congestion,
    bind: Option<SocketAddr>,
) -> Result<Endpoint> {
    client_bound_with_datagram_buffer(
        remote,
        ca,
        interface,
        congestion,
        bind,
        DEFAULT_DATAGRAM_SEND_BUFFER_BYTES,
    )
}

/// Bounded outgoing datagram memory for controlled measurements. This includes
/// Quinn metadata and does not guarantee a maximum datagram residence time.
pub fn client_bound_with_datagram_buffer(
    remote: SocketAddr,
    ca: &Path,
    interface: Option<&str>,
    congestion: Congestion,
    bind: Option<SocketAddr>,
    datagram_send_buffer_bytes: usize,
) -> Result<Endpoint> {
    client_bound_with_ack_request(
        remote,
        ca,
        interface,
        congestion,
        bind,
        datagram_send_buffer_bytes,
        AckRequest::Unchanged,
    )
}

/// A client endpoint requesting the peer ACK cadence for aggregate uploads.
pub fn client_bound_with_ack_request(
    remote: SocketAddr,
    ca: &Path,
    interface: Option<&str>,
    congestion: Congestion,
    bind: Option<SocketAddr>,
    datagram_send_buffer_bytes: usize,
    ack_request: AckRequest,
) -> Result<Endpoint> {
    client_bound_with_session_alpn(
        remote,
        ca,
        interface,
        congestion,
        bind,
        datagram_send_buffer_bytes,
        ack_request,
        false,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn client_bound_with_session_alpn(
    remote: SocketAddr,
    ca: &Path,
    interface: Option<&str>,
    congestion: Congestion,
    bind: Option<SocketAddr>,
    datagram_send_buffer_bytes: usize,
    ack_request: AckRequest,
    stream_transport: bool,
    native_return: bool,
) -> Result<Endpoint> {
    client_with_alpn_and_ack(
        remote,
        ca,
        interface,
        congestion,
        bind,
        datagram_send_buffer_bytes,
        if stream_transport {
            super::tunnel::STREAM_ALPN
        } else {
            b"h3"
        },
        ack_request,
        native_return,
    )
}

#[cfg(test)]
fn client_with_alpn(
    remote: SocketAddr,
    ca: &Path,
    interface: Option<&str>,
    congestion: Congestion,
    bind: Option<SocketAddr>,
    datagram_send_buffer_bytes: usize,
    alpn: &[u8],
) -> Result<Endpoint> {
    client_with_alpn_and_ack(
        remote,
        ca,
        interface,
        congestion,
        bind,
        datagram_send_buffer_bytes,
        alpn,
        AckRequest::Unchanged,
        false,
    )
}

#[cfg(target_os = "linux")]
pub(crate) fn interface_index(name: &str) -> Option<u32> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return None;
    }
    let path = Path::new("/sys/class/net").join(name).join("ifindex");
    fs::read_to_string(path)
        .ok()?
        .trim()
        .parse::<u32>()
        .ok()
        .filter(|&index| index != 0)
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn interface_index(_name: &str) -> Option<u32> {
    None
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum RouteQuality {
    Preferred,
    Degraded,
    Unusable,
}

fn bind_udp_device(socket: &Socket, remote: SocketAddr, name: &str, log_macos: bool) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let _ = (remote, log_macos);
        socket
            .bind_device(Some(name.as_bytes()))
            .with_context(|| format!("bind interface {name}"))?;
    }
    #[cfg(target_os = "macos")]
    {
        // Darwin binds this socket without changing system routes or proxies.
        let index: std::num::NonZeroU32 = name
            .strip_prefix("ifindex:")
            .context("macOS interface must be ifindex:<nonzero index>")?
            .parse()
            .context("invalid macOS interface index")?;
        if remote.is_ipv4() {
            socket
                .bind_device_by_index_v4(Some(index))
                .with_context(|| format!("bind IPv4 endpoint to interface {name}"))?;
            ensure!(
                socket.device_index_v4()? == Some(index),
                "IPv4 interface binding not retained"
            );
        } else {
            socket
                .bind_device_by_index_v6(Some(index))
                .with_context(|| format!("bind IPv6 endpoint to interface {name}"))?;
            ensure!(
                socket.device_index_v6()? == Some(index),
                "IPv6 interface binding not retained"
            );
        }
        if log_macos {
            tracing::info!(
                interface = name,
                interface_index = index.get(),
                "endpoint interface binding verified"
            );
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (socket, remote, log_macos);
        anyhow::bail!(
            "explicit interface binding is currently supported only on Linux and macOS: {name}"
        );
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    Ok(())
}

pub(crate) fn classify_source_for_remote(
    local: std::net::IpAddr,
    remote: std::net::IpAddr,
    interface_bound: bool,
) -> RouteQuality {
    if !super::proxy::permitted(remote, false) {
        return RouteQuality::Preferred;
    }
    match (local, remote) {
        (std::net::IpAddr::V6(src), std::net::IpAddr::V6(_)) => {
            if src.is_unspecified() || src.is_loopback() || src.is_unicast_link_local() {
                RouteQuality::Unusable
            } else if src.is_unique_local() {
                if interface_bound {
                    // Explicit WAN uplink fell back to a LAN/VPN ULA address
                    // because the bound interface has no global IPv6 prefix.
                    RouteQuality::Unusable
                } else {
                    // Unbound hosts behind a transparent proxy may still reach
                    // public IPv6 via ULA, but prefer global IPv4 when available.
                    RouteQuality::Degraded
                }
            } else {
                RouteQuality::Preferred
            }
        }
        (std::net::IpAddr::V4(src), std::net::IpAddr::V4(_)) => {
            if src.is_unspecified() || src.is_loopback() || src.is_link_local() {
                RouteQuality::Unusable
            } else {
                RouteQuality::Preferred
            }
        }
        _ => RouteQuality::Unusable,
    }
}

/// Pure kernel FIB + source-address-selection check (sends zero packets).
pub(crate) fn route_quality(
    remote: SocketAddr,
    interface: Option<&str>,
    bind: Option<SocketAddr>,
) -> RouteQuality {
    if let Some(bind) = bind
        && bind.is_ipv4() != remote.is_ipv4()
    {
        return RouteQuality::Unusable;
    }
    let Ok(socket) = Socket::new(
        if remote.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        },
        Type::DGRAM,
        Some(Protocol::UDP),
    ) else {
        return RouteQuality::Unusable;
    };
    if let Some(name) = interface
        && bind_udp_device(&socket, remote, name, false).is_err()
    {
        return RouteQuality::Unusable;
    }
    if let Some(bind) = bind
        && socket.bind(&bind.into()).is_err()
    {
        return RouteQuality::Unusable;
    }
    if socket.connect(&remote.into()).is_err() {
        return RouteQuality::Unusable;
    }
    let Some(local) = socket
        .local_addr()
        .ok()
        .and_then(|address| address.as_socket())
    else {
        return RouteQuality::Unusable;
    };
    classify_source_for_remote(local.ip(), remote.ip(), interface.is_some())
}

#[allow(clippy::too_many_arguments)]
fn client_with_alpn_and_ack(
    remote: SocketAddr,
    ca: &Path,
    interface: Option<&str>,
    congestion: Congestion,
    bind: Option<SocketAddr>,
    datagram_send_buffer_bytes: usize,
    alpn: &[u8],
    ack_request: AckRequest,
    native_return: bool,
) -> Result<Endpoint> {
    ensure!(
        (MIN_DATAGRAM_SEND_BUFFER_BYTES..=MAX_DATAGRAM_SEND_BUFFER_BYTES)
            .contains(&datagram_send_buffer_bytes),
        "datagram send buffer must be 1200..76800 bytes"
    );
    let crypto = if alpn == b"h3" {
        client_crypto(ca)?
    } else {
        let mut roots = rustls::RootCertStore::empty();
        for cert in certificates(ca)? {
            roots.add(cert)?;
        }
        let mut tls = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![alpn.to_vec()];
        tls.enable_early_data = false;
        Arc::new(QuicClientConfig::try_from(tls)?)
    };
    let mut conf = ClientConfig::new(crypto);
    let mut transport = config(congestion);
    transport.datagram_send_buffer_size(datagram_send_buffer_bytes);
    ack_request.apply(&mut transport);
    let endpoint_config = configure_endpoint(&mut transport, native_return);
    conf.transport_config(Arc::new(transport));
    let s = Socket::new(
        if remote.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        },
        Type::DGRAM,
        Some(Protocol::UDP),
    )?;
    if let Some(name) = interface {
        bind_udp_device(&s, remote, name, true)?;
    }
    let bind: SocketAddr = bind.unwrap_or(
        if remote.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        }
        .parse()?,
    );
    ensure!(
        bind.is_ipv4() == remote.is_ipv4(),
        "path bind address family differs from entrance"
    );
    s.bind(&bind.into())?;
    s.set_nonblocking(true)?;
    if alpn == super::tunnel::STREAM_ALPN {
        datagram_socket_buffers(socket2::SockRef::from(&s), "proxy");
    } else {
        enlarge_receive_buffer(socket2::SockRef::from(&s));
    }
    let mut endpoint = Endpoint::new(
        endpoint_config,
        None,
        s.into(),
        Arc::new(quinn::TokioRuntime),
    )?;
    endpoint.set_default_client_config(conf);
    Ok(endpoint)
}

pub fn initialize(dir: &Path, name: &str) -> Result<()> {
    ensure!(
        !dir.exists(),
        "identity directory already exists; refusing to replace credentials"
    );
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    let cert = rcgen::generate_simple_self_signed(vec![name.to_owned()])?;
    fs::write(dir.join("cert.pem"), cert.cert.pem())?;
    fs::write(dir.join("key.pem"), cert.signing_key.serialize_pem())?;
    let secret: [u8; 32] = rand::random();
    fs::write(dir.join("token"), hex(&secret))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for p in ["key.pem", "token"] {
            fs::set_permissions(dir.join(p), fs::Permissions::from_mode(0o600))?;
        }
    }
    Ok(())
}
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|v| format!("{v:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn aggregate_stream_endpoints_negotiate_their_own_protocol() {
        let temp = tempfile::tempdir().unwrap();
        let identity = temp.path().join("identity");
        initialize(&identity, "localhost").unwrap();
        let server = server(
            "127.0.0.1:0".parse().unwrap(),
            &identity.join("cert.pem"),
            &identity.join("key.pem"),
            Congestion::Bbr,
        )
        .unwrap();
        let address = server.local_addr().unwrap();
        for stream_transport in [false, true] {
            let client = client_bound_with_session_alpn(
                address,
                &identity.join("cert.pem"),
                None,
                Congestion::Bbr,
                None,
                DEFAULT_DATAGRAM_SEND_BUFFER_BYTES,
                AckRequest::Unchanged,
                stream_transport,
                false,
            )
            .unwrap();
            let (outgoing, incoming) = tokio::time::timeout(Duration::from_secs(3), async {
                tokio::join!(client.connect(address, "localhost").unwrap(), async {
                    server.accept().await.unwrap().await
                })
            })
            .await
            .unwrap();
            let outgoing = outgoing.unwrap();
            let incoming = incoming.unwrap();
            let expected = if stream_transport {
                super::super::tunnel::STREAM_ALPN
            } else {
                b"h3"
            };
            for connection in [&outgoing, &incoming] {
                let handshake = connection
                    .handshake_data()
                    .unwrap()
                    .downcast::<quinn::crypto::rustls::HandshakeData>()
                    .unwrap();
                assert_eq!(handshake.protocol.as_deref(), Some(expected));
            }
            outgoing.close(0u32.into(), b"test complete");
            incoming.close(0u32.into(), b"test complete");
            client.close(0u32.into(), b"test complete");
        }
        let unsupported = client_with_alpn(
            address,
            &identity.join("cert.pem"),
            None,
            Congestion::Bbr,
            None,
            DEFAULT_DATAGRAM_SEND_BUFFER_BYTES,
            b"braidpath-stream/1",
        )
        .unwrap();
        let (outgoing, incoming) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(unsupported.connect(address, "localhost").unwrap(), async {
                server.accept().await.unwrap().await
            })
        })
        .await
        .unwrap();
        assert!(outgoing.is_err());
        assert!(incoming.is_err());
        unsupported.close(0u32.into(), b"test complete");
        server.close(0u32.into(), b"test complete");
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn proxy_uplink_binding_does_not_silently_fall_back_to_system_route() {
        let temp = tempfile::tempdir().unwrap();
        initialize(&temp.path().join("identity"), "localhost").unwrap();
        #[cfg(target_os = "macos")]
        let missing = "ifindex:0";
        #[cfg(target_os = "linux")]
        let missing = "bp-missing0";
        let address = "127.0.0.1:1".parse().unwrap();
        let cert = temp.path().join("identity/cert.pem");
        let unbound = client_with_alpn(
            address,
            &cert,
            None,
            Congestion::Bbr,
            None,
            DEFAULT_DATAGRAM_SEND_BUFFER_BYTES,
            crate::runtime::tunnel::STREAM_ALPN,
        )
        .unwrap();
        unbound.close(0u32.into(), b"test complete");
        let error = client_with_alpn(
            address,
            &cert,
            Some(missing),
            Congestion::Bbr,
            None,
            DEFAULT_DATAGRAM_SEND_BUFFER_BYTES,
            crate::runtime::tunnel::STREAM_ALPN,
        )
        .expect_err("invalid binding must fail");
        assert!(format!("{error:#}").contains("interface"));
    }

    #[tokio::test]
    async fn native_udp_control_streams_progress_with_bounded_windows() {
        let temp = tempfile::tempdir().unwrap();
        let identity = temp.path().join("identity");
        initialize(&identity, "localhost").unwrap();
        let server = server_with_proxy(
            "127.0.0.1:0".parse().unwrap(),
            &identity.join("cert.pem"),
            &identity.join("key.pem"),
            Congestion::Bbr,
            DEFAULT_DATAGRAM_SEND_BUFFER_BYTES,
            AckRequest::Unchanged,
            true,
        )
        .unwrap();
        let address = server.local_addr().unwrap();
        let client = client_with_alpn(
            address,
            &identity.join("cert.pem"),
            None,
            Congestion::Bbr,
            None,
            DEFAULT_DATAGRAM_SEND_BUFFER_BYTES,
            crate::runtime::tunnel::STREAM_ALPN,
        )
        .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            let (outgoing, incoming) =
                tokio::join!(client.connect(address, "localhost").unwrap(), async {
                    server.accept().await.unwrap().await
                });
            let outgoing = outgoing.unwrap();
            let incoming = incoming.unwrap();
            let (mut upload, mut download) = outgoing.open_bi().await.unwrap();
            upload.write_all(&[1]).await.unwrap();
            let (response, mut request) = incoming.accept_bi().await.unwrap();
            let payload = vec![7; 64 * 1024];
            let write = |mut stream: quinn::SendStream, data: Vec<u8>| async move {
                stream.write_all(&data).await.unwrap();
                stream.finish().unwrap();
                assert_eq!(stream.stopped().await.unwrap(), None);
            };
            let ((), (), received, returned) = tokio::join!(
                write(upload, payload.clone()),
                write(response, payload.clone()),
                request.read_to_end(payload.len() + 1),
                download.read_to_end(payload.len())
            );
            let received = received.unwrap();
            assert_eq!(received[0], 1);
            assert_eq!(&received[1..], payload);
            assert_eq!(returned.unwrap(), payload);
        })
        .await
        .expect("small control windows did not make bidirectional progress");
        client.close(0u32.into(), b"test complete");
        server.close(0u32.into(), b"test complete");
    }

    /// Delay both directions by `delay` and drop roughly `loss_per_mille` of
    /// client datagrams after the caller explicitly arms loss. The first armed
    /// datagram is always dropped; later drops use a fixed hash of their index.
    async fn lossy_relay(
        server: SocketAddr,
        delay: Duration,
        loss_per_mille: u64,
    ) -> (
        SocketAddr,
        Arc<std::sync::atomic::AtomicU64>,
        Arc<std::sync::atomic::AtomicBool>,
    ) {
        use std::collections::VecDeque;
        use tokio::{net::UdpSocket, sync::mpsc, time::Instant};
        // Forward each queued datagram once its delay has elapsed.
        async fn forward(
            mut queue: mpsc::UnboundedReceiver<(Instant, Vec<u8>)>,
            send: impl Fn(&[u8]),
        ) {
            let mut held = VecDeque::new();
            loop {
                if held.is_empty() {
                    match queue.recv().await {
                        Some(item) => held.push_back(item),
                        None => return,
                    }
                }
                while let Ok(item) = queue.try_recv() {
                    held.push_back(item);
                }
                tokio::time::sleep_until(held.front().unwrap().0).await;
                while held.front().is_some_and(|(due, _)| *due <= Instant::now()) {
                    send(&held.pop_front().unwrap().1);
                }
            }
        }
        let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let back = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        back.connect(server).await.unwrap();
        let address = front.local_addr().unwrap();
        let (to_server, server_queue) = mpsc::unbounded_channel();
        let (to_client, client_queue) = mpsc::unbounded_channel();
        let peer = Arc::new(std::sync::Mutex::new(None));
        let dropped = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        {
            let (front, peer, dropped) = (front.clone(), peer.clone(), dropped.clone());
            let armed = armed.clone();
            tokio::spawn(async move {
                let mut buf = vec![0; 65_536];
                let mut first_armed = true;
                for index in 0u64.. {
                    let Ok((n, from)) = front.recv_from(&mut buf).await else {
                        return;
                    };
                    *peer.lock().unwrap() = Some(from);
                    let hash = index.wrapping_mul(0x9E37_79B9_7F4A_7C15).rotate_left(29);
                    if armed.load(std::sync::atomic::Ordering::Acquire) {
                        let lose = first_armed || hash % 1000 < loss_per_mille;
                        first_armed = false;
                        if lose {
                            dropped.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            continue;
                        }
                    }
                    let _ = to_server.send((Instant::now() + delay, buf[..n].to_vec()));
                }
            });
        }
        {
            let back = back.clone();
            tokio::spawn(async move {
                let mut buf = vec![0; 65_536];
                while let Ok(n) = back.recv(&mut buf).await {
                    let _ = to_client.send((Instant::now() + delay, buf[..n].to_vec()));
                }
            });
        }
        tokio::spawn(forward(server_queue, move |data| {
            let _ = back.try_send(data);
        }));
        tokio::spawn(forward(client_queue, move |data| {
            if let Some(to) = *peer.lock().unwrap() {
                let _ = front.try_send_to(data, to);
            }
        }));
        (address, dropped, armed)
    }

    // Single-threaded and modest in size so parallel timing tests keep their CPU.
    #[tokio::test]
    async fn native_udp_control_stream_recovers_loss_with_small_windows() {
        let temp = tempfile::tempdir().unwrap();
        let identity = temp.path().join("identity");
        initialize(&identity, "localhost").unwrap();
        let server = server_with_proxy(
            "127.0.0.1:0".parse().unwrap(),
            &identity.join("cert.pem"),
            &identity.join("key.pem"),
            Congestion::Bbr,
            DEFAULT_DATAGRAM_SEND_BUFFER_BYTES,
            AckRequest::Unchanged,
            true,
        )
        .unwrap();
        // Native UDP control streams keep small flow-control windows. Their
        // framing must still make progress through loss without expanding
        // receive credit for the removed reliable-stream TCP data plane.
        let (relay, dropped, armed) =
            lossy_relay(server.local_addr().unwrap(), Duration::from_millis(50), 100).await;
        // The handshake completes without loss; control payload then crosses
        // the small sliding window with explicitly armed impairment.
        let client = client_with_alpn(
            relay,
            &identity.join("cert.pem"),
            None,
            Congestion::Bbr,
            None,
            DEFAULT_DATAGRAM_SEND_BUFFER_BYTES,
            crate::runtime::tunnel::STREAM_ALPN,
        )
        .unwrap();
        tokio::time::timeout(Duration::from_secs(60), async {
            let (outgoing, incoming) =
                tokio::join!(client.connect(relay, "localhost").unwrap(), async {
                    server.accept().await.unwrap().await
                });
            let outgoing = outgoing.unwrap();
            let incoming = incoming.unwrap();
            let (mut upload, _download) = outgoing.open_bi().await.unwrap();
            upload.write_all(&[1]).await.unwrap();
            let (_response, mut request) = incoming.accept_bi().await.unwrap();
            assert_eq!(dropped.load(std::sync::atomic::Ordering::Relaxed), 0);
            armed.store(true, std::sync::atomic::Ordering::Release);
            let payload: Vec<u8> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();
            let expected = payload.clone();
            let send = tokio::spawn(async move {
                upload.write_all(&payload).await.unwrap();
                upload.finish().unwrap();
                upload.stopped().await
            });
            let received = request.read_to_end(expected.len() + 1).await.unwrap();
            assert_eq!(received[0], 1);
            assert!(received[1..] == expected[..]);
            assert_eq!(send.await.unwrap().unwrap(), None);
        })
        .await
        .expect("lossy upload did not complete");
        assert!(
            dropped.load(std::sync::atomic::Ordering::Relaxed) > 0,
            "relay did not inject packet loss"
        );
        client.close(0u32.into(), b"test complete");
        server.close(0u32.into(), b"test complete");
    }

    #[test]
    fn classify_source_for_remote_handles_bound_ula_unbound_ula_link_local_and_nat_v4() {
        let public_v6: std::net::IpAddr = "2a12:a304:4:3c7::a".parse().unwrap();
        let public_v4: std::net::IpAddr = "45.129.9.12".parse().unwrap();
        let ula: std::net::IpAddr = "fd50:12:50::1".parse().unwrap();
        let link_local_v6: std::net::IpAddr = "fe80::1".parse().unwrap();
        let global_v6: std::net::IpAddr = "2409:8a62:2842:57b0::1".parse().unwrap();
        let lan_v4: std::net::IpAddr = "192.168.50.60".parse().unwrap();
        let cgnat_v4: std::net::IpAddr = "100.64.0.8".parse().unwrap();
        let link_local_v4: std::net::IpAddr = "169.254.1.1".parse().unwrap();
        let loopback_v6: std::net::IpAddr = "::1".parse().unwrap();

        // Explicit WAN interface falling back to LAN/VPN ULA cannot reach public IPv6.
        assert_eq!(
            classify_source_for_remote(ula, public_v6, true),
            RouteQuality::Unusable
        );
        // Unbound host (e.g., LAN host behind transparent proxy) may still use ULA,
        // deprioritized behind Preferred routes.
        assert_eq!(
            classify_source_for_remote(ula, public_v6, false),
            RouteQuality::Degraded
        );
        // Global IPv6 (including DHCPv6-PD) is Preferred even on a bound interface.
        assert_eq!(
            classify_source_for_remote(global_v6, public_v6, true),
            RouteQuality::Preferred
        );
        // Link-local IPv6 or IPv4 can never reach a public destination.
        assert_eq!(
            classify_source_for_remote(link_local_v6, public_v6, false),
            RouteQuality::Unusable
        );
        assert_eq!(
            classify_source_for_remote(link_local_v4, public_v4, false),
            RouteQuality::Unusable
        );
        // RFC1918 and CGNAT IPv4 work behind standard NAT.
        assert_eq!(
            classify_source_for_remote(lan_v4, public_v4, false),
            RouteQuality::Preferred
        );
        assert_eq!(
            classify_source_for_remote(cgnat_v4, public_v4, true),
            RouteQuality::Preferred
        );
        // Loopback/private destinations stay Preferred for local tests and LAN peers.
        assert_eq!(
            classify_source_for_remote(loopback_v6, loopback_v6, true),
            RouteQuality::Preferred
        );
    }
}
