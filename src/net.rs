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
    path::PathBuf,
};
use tokio::net::UdpSocket;

const ALPN: &[u8] = b"braidpath/1";
const H3: &[u8] = b"h3";
pub const INITIAL_RTT: Duration = Duration::from_millis(80);
pub const ACK_DELAY: Duration = Duration::from_millis(8);
pub const DATAGRAM_ACK_DELAY: Duration = Duration::from_millis(18);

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

pub fn socket(addr: SocketAddr, device: Option<&str>) -> Result<std::net::UdpSocket> {
    let fd = Socket::new(Domain::for_address(addr), Type::DGRAM, None)?;
    if addr.is_ipv6() {
        fd.set_only_v6(!addr.ip().is_unspecified())?;
    }
    if let Some(_name) = device {
        #[cfg(target_os = "linux")]
        fd.bind_device(Some(_name.as_bytes()))?;
        #[cfg(not(target_os = "linux"))]
        bail!("--interface needs Linux; use --source-ip instead");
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
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Traffic {
    Stream,
    Datagram { game: bool },
    Game,
    Web,
}
fn transport(traffic: Traffic) -> Arc<TransportConfig> {
    let game = matches!(traffic, Traffic::Game | Traffic::Datagram { game: true });
    let mut t = TransportConfig::default();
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
    t.max_concurrent_bidi_streams(1024u32.into())
        .max_concurrent_uni_streams(
            if matches!(traffic, Traffic::Web) {
                8u32
            } else {
                1024
            }
            .into(),
        )
        .stream_receive_window((128u32 << 10).into())
        .receive_window((32u32 << 20).into())
        .send_window(16 << 20)
        .initial_rtt(INITIAL_RTT)
        .max_idle_timeout(Some(Duration::from_secs(12).try_into().unwrap()))
        .keep_alive_interval(Some(Duration::from_secs(2)))
        .ack_frequency_config(Some(ack))
        .datagram_receive_buffer_size(Some(2 << 20))
        .datagram_send_buffer_size(if game { 16 << 10 } else { 256 << 10 })
        .congestion_controller_factory(Arc::new(congestion::Adaptive));
    Arc::new(t)
}
// The server multiplexes every incoming path on one UDP socket. With
// a small kernel queue a single busy application task can exhaust the
// available space before the next receive poll. Isolate just the socket
// and endpoint driver, leaving connection processing on the worker pool.
struct Receiver(Option<tokio::runtime::Runtime>);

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

pub fn server(addr: SocketAddr, id: &credentials::Identity) -> Result<Listener> {
    listen(socket(addr, None)?, id)
}

fn listen(socket: std::net::UdpSocket, id: &credentials::Identity) -> Result<Listener> {
    let certs =
        rustls_pemfile::certs(&mut id.cert.as_bytes()).collect::<std::io::Result<Vec<_>>>()?;
    let key =
        rustls_pemfile::private_key(&mut id.key.as_bytes())?.context("expected a private key")?;
    let mut tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    // Stateful tickets are consumed once. No shared or persistent ticket keys.
    tls.session_storage = rustls::server::ServerSessionMemoryCache::new(4096);
    tls.max_early_data_size = u32::MAX;
    tls.alpn_protocols = vec![ALPN.to_vec(), H3.to_vec()];
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    server.transport_config(transport(Traffic::Stream));
    let receiver = Receiver(
        if socket2::SockRef::from(&socket).recv_buffer_size()? < 1 << 20 {
            Some(
                tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(1)
                    .thread_name("braidpath-udp")
                    .enable_all()
                    .build()?,
            )
        } else {
            None
        },
    );
    let endpoint = {
        let _scope = receiver.0.as_ref().map(tokio::runtime::Runtime::enter);
        Endpoint::new(endpoint()?, Some(server), socket, Arc::new(egress::Driver))?
    };
    Ok(Listener {
        endpoint,
        _receiver: receiver,
    })
}

#[derive(Clone)]
pub struct Dialer {
    config: quinn::ClientConfig,
    pub early_data: Arc<wire::EarlyData>,
}
impl Dialer {
    pub fn new(trust: &str, traffic: Traffic) -> Result<Self> {
        let mut roots = rustls::RootCertStore::empty();
        for item in rustls_pemfile::certs(&mut trust.as_bytes()) {
            roots.add(item?)?;
        }
        ensure!(!roots.is_empty(), "no trusted certificate");
        let mut tls = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.enable_early_data = traffic != Traffic::Web;
        tls.alpn_protocols = vec![if traffic == Traffic::Web { H3 } else { ALPN }.to_vec()];
        let mut config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
        config.transport_config(transport(traffic));
        Ok(Self {
            config,
            early_data: Arc::default(),
        })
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
                early: Some((accepted, self.early_data.clone())),
            }),
            Err(c) => Ok(Opening::ready(timeout(Duration::from_secs(4), c).await??)),
        }
    }
    fn start(&self, remote: SocketAddr, name: &str, uplink: &Uplink) -> Result<quinn::Connecting> {
        let local = uplink
            .ip
            .map(|ip| SocketAddr::new(ip, 0))
            .unwrap_or_else(|| wildcard(remote));
        ensure!(
            local.is_ipv4() == remote.is_ipv4(),
            "different address families"
        );
        let endpoint = Endpoint::new(
            endpoint()?,
            None,
            socket(local, uplink.device.as_deref())?,
            Arc::new(egress::Driver),
        )?;
        Ok(endpoint.connect_with(self.config.clone(), remote, name)?)
    }
}

// Only tunnel admission may precede handshake confirmation. Never expose a
// speculative connection to the stream or datagram senders.
pub struct Opening {
    conn: Connection,
    early: Option<(quinn::ZeroRttAccepted, Arc<wire::EarlyData>)>,
}
impl Opening {
    pub fn live(&self) -> bool {
        self.conn.close_reason().is_none()
    }
    pub fn ready(conn: Connection) -> Self {
        Self { conn, early: None }
    }
    pub async fn exchange(
        self,
        secret: &str,
        request: wire::Request,
    ) -> Result<(Connection, wire::Reply)> {
        let Self { conn, early } = self;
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
                .send_data(Bytes::from_static(b"BraidPath 1.0\n"))
                .await?;
        }
        stream.finish().await?;
    }
    Ok(())
}
pub async fn get(entrance: SocketAddr, name: String, ca: PathBuf) -> Result<()> {
    let config = Dialer::new(&fs::read_to_string(ca)?, Traffic::Web)?;
    let conn = config.dial(entrance, &name, &Uplink::default()).await?;
    let (mut driver, mut client) = h3::client::new(h3_quinn::Connection::new(conn)).await?;
    tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
    let mut stream = client
        .send_request(http::Request::get(format!("https://{name}/")).body(())?)
        .await?;
    stream.finish().await?;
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
        let listener = listen(socket, &id)?;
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
                    wire::send(&mut tx, &wire::Reply::Attached { epoch: [2; 16] }).await?;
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
