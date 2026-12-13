use super::client::{SessionKey, SessionMode};
use super::protocol::*;
use super::*;
use crate::runtime::{mesh, stats};
use std::{net::SocketAddr, path::Path};
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::Semaphore,
    time::timeout,
};

fn normal(exit: &str) -> SessionKey {
    SessionKey::new(exit, SessionMode::Normal)
}

fn test_pool(
    identity: mesh::ClientIdentity,
    nodes: Vec<mesh::Node>,
    sessions: Vec<SessionKey>,
) -> Arc<client::Pool> {
    client::Pool::new(identity, nodes, sessions, None).unwrap()
}

async fn wait_discovered(pool: &client::Pool, exit: &str, count: usize, seconds: u64) {
    timeout(Duration::from_secs(seconds), async {
        while pool.test_addresses(&normal(exit)).await.len() < count {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

async fn prepare_paths(
    pool: &client::Pool,
    exit: &str,
    count: usize,
) -> std::result::Result<(), tokio::time::error::Elapsed> {
    pool.prepare_stream(&normal(exit)).await.unwrap();
    timeout(Duration::from_secs(3), async {
        while pool.transport_snapshot(&normal(exit)).len() != count {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
}

async fn associate_udp(listen: SocketAddr, udp: &UdpSocket) -> (TcpStream, SocketAddr) {
    let (control, status, bound) = socks(listen, UDP, Address::Ip(udp.local_addr().unwrap())).await;
    assert_eq!(status, 0);
    let Address::Ip(bound) = bound else { panic!() };
    (control, bound)
}

async fn echo_datagrams(socket: UdpSocket, capacity: usize) {
    let mut bytes = vec![0; capacity];
    loop {
        let (n, peer) = socket.recv_from(&mut bytes).await.unwrap();
        socket.send_to(&bytes[..n], peer).await.unwrap();
    }
}

struct Task<T>(tokio::task::JoinHandle<T>);
impl<T> Drop for Task<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}
fn address() -> SocketAddr {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}
async fn start_metered(
    root: &Path,
    id: &str,
    join: Option<SocketAddr>,
    allow_private: bool,
) -> (SocketAddr, Task<Result<()>>, stats::Metrics) {
    start_metered_target(root, id, join, allow_private, None).await
}
async fn start_metered_target(
    root: &Path,
    id: &str,
    join: Option<SocketAddr>,
    allow_private: bool,
    tcp_target: Option<SocketAddr>,
) -> (SocketAddr, Task<Result<()>>, stats::Metrics) {
    let at = address();
    let metrics = stats::Metrics::new("test-proxy");
    let mut task = Task(tokio::spawn(mesh::serve(mesh::ServerOptions {
        dir: root.join(id),
        id: id.into(),
        listen: at,
        advertise: at,
        advertise_alternate: None,
        relay_ports: None,
        target: None,
        tcp_target,
        proxy: Some(ServerConfig { allow_private }),
        join,
        join_key: join.map(|_| root.join("a/server-key.json")),
        rate: crate::runtime::MAX_RATE_BPS,
        stats: metrics.clone(),
    })));
    timeout(Duration::from_secs(5), async {
        while !metrics.is_ready() {
            if task.0.is_finished() {
                let result = (&mut task.0).await;
                panic!("mesh {id} exited before readiness at {at}: {result:#?}");
            }
            // A readiness probe must not busy-poll alongside the socket workers.
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("mesh {id} did not become ready at {at}"));
    (at, task, metrics)
}
async fn start(
    root: &Path,
    id: &str,
    join: Option<SocketAddr>,
    allow_private: bool,
) -> (SocketAddr, Task<Result<()>>) {
    let (at, task, _) = start_metered(root, id, join, allow_private).await;
    (at, task)
}
fn identity(root: &Path, dir: &str) -> mesh::ClientIdentity {
    mesh::ClientIdentity::open(root.join(dir), &root.join("a/client-key.json")).unwrap()
}
async fn local_listener(pool: Arc<client::Pool>, exit: &str) -> (SocketAddr, Task<Result<()>>) {
    local_listener_capacity(pool, exit, 16).await
}
async fn local_listener_capacity(
    pool: Arc<client::Pool>,
    exit: &str,
    capacity: usize,
) -> (SocketAddr, Task<Result<()>>) {
    let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listen.local_addr().unwrap();
    let task = Task(tokio::spawn(client::listen(
        listen,
        pool,
        normal(exit),
        Arc::new(Semaphore::new(capacity)),
        false,
    )));
    (at, task)
}
async fn socks(at: SocketAddr, command: u8, target: Address) -> (TcpStream, u8, Address) {
    let mut tcp = TcpStream::connect(at).await.unwrap();
    tcp.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0; 2];
    tcp.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);
    let mut request = vec![5, command, 0];
    target.encode(&mut request);
    tcp.write_all(&request).await.unwrap();
    let mut response = [0; 3];
    timeout(Duration::from_secs(10), tcp.read_exact(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!((response[0], response[2]), (5, 0));
    let bound = Address::read(&mut tcp).await.unwrap();
    (tcp, response[1], bound)
}
async fn echo() -> (SocketAddr, Task<()>) {
    echo_with_finish(b"FIN").await
}
async fn echo_with_finish(marker: &'static [u8]) -> (SocketAddr, Task<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap();
    let task = Task(tokio::spawn(async move {
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let (mut tcp,_) = accepted.unwrap();
                    tasks.spawn(async move {
                        let mut buffer = [0;8192];
                        loop {
                            match tcp.read(&mut buffer).await {
                                Ok(0) => { let _ = tcp.write_all(marker).await; break; }
                                Ok(n) => { if tcp.write_all(&buffer[..n]).await.is_err() { break; } }
                                Err(_) => break,
                            }
                        }
                    });
                }
                _ = tasks.join_next(), if !tasks.is_empty() => {}
            }
        }
    }));
    (at, task)
}
fn node(id: &str, address: SocketAddr) -> mesh::Node {
    mesh::Node {
        id: id.into(),
        address,
        alternate: None,
        incarnation: 0,
    }
}

#[test]
fn proxy_accepts_ten_gigabit_ceiling_and_rejects_out_of_range_rates() {
    for (rate, accepted) in [
        (63_999, false),
        (64_000, true),
        (10_000_000_000, true),
        (10_000_000_001, false),
    ] {
        assert_eq!(
            Server::new(ServerConfig::default(), "a".repeat(64), "exit".into(), rate).is_ok(),
            accepted,
            "rate {rate}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn ten_gigabit_budget_retains_credit_between_millisecond_timer_ticks() {
    let rate = Rate::new(10_000_000_000);
    // Exhaust the bounded startup burst; idle time must not grow it further.
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(rate.delay(12_500_000).is_none());
    assert!(rate.delay(1).is_some());
    for _ in 0..10 {
        tokio::time::advance(Duration::from_millis(1)).await;
        // 10 Gbit/s supplies 1.25 MB per millisecond, including after the
        // initial burst. A fixed 128 KiB bucket silently loses this credit.
        assert!(rate.delay(1_250_000).is_none());
        assert!(rate.delay(1).is_some());
    }
}
#[track_caller]
fn empty(
    identity: &mesh::ClientIdentity,
    at: SocketAddr,
) -> impl std::future::Future<Output = ()> + '_ {
    let caller = std::panic::Location::caller();
    async move {
        let mut completed_status_polls = 0usize;
        let mut last_counters = None;
        timeout(Duration::from_secs(4), async {
            loop {
                let s = identity.status(at).await.unwrap().proxy.unwrap();
                completed_status_polls += 1;
                last_counters = Some([
                    s.streams,
                    s.tcp_flows,
                    s.udp_flows,
                    s.buffered_bytes,
                    s.control_streams,
                    s.udp_associations,
                    s.udp_destinations,
                ]);
                if s.streams == 0
                    && s.tcp_flows == 0
                    && s.udp_flows == 0
                    && s.buffered_bytes == 0
                    && s.control_streams == 0
                    && s.udp_associations == 0
                    && s.udp_destinations == 0
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "proxy resources did not empty; caller={caller}; completed_status_polls={completed_status_polls}; last_counters(streams,tcp_flows,udp_flows,buffered_bytes,control_streams,udp_associations,udp_destinations)={last_counters:?}"
            );
        });
    }
}

#[test]
fn each_exit_gets_one_port_in_selection_order_with_explicit_overrides() {
    let exits = ["b".into(), "a".into(), "c".into()];
    let base = "127.0.0.1:1080".parse().unwrap();
    let expected: Vec<Listener> = ["b=127.0.0.1:1080", "a=127.0.0.1:1081", "c=127.0.0.1:1082"]
        .into_iter()
        .map(|s| s.parse().unwrap())
        .collect();
    assert_eq!(client::listener_plan(&exits, base, &[]).unwrap(), expected);
    let custom = "a=127.0.0.1:2080".parse().unwrap();
    let mut expected_custom = expected.clone();
    expected_custom[1] = custom;
    assert_eq!(
        client::listener_plan(&exits, base, &expected_custom[1..2]).unwrap(),
        expected_custom,
    );
    // Explicit mappings stay attached to IDs even when --exit order changes.
    let reversed = ["c".into(), "a".into(), "b".into()];
    assert_eq!(
        client::listener_plan(&reversed, base, &expected).unwrap(),
        expected.into_iter().rev().collect::<Vec<_>>(),
    );
    assert!(
        client::listener_plan(&exits, "127.0.0.1:0".parse().unwrap(), &[])
            .unwrap()
            .iter()
            .all(|listener| listener.address.port() == 0)
    );
    assert_eq!(
        client::listener_plan(&["a".into()], "[::1]:65535".parse().unwrap(), &[]).unwrap()[0]
            .address
            .to_string(),
        "[::1]:65535",
    );
}

#[test]
fn ambiguous_or_unusable_socks_listener_plans_are_rejected() {
    let exits = ["a".into(), "b".into()];
    let base = "127.0.0.1:1080".parse().unwrap();
    for overrides in [
        vec!["a=127.0.0.1:2080", "a=127.0.0.1:2081"],
        vec!["a=127.0.0.1:1081"],
        vec!["a=127.0.0.1:2080", "b=127.0.0.1:2080"],
    ] {
        let overrides: Vec<Listener> = overrides.into_iter().map(|s| s.parse().unwrap()).collect();
        assert!(client::listener_plan(&exits, base, &overrides).is_err());
    }
    assert!(client::listener_plan(&[], base, &[]).unwrap().is_empty());
    assert!(client::listener_plan(&["a".into(), "a".into()], base, &[]).is_err());
    assert!(client::listener_plan(&exits, "0.0.0.0:1080".parse().unwrap(), &[]).is_err());
    assert!(client::listener_plan(&exits, "127.0.0.1:65535".parse().unwrap(), &[]).is_err());
}

#[tokio::test]
async fn separate_tcp_listeners_pin_exits_half_close_and_share_connections() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    let (a, _a, metrics_a) = start_metered(root, "a", None, true).await;
    let (b, _b) = start(root, "b", Some(a), true).await;
    let identity = identity(root, "client");
    let pool = test_pool(
        identity.clone(),
        vec![node("a", a), node("b", b)],
        vec![normal("a"), normal("b")],
    );
    let (listen_a, _listen_a) = local_listener(pool.clone(), "a").await;
    let (listen_b, _listen_b) = local_listener(pool.clone(), "b").await;
    let (target, _echo) = echo().await;
    let (mut first, status, _) = socks(
        listen_a,
        TCP,
        Address::Domain("localhost".into(), target.port()),
    )
    .await;
    assert_eq!(status, 0);
    let (mut second, status, _) = socks(listen_b, TCP, Address::Ip(target)).await;
    assert_eq!(status, 0);
    for at in [a, b] {
        let s = identity.status(at).await.unwrap();
        assert!(
            s.capabilities
                .features
                .iter()
                .any(|f| f == "proxy-stream-v3")
        );
        assert!(!s.capabilities.features.iter().any(|f| matches!(
            f.as_str(),
            "proxy-tcp-v1" | "proxy-bond-v2" | "proxy-stream-v2" | "proxy-udp-v1"
        )));
        assert_eq!(s.proxy.unwrap().streams, 1);
    }
    let (mut third, status, _) = socks(listen_a, TCP, Address::Ip(target)).await;
    assert_eq!(status, 0);
    assert_eq!(identity.status(a).await.unwrap().proxy.unwrap().streams, 2);
    // All TCP streams to this exit share one aggregate session across its paths.
    let snapshot = identity.status(a).await.unwrap().proxy.unwrap();
    assert!(snapshot.connections <= 2);
    let mut sessions = 0;
    metrics_a.state(|state| sessions = state.sessions.len());
    assert_eq!(sessions, 1);
    assert_eq!(snapshot.tcp_flows, 2);
    let payload: Vec<_> = (0..131_072).map(|i| (i % 251) as u8).collect();
    for tcp in [&mut first, &mut second, &mut third] {
        let (mut r, mut w) = tcp.split();
        let write = async {
            w.write_all(&payload).await.unwrap();
            w.shutdown().await.unwrap();
        };
        let read = async {
            let mut out = Vec::new();
            r.read_to_end(&mut out).await.unwrap();
            out
        };
        let (_, out) = timeout(Duration::from_secs(5), async { tokio::join!(write, read) })
            .await
            .unwrap();
        assert_eq!(&out[..payload.len()], payload.as_slice());
        assert_eq!(&out[payload.len()..], b"FIN");
    }
    empty(&identity, a).await;
    empty(&identity, b).await;
}

#[tokio::test]
async fn socks_tcp_negotiates_larger_records_without_changing_byte_budgets() {
    let root = tempfile::tempdir().unwrap();
    let (at, _server, metrics) = start_metered(root.path(), "a", None, true).await;
    let identity = identity(root.path(), "large-stream-client");
    let pool = test_pool(identity.clone(), vec![node("a", at)], vec![normal("a")]);
    let (listen, _listener) = local_listener(pool.clone(), "a").await;
    let (target, _echo) = echo().await;
    let (mut tcp, status, _) = socks(listen, TCP, Address::Ip(target)).await;
    assert_eq!(status, 0);
    let expected: Vec<u8> = (0..524_288).map(|i| (i % 251) as u8).collect();
    let (mut read, mut write) = tcp.split();
    let send = async {
        write.write_all(&expected).await.unwrap();
        write.shutdown().await.unwrap();
    };
    let receive = async {
        let mut received = Vec::new();
        read.read_to_end(&mut received).await.unwrap();
        received
    };
    let (_, received) = timeout(Duration::from_secs(8), async {
        tokio::join!(send, receive)
    })
    .await
    .unwrap();
    assert!(
        received.len() == expected.len() + 3
            && received.starts_with(&expected)
            && received.ends_with(b"FIN"),
        "echo byte integrity/half-close mismatch: {} bytes",
        received.len()
    );
    empty(&identity, at).await;
    timeout(Duration::from_secs(2), async {
        loop {
            let mut largest = 0;
            metrics.state(|state| {
                for directions in state.sessions.values() {
                    for direction in directions.values() {
                        if let Some(streams) = &direction.tcp_streams {
                            largest = largest.max(streams.max_data_segment_bytes);
                        }
                    }
                }
            });
            if largest > crate::runtime::stream::MAX_SEGMENT as u64 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("new peers did not publish larger stream records");
    assert_eq!(pool.stream_budget.snapshot(), (0, 0));
}

#[tokio::test]
async fn default_ordered_udp_carries_arbitrary_ports_and_large_datagrams_over_aggregate() {
    let root = tempfile::tempdir().unwrap();
    let (at, _server) = start(root.path(), "a", None, true).await;
    let identity = identity(root.path(), "client");
    let pool = test_pool(identity.clone(), vec![node("a", at)], vec![normal("a")]);
    let first_target = udp_socket("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let second_target = udp_socket("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let targets = [
        first_target.local_addr().unwrap(),
        second_target.local_addr().unwrap(),
    ];
    let mut echoes = tokio::task::JoinSet::new();
    for echo in [first_target, second_target] {
        echoes.spawn(echo_datagrams(echo, 65_536));
    }
    let (listen, _listener) = local_listener_capacity(pool, "a", 2).await;
    let udp = udp_socket("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let (control, bound) = associate_udp(listen, &udp).await;
    let mut response = vec![0; 65_536];
    for (target, sizes) in [
        (targets[0], &[0, 60_000, 1_470][..]),
        (targets[1], &[82, 32_768][..]),
    ] {
        for (id, size) in sizes.iter().enumerate() {
            let mut request = vec![0, 0, 0];
            Address::Ip(target).encode(&mut request);
            request.resize(request.len() + size, id as u8);
            udp.send_to(&request, bound).await.unwrap();
        }
        for (id, size) in sizes.iter().enumerate() {
            let (n, source) = timeout(Duration::from_secs(10), udp.recv_from(&mut response))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(source, bound);
            assert_eq!(&response[..3], &[0, 0, 0]);
            let (address, body) = protocol::packet(&response[3..n]).await.unwrap();
            assert_eq!(address, Address::Ip(target));
            assert_eq!(body.len(), *size);
            assert!(body.iter().all(|byte| *byte == id as u8));
        }
    }
    let status = identity.status(at).await.unwrap().proxy.unwrap();
    assert_eq!(status.tcp_flows, 0);
    assert_eq!(status.udp_flows, 2);
    assert_eq!(status.udp_associations, 0);
    assert_eq!(status.udp_destinations, 2);
    drop(control);
    empty(&identity, at).await;
}

#[tokio::test]
async fn ordered_udp_handles_domain_refusal_and_releases_resources() {
    let root = tempfile::tempdir().unwrap();
    let (at, _server, metrics) = start_metered(root.path(), "a", None, false).await;
    let identity = identity(root.path(), "client");
    // Refused ordered destination (private address when allow_private=false) must release server resources.
    let pool = test_pool(identity.clone(), vec![node("a", at)], vec![normal("a")]);
    let (listen, _listener) = local_listener_capacity(pool, "a", 4).await;
    let udp = udp_socket("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let (control, bound) = associate_udp(listen, &udp).await;
    let mut refused = vec![0, 0, 0];
    Address::Domain("localhost".into(), 4500).encode(&mut refused);
    refused.extend_from_slice(b"blocked");
    udp.send_to(&refused, bound).await.unwrap();
    // Wait for the refused aggregate stream to report rejection and verify zero leaked flows/destinations.
    timeout(Duration::from_secs(5), async {
        loop {
            let snap = metrics.snapshot(false, "test", None).unwrap();
            let rejected = snap["stats"]["directions"]
                .as_object()
                .into_iter()
                .flatten()
                .filter_map(|(_, d)| d["tcp_streams"]["rejected"].as_u64())
                .sum::<u64>();
            let s = identity.status(at).await.unwrap().proxy.unwrap();
            if rejected > 0 && s.tcp_flows == 0 && s.udp_flows == 0 && s.udp_destinations == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    drop(control);
    empty(&identity, at).await;
}

#[tokio::test]
async fn ordered_udp_supports_domain_and_reopens_after_peer_close() {
    let root = tempfile::tempdir().unwrap();
    let (at, _server) = start(root.path(), "a", None, true).await;
    let identity = identity(root.path(), "client");
    let pool = test_pool(identity.clone(), vec![node("a", at)], vec![normal("a")]);
    let echo_sock = udp_socket("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let echo_port = echo_sock.local_addr().unwrap().port();
    let _echo = Task(tokio::spawn(echo_datagrams(echo_sock, 4096)));
    let (listen, _listener) = local_listener_capacity(pool, "a", 4).await;
    let udp = udp_socket("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let (control, bound) = associate_udp(listen, &udp).await;
    let mut request = vec![0, 0, 0];
    Address::Domain("localhost".into(), echo_port).encode(&mut request);
    request.extend_from_slice(b"domain-ordered");
    udp.send_to(&request, bound).await.unwrap();
    let mut response = vec![0; 4096];
    let (n, source) = timeout(Duration::from_secs(10), udp.recv_from(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(source, bound);
    let (address, body) = protocol::packet(&response[3..n]).await.unwrap();
    assert_eq!(address, Address::Domain("localhost".into(), echo_port));
    assert_eq!(body, b"domain-ordered");
    drop(control);
    empty(&identity, at).await;
}

#[tokio::test]
async fn separate_udp_listeners_pin_exits_fragment_and_release_independently() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    let (at, _server) = start(root, "a", None, true).await;
    let (b, _server_b) = start(root, "b", Some(at), true).await;
    let identity = identity(root, "client");
    let pool = test_pool(
        identity.clone(),
        vec![node("a", at), node("b", b)],
        vec![normal("a"), normal("b")],
    );
    let (listen, _listen) = local_listener(pool.clone(), "a").await;
    let (listen_b, _listen_b) = local_listener(pool, "b").await;
    let echo = udp_socket("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let target = echo.local_addr().unwrap();
    let _echo = Task(tokio::spawn(echo_datagrams(echo, 65_536)));
    let udp = udp_socket("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let (tcp, bound) = associate_udp(listen, &udp).await;
    let mut reply = vec![0; 65_536];
    for size in [0, 1472, 4096, 60_000] {
        let data: Vec<_> = (0..size).map(|i| (i % 251) as u8).collect();
        let mut packet = vec![0, 0, 0];
        Address::Domain("localhost".into(), target.port()).encode(&mut packet);
        packet.extend(&data);
        udp.send_to(&packet, bound).await.unwrap();
        let (n, _) = timeout(Duration::from_secs(4), udp.recv_from(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&reply[..3], &[0, 0, 0]);
        let (address, body) = protocol::packet(&reply[3..n]).await.unwrap();
        assert_eq!(address, Address::Domain("localhost".into(), target.port()));
        assert_eq!(body, data);
    }
    let rogue = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut p = vec![0, 0, 0];
    Address::Ip(target).encode(&mut p);
    p.extend(b"must not forward");
    rogue.send_to(&p, bound).await.unwrap();
    assert!(
        timeout(Duration::from_millis(100), rogue.recv_from(&mut reply))
            .await
            .is_err()
    );
    p[2] = 1;
    udp.send_to(&p, bound).await.unwrap();
    assert!(
        timeout(Duration::from_millis(100), udp.recv_from(&mut reply))
            .await
            .is_err()
    );
    let s = identity.status(at).await.unwrap().proxy.unwrap();
    assert_eq!(s.udp_flows, 1);
    assert_eq!(s.udp_destinations, 1);
    assert_eq!(s.tcp_flows, 0);
    assert_eq!(
        identity.status(b).await.unwrap().proxy.unwrap().connections,
        0
    );
    let udp_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (tcp_b, bound_b) = associate_udp(listen_b, &udp_b).await;
    drop(tcp);
    empty(&identity, at).await;
    // Closing a's association must leave b's socket and exit usable.
    p[2] = 0;
    udp_b.send_to(&p, bound_b).await.unwrap();
    let (n, _) = timeout(Duration::from_secs(4), udp_b.recv_from(&mut reply))
        .await
        .unwrap()
        .unwrap();
    let (address, body) = protocol::packet(&reply[3..n]).await.unwrap();
    assert_eq!(address, Address::Ip(target));
    assert_eq!(body, b"must not forward");
    let status_b = identity.status(b).await.unwrap().proxy.unwrap();
    assert_eq!(status_b.udp_flows, 1);
    assert_eq!(status_b.udp_destinations, 1);
    drop(tcp_b);
    empty(&identity, b).await;
}

#[tokio::test]
async fn private_destination_and_unsupported_command_are_rejected() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    let (at, _server) = start(root, "a", None, false).await;
    let identity = identity(root, "client");
    let pool = test_pool(identity.clone(), vec![node("a", at)], vec![normal("a")]);
    let (listen, _listen) = local_listener(pool, "a").await;
    let (target, _echo) = echo().await;
    for address in [
        Address::Ip(target),
        Address::Domain("localhost".into(), target.port()),
    ] {
        let (_, status, _) = socks(listen, TCP, address).await;
        assert_eq!(status, 2);
    }
    let (_, status, _) = socks(listen, 2, Address::Ip(target)).await;
    assert_eq!(status, 7);
    empty(&identity, at).await;
}

#[tokio::test]
async fn tcp_connect_failure_is_reported_before_socks_success() {
    let root = tempfile::tempdir().unwrap();
    let (at, _server) = start(root.path(), "a", None, true).await;
    let identity = identity(root.path(), "connect-failure-client");
    let pool = test_pool(identity.clone(), vec![node("a", at)], vec![normal("a")]);
    let (listen, _listener) = local_listener(pool.clone(), "a").await;
    let unused = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = unused.local_addr().unwrap();
    drop(unused);
    let (mut tcp, status, bound) = timeout(
        Duration::from_secs(8),
        socks(listen, TCP, Address::Ip(target)),
    )
    .await
    .unwrap();
    assert_eq!(
        status, 5,
        "a refused target must not produce a successful SOCKS reply"
    );
    assert_eq!(bound.port(), 0);
    assert_eq!(
        timeout(Duration::from_secs(1), tcp.read(&mut [0; 1]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    empty(&identity, at).await;
    pool.shutdown().await;
    assert_eq!(pool.stream_budget.snapshot(), (0, 0));
}

#[tokio::test]
async fn aggregate_proxy_rejects_bad_credentials_and_wrong_exit_before_target_connect() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    let (at, _server) = start(root, "a", None, true).await;
    let valid = identity(root, "valid-client");
    let mut key: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join("a/client-key.json")).unwrap()).unwrap();
    key["token"] = serde_json::Value::String("0".repeat(64));
    let bad_key = root.join("bad-client-key.json");
    std::fs::write(&bad_key, serde_json::to_vec(&key).unwrap()).unwrap();
    let bad = mesh::ClientIdentity::open(root.join("bad-client"), &bad_key).unwrap();
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_address = target.local_addr().unwrap();
    for (client_identity, exit) in [(bad, "a"), (valid.clone(), "wrong")] {
        let pool = test_pool(client_identity, vec![node(exit, at)], vec![normal(exit)]);
        let (listen, listener) = local_listener(pool.clone(), exit).await;
        let (_, status, _) = timeout(
            Duration::from_secs(8),
            socks(listen, TCP, Address::Ip(target_address)),
        )
        .await
        .unwrap();
        assert_ne!(status, 0);
        assert!(
            timeout(Duration::from_millis(50), target.accept())
                .await
                .is_err()
        );
        drop(listener);
        pool.shutdown().await;
        assert_eq!(pool.stream_budget.snapshot(), (0, 0));
    }
    empty(&valid, at).await;
}

#[tokio::test]
async fn aggregate_proxy_requires_the_advertised_stream_capability() {
    let root = tempfile::tempdir().unwrap();
    let at = address();
    let metrics = stats::Metrics::new("no-proxy-capability");
    let _server = Task(tokio::spawn(mesh::serve(mesh::ServerOptions {
        dir: root.path().join("a"),
        id: "a".into(),
        listen: at,
        advertise: at,
        advertise_alternate: None,
        relay_ports: None,
        target: Some(address()),
        tcp_target: None,
        proxy: None,
        join: None,
        join_key: None,
        rate: crate::runtime::MAX_RATE_BPS,
        stats: metrics.clone(),
    })));
    timeout(Duration::from_secs(5), async {
        while !metrics.is_ready() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .unwrap();
    let identity = identity(root.path(), "capability-client");
    let status = identity.status(at).await.unwrap();
    assert!(
        !status
            .capabilities
            .features
            .iter()
            .any(|f| f == "proxy-stream-v3")
    );
    let pool = test_pool(identity, vec![node("a", at)], vec![normal("a")]);
    let (listen, _listener) = local_listener(pool.clone(), "a").await;
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (_, code, _) = timeout(
        Duration::from_secs(8),
        socks(listen, TCP, Address::Ip(target.local_addr().unwrap())),
    )
    .await
    .unwrap();
    assert_ne!(code, 0);
    assert!(
        timeout(Duration::from_millis(50), target.accept())
            .await
            .is_err()
    );
    pool.shutdown().await;
    assert_eq!(pool.stream_budget.snapshot(), (0, 0));
}

#[test]
fn address_policy_checks_mapped_and_private_ranges() {
    for ip in [
        "127.0.0.1",
        "10.1.1.1",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.1.1",
        "198.18.0.1",
        "::1",
        "::ffff:127.0.0.1",
        "fe80::1",
        "fd00::1",
    ] {
        assert!(!permitted(ip.parse().unwrap(), false), "{ip}");
    }
    for ip in ["1.1.1.1", "2606:4700:4700::1111"] {
        assert!(permitted(ip.parse().unwrap(), false));
    }
    for ip in ["0.0.0.0", "224.0.0.1", "255.255.255.255", "::", "ff02::1"] {
        assert!(!permitted(ip.parse().unwrap(), true));
    }
}

#[tokio::test]
async fn failed_exit_never_falls_back_and_other_listener_keeps_serving() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    let (a, server_a) = start(root, "a", None, true).await;
    let (b, _server_b) = start(root, "b", Some(a), true).await;
    let identity = identity(root, "client");
    let pool = test_pool(
        identity.clone(),
        vec![node("a", a), node("b", b)],
        vec![normal("a"), normal("b")],
    );
    let (listen_a, _listener_a) = local_listener(pool.clone(), "a").await;
    let (listen_b, _listener_b) = local_listener(pool, "b").await;
    let (target, _echo) = echo().await;
    let (mut first, status, _) = socks(listen_a, TCP, Address::Ip(target)).await;
    assert_eq!(status, 0);
    let (mut second, status, _) = socks(listen_b, TCP, Address::Ip(target)).await;
    assert_eq!(status, 0);
    drop(server_a);
    timeout(Duration::from_secs(3), async {
        let mut b = [0];
        let result = first.read(&mut b).await;
        assert!(result.is_err() || result.unwrap() == 0);
    })
    .await
    .unwrap();
    // Both TCP and UDP on a must fail, even though b is still healthy.
    for command in [TCP, UDP] {
        let (_, status, _) = socks(listen_a, command, Address::Ip(target)).await;
        assert_ne!(status, 0);
    }
    assert_eq!(identity.status(b).await.unwrap().proxy.unwrap().streams, 1);
    let (mut third, status, _) = socks(listen_b, TCP, Address::Ip(target)).await;
    assert_eq!(status, 0);
    for tcp in [&mut second, &mut third] {
        tcp.write_all(b"alive").await.unwrap();
        let mut out = [0; 5];
        timeout(Duration::from_secs(2), tcp.read_exact(&mut out))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&out, b"alive");
        tcp.shutdown().await.unwrap();
        let mut fin = Vec::new();
        tcp.read_to_end(&mut fin).await.unwrap();
        assert_eq!(fin, b"FIN");
    }
    empty(&identity, b).await;
}

#[tokio::test(start_paused = true)]
async fn host_rate_budget_is_shared_and_cancellation_does_not_reserve_future_bytes() {
    let rate = Arc::new(Rate::new(64_000));
    assert!(rate.delay(131_072).is_none());
    let copy = rate.clone();
    let task = tokio::spawn(async move {
        copy.acquire(8_000).await;
    });
    tokio::task::yield_now().await;
    task.abort();
    let _ = task.await;
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(rate.delay(8_000).is_none());
    assert!(rate.delay(1).is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_tcp_connection_uses_multiple_servers_and_survives_a_relay_stopping() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    let (a, _a, _) = start_metered(root, "a", None, true).await;
    let (b, relay_b, _mb) = start_metered(root, "b", Some(a), true).await;
    let (c, _c, _mc) = start_metered(root, "c", Some(a), true).await;
    let identity = identity(root, "bond-client");
    let pool = test_pool(
        identity.clone(),
        vec![node("a", a), node("b", b), node("c", c)],
        vec![normal("a")],
    );
    wait_discovered(&pool, "a", 3, 5).await;
    let (listen, _listener) = local_listener(pool.clone(), "a").await;
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = target.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = accepted.clone();
    let payload: Vec<u8> = (0..32 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
    let expected = payload.clone();
    let (go, wait) = tokio::sync::oneshot::channel();
    let target_task = Task(tokio::spawn(async move {
        let (mut tcp, _) = target.accept().await.unwrap();
        count.fetch_add(1, Ordering::Relaxed);
        // Send the second half only after a relay has stopped. Both halves
        // belong to the same target TCP socket and must survive path repair.
        let (head, tail) = payload.split_at(payload.len() / 2);
        tcp.write_all(head).await.unwrap();
        wait.await.unwrap();
        tcp.write_all(tail).await.unwrap();
        tcp.shutdown().await.unwrap();
        let mut upload = Vec::new();
        tcp.read_to_end(&mut upload).await.unwrap();
        assert_eq!(upload, b"single-flow-upload");
        // Repair and path replacement must keep the original target socket.
        assert!(
            timeout(Duration::from_millis(10), target.accept())
                .await
                .is_err()
        );
    }));
    let (mut tcp, status, _) = socks(listen, TCP, Address::Ip(at)).await;
    assert_eq!(status, 0);
    let transfer = tokio::spawn(async move {
        tcp.write_all(b"single-flow-upload").await.unwrap();
        tcp.shutdown().await.unwrap();
        let mut received = Vec::new();
        tcp.read_to_end(&mut received).await.unwrap();
        received
    });
    timeout(Duration::from_secs(5), async {
        loop {
            let bs = identity.status(b).await.unwrap();
            let cs = identity.status(c).await.unwrap();
            if bs.active_relay_return_bytes > 65536 && cs.active_relay_return_bytes > 65536 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    drop(relay_b);
    go.send(()).unwrap();
    let received = timeout(Duration::from_secs(12), transfer)
        .await
        .expect("relay outage reset the logical TCP flow")
        .unwrap();
    assert!(
        received == expected,
        "payload differs: {} vs {} bytes",
        received.len(),
        expected.len()
    );
    assert_eq!(accepted.load(Ordering::Relaxed), 1);
    let relayed = identity.status(c).await.unwrap();
    assert!(relayed.active_relay_return_bytes > 65536);
    assert!(relayed.active_relay_forward_bytes > 0);
    empty(&identity, a).await;
    drop(target_task);
    drop(pool);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn aggregate_client_reset_reclaims_tcp_and_payload_resources() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    let (a, _server) = start(root, "a", None, true).await;
    let identity = identity(root, "reset-client");
    let pool = test_pool(identity.clone(), vec![node("a", a)], vec![normal("a")]);
    let (listen, _listener) = local_listener(pool, "a").await;
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = target.local_addr().unwrap();
    let closed = Arc::new(AtomicBool::new(false));
    let observed = closed.clone();
    let _target = Task(tokio::spawn(async move {
        let (mut tcp, _) = target.accept().await.unwrap();
        let data = vec![42; 65536];
        loop {
            if tcp.write_all(&data).await.is_err() {
                break;
            }
        }
        observed.store(true, Ordering::Release);
    }));
    let (tcp, status, _) = socks(listen, TCP, Address::Ip(at)).await;
    assert_eq!(status, 0);
    timeout(Duration::from_secs(3), async {
        loop {
            let s = identity.status(a).await.unwrap().proxy.unwrap();
            if s.buffered_bytes > 0 {
                assert!(s.buffered_bytes <= 64 * 1024 * 1024);
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    socket2::SockRef::from(&tcp)
        .set_linger(Some(Duration::ZERO))
        .unwrap();
    drop(tcp);
    empty(&identity, a).await;
    timeout(Duration::from_secs(3), async {
        while !closed.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn data_blackhole_is_quarantined_and_rejoins_the_same_tcp_flow_after_recovery() {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    let (a, _server, server_metrics) = start_metered(root, "a", None, true).await;
    let identity = identity(root, "blackhole-client");
    let pool = test_pool(identity.clone(), vec![node("a", a)], vec![normal("a")]);
    let front = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let via = front.local_addr().unwrap();
    let back = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    back.connect(a).await.unwrap();
    let relay_peer = back.local_addr().unwrap().to_string();
    let blocked = Arc::new(AtomicBool::new(false));
    let packets = Arc::new(AtomicU64::new(0));
    let (fault, count) = (blocked.clone(), packets.clone());
    let _relay = Task(tokio::spawn(async move {
        let (mut upstream, mut downstream) = (vec![0; 65536], vec![0; 65536]);
        let mut peer = None;
        loop {
            tokio::select! {
                r=front.recv_from(&mut upstream)=>{let(n,from)=r.unwrap();peer=Some(from);if !fault.load(Ordering::Acquire){back.send(&upstream[..n]).await.unwrap();count.fetch_add(n as u64,Ordering::Relaxed);}},
                r=back.recv(&mut downstream)=>{let n=r.unwrap();if !fault.load(Ordering::Acquire)&&let Some(peer)=peer{front.send_to(&downstream[..n],peer).await.unwrap();count.fetch_add(n as u64,Ordering::Relaxed);}}
            }
        }
    }));
    pool.test_set_routes(&normal("a"), vec![a, via]);
    assert!(
        pool.test_path_failed(&normal("a"), via),
        "an unpublished path is not ready"
    );
    pool.prepare_stream(&normal("a")).await.unwrap();
    timeout(Duration::from_secs(3), async {
        while pool.test_path_failed(&normal("a"), via) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("both paths must be authenticated before the fault");

    let (listen, _listener) = local_listener(pool.clone(), "a").await;
    let source = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = source.local_addr().unwrap();
    let (go, wait) = tokio::sync::oneshot::channel();
    let _source = Task(tokio::spawn(async move {
        let (mut tcp, _) = source.accept().await.unwrap();
        // A backlog larger than the record window spreads ranges over both
        // paths, so the blackholed one holds outstanding work when it fails.
        let backlog = vec![71; 32 * 1024 * 1024];
        tcp.write_all(&backlog).await.unwrap();
        wait.await.unwrap();
        // After probe recovery, a fresh backlog must use the restored path.
        tcp.write_all(&backlog).await.unwrap();
        tcp.shutdown().await.unwrap();
        let mut upload = Vec::new();
        tcp.read_to_end(&mut upload).await.unwrap();
        assert_eq!(upload, b"one-connection");
    }));
    let (mut tcp, status, _) = socks(listen, TCP, Address::Ip(at)).await;
    assert_eq!(status, 0);
    let (first_received, first_ready) = tokio::sync::oneshot::channel();
    let transfer = tokio::spawn(async move {
        tcp.write_all(b"one-connection").await.unwrap();
        tcp.shutdown().await.unwrap();
        let mut received = vec![0; 32 * 1024 * 1024];
        tcp.read_exact(&mut received).await.unwrap();
        first_received.send(tokio::time::Instant::now()).unwrap();
        tcp.read_to_end(&mut received).await.unwrap();
        received
    });
    timeout(Duration::from_secs(3), async {
        while packets.load(Ordering::Relaxed) < 65536 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    blocked.store(true, Ordering::Release);
    timeout(Duration::from_secs(6), async {
        while !pool.test_path_failed(&normal("a"), via) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("blackholed route continued receiving new data work");
    let native_progress = || {
        let snapshot = server_metrics
            .snapshot(false, "recovery-diagnostic", None)
            .unwrap();
        let path = snapshot["stats"]["paths"]
            .as_object()
            .unwrap()
            .values()
            .find(|path| path["peer_socket"].as_str() == Some(relay_peer.as_str()))
            .expect("authenticated relay path");
        let mut selected = serde_json::Map::new();
        for key in [
            "stream_frames_tx",
            "stream_frame_bytes_tx",
            "stream_send_buffer_bytes",
            "stream_unsent_bytes",
            "ack_frames_rx",
            "sent_packets",
            "lost_packets",
            "download_pacing_cap_bps",
            "capped_pacing_delays",
            "pacing_rate_bps",
            "congestion_window_bytes",
            "smoothed_rtt_ms",
            "min_rtt_ms",
            "native_rtt_probe",
            "closed",
        ] {
            let value = &path["quinn"][key];
            assert!(value.is_number() || value.is_boolean() || value.is_null());
            selected.insert(key.to_owned(), value.clone());
        }
        for key in ["path_id", "total_generations", "retired_generations"] {
            selected.insert(key.to_owned(), path[key].clone());
        }
        (
            path["connection_id"].as_u64().unwrap(),
            serde_json::Value::Object(selected),
        )
    };
    let recovery_at = tokio::time::Instant::now();
    let recovery_deadline = recovery_at + Duration::from_secs(10);
    blocked.store(false, Ordering::Release);
    let (_, recovery_start) = native_progress();
    eprintln!(
        "BLACKHOLE_DIAGNOSTIC {}",
        serde_json::json!({"phase": "recovery_start", "budget_us": 10_000_000,
            "recovery_elapsed_us": recovery_at.elapsed().as_micros(), "relay": recovery_start})
    );
    let (before_connection, before, first_at, saw_cap) =
        tokio::time::timeout_at(recovery_deadline, async {
            let first_at = first_ready.await.unwrap();
            let mut saw_cap = !recovery_start["download_pacing_cap_bps"].is_null();
            loop {
                let healthy = !pool.test_path_failed(&normal("a"), via);
                let (connection, progress) = native_progress();
                saw_cap |= !progress["download_pacing_cap_bps"].is_null();
                // A PING ACK restores liveness before old STREAM work or a
                // learned loss cap drains. Start fresh bulk only after both.
                if healthy
                    && progress["closed"] == false
                    && progress["stream_send_buffer_bytes"] == 0
                    && progress["stream_unsent_bytes"] == 0
                    && progress["download_pacing_cap_bps"].is_null()
                {
                    return (connection, progress, first_at, saw_cap);
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("recovered path did not become healthy and drain its first backlog and loss cap");
    let before_frames = before["stream_frames_tx"].as_u64().unwrap();
    let go_at = tokio::time::Instant::now();
    assert!(go_at <= recovery_deadline, "recovery exceeded its budget");
    let transfer_deadline = go_at + Duration::from_secs(8);
    go.send(()).unwrap();
    eprintln!(
        "BLACKHOLE_DIAGNOSTIC {}",
        serde_json::json!({"phase": "recovery_ready", "recovery_elapsed_us": go_at.duration_since(recovery_at).as_micros(),
            "first_payload_bytes": 32 * 1024 * 1024, "first_payload_before_recovery": first_at < recovery_at,
            "first_payload_elapsed_us": first_at.checked_duration_since(recovery_at).map(|d| d.as_micros()),
            "saw_nonnull_cap": saw_cap, "relay": before})
    );
    let received = tokio::time::timeout_at(transfer_deadline, transfer)
        .await
        .unwrap()
        .unwrap();
    let transfer_elapsed_us = go_at.elapsed().as_micros();
    assert_eq!(received.len(), 64 * 1024 * 1024);
    assert!(received.iter().all(|b| *b == 71));
    let (after_connection, at_completion) = native_progress();
    let same_connection = after_connection == before_connection;
    let immediate_pass = at_completion["stream_frames_tx"].as_u64().unwrap() >= before_frames + 32;
    eprintln!(
        "BLACKHOLE_DIAGNOSTIC {}",
        serde_json::json!({"phase": "fresh_backlog_complete", "budget_us": 8_000_000,
            "elapsed_us": go_at.elapsed().as_micros(), "recovery_plus_transfer_us": recovery_at.elapsed().as_micros(),
            "transfer_elapsed_us": transfer_elapsed_us, "received_bytes": received.len(),
            "same_connection": same_connection, "immediate_pass": immediate_pass, "relay": at_completion})
    );
    assert!(
        same_connection,
        "recovered native connection changed during fresh bulk"
    );
    assert!(
        tokio::time::Instant::now() <= transfer_deadline,
        "fresh bulk exceeded its budget"
    );
    assert!(
        // The default now sends bulk return data as STREAM frames. A burst of
        // at least 32 frames excludes isolated HTTP/3 control and probe traffic.
        immediate_pass,
        "restored path never resumed carrying native bulk payload; before_frames={before_frames}; final_observation={at_completion}"
    );
    empty(&identity, a).await;
}

#[tokio::test]
async fn aggregate_shutdown_releases_optional_leases_and_flow_admission_credit() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    let (a, _a) = start(root, "a", None, true).await;
    let (b, _b) = start(root, "b", Some(a), true).await;
    let identity = identity(root, "shutdown-client");
    let pool = test_pool(
        identity.clone(),
        vec![node("a", a), node("b", b)],
        vec![normal("a")],
    );
    wait_discovered(&pool, "a", 2, 3).await;
    assert_eq!(identity.status(b).await.unwrap().leases, 1);
    let (listen, listener) = local_listener(pool.clone(), "a").await;
    let (target, _echo) = echo().await;
    let (_tcp, status, _) = socks(listen, TCP, Address::Ip(target)).await;
    assert_eq!(status, 0);
    drop(listener);
    timeout(Duration::from_secs(4), pool.shutdown())
        .await
        .expect("normal shutdown left flow owners or leases pending");
    empty(&identity, a).await;
    assert_eq!(identity.status(b).await.unwrap().leases, 0);
    assert_eq!(pool.stream_budget.snapshot(), (0, 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queued_stream_bytes_are_charged_and_reset_reclaims_them_with_downlink_blocked() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let root = tempfile::tempdir().unwrap();
    let (at, _server) = start(root.path(), "a", None, true).await;
    let identity = identity(root.path(), "queued-client");
    let pool = test_pool(identity.clone(), vec![node("a", at)], vec![normal("a")]);
    let front = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let via = front.local_addr().unwrap();
    let back = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    back.connect(at).await.unwrap();
    let blocked = Arc::new(AtomicBool::new(false));
    let gate = blocked.clone();
    let _relay = Task(tokio::spawn(async move {
        let (mut up, mut down) = (vec![0; 65536], vec![0; 65536]);
        let mut peer = None;
        loop {
            tokio::select! {
                r = front.recv_from(&mut up) => {
                    let (n, from) = r.unwrap(); peer = Some(from);
                    back.send(&up[..n]).await.unwrap();
                }
                r = back.recv(&mut down) => {
                    let n = r.unwrap();
                    if !gate.load(Ordering::Acquire) && let Some(peer) = peer {
                        front.send_to(&down[..n], peer).await.unwrap();
                    }
                }
            }
        }
    }));
    pool.test_set_routes(&normal("a"), vec![via]);
    let (listen, _listener) = local_listener(pool.clone(), "a").await;
    let (target, _echo) = echo().await;
    let (mut tcp, status, _) = socks(listen, TCP, Address::Ip(target)).await;
    assert_eq!(status, 0);
    // Keep the upstream usable so cancellation can reach the exit. No received
    // data or ACK can get back: retained bytes must remain charged throughout.
    blocked.store(true, Ordering::Release);
    timeout(Duration::from_secs(2), tcp.write_all(&vec![83; 128 * 1024]))
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(2), async {
        loop {
            let snapshot = identity.status(at).await.unwrap().proxy.unwrap();
            if snapshot.buffered_bytes > 0 {
                assert_eq!(snapshot.tcp_flows, 1);
                assert!(snapshot.buffered_bytes <= 64 * 1024 * 1024);
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("stream bytes were retained without appearing in the host budget");
    socket2::SockRef::from(&tcp)
        .set_linger(Some(Duration::ZERO))
        .unwrap();
    drop(tcp);
    // Local ownership must be reclaimed even with no ACK path. An exhausted
    // QUIC congestion window cannot promise delivery of RESET until that
    // path recovers, so assert peer reclamation after restoring delivery.
    timeout(Duration::from_secs(4), async {
        while pool.stream_budget.snapshot() != (0, 0) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("cancelled local flow kept its stream or payload credit");
    blocked.store(false, Ordering::Release);
    empty(&identity, at).await;
    pool.shutdown().await;
    empty(&identity, at).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks_tcp_and_udp_connect_when_only_a_mesh_relay_can_reach_the_exit() {
    let root = tempfile::tempdir().unwrap();
    let (exit, _exit) = start(root.path(), "a", None, true).await;
    let (relay, _relay) = start(root.path(), "b", Some(exit), true).await;
    let identity = identity(root.path(), "relay-only");
    // The client sees an unresponsive direct endpoint. The relay's own
    // authenticated directory still has the reachable address for exit a.
    let blackhole = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let direct = blackhole.local_addr().unwrap();
    let pool = test_pool(
        identity.clone(),
        vec![node("a", direct), node("b", relay)],
        vec![normal("a")],
    );
    let (listen, _listener) = local_listener(pool.clone(), "a").await;
    let (target, _echo) = echo().await;
    let (mut tcp, status, _) = socks(listen, TCP, Address::Ip(target)).await;
    assert_eq!(status, 0);
    tcp.write_all(b"over mesh").await.unwrap();
    let mut response = [0; 9];
    timeout(Duration::from_secs(2), tcp.read_exact(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&response, b"over mesh");

    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (udp_control, bound) = associate_udp(listen, &udp).await;
    let destination = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let payloads = [vec![0x61; 1200], vec![0x62; 1370]];
    let requests = payloads.each_ref().map(|payload| {
        let mut request = vec![0, 0, 0];
        Address::Ip(destination.local_addr().unwrap()).encode(&mut request);
        request.extend(payload);
        request
    });
    for request in &requests {
        udp.send_to(request, bound).await.unwrap();
    }
    timeout(Duration::from_secs(2), async {
        let mut response = [0; 1500];
        let mut received = Vec::new();
        for _ in &payloads {
            let (n, peer) = destination.recv_from(&mut response).await.unwrap();
            received.push(response[..n].to_vec());
            destination.send_to(&response[..n], peer).await.unwrap();
        }
        received.sort_unstable();
        assert_eq!(received, payloads);
        let mut received = Vec::new();
        for _ in &requests {
            let (n, _) = udp.recv_from(&mut response).await.unwrap();
            received.push(response[..n].to_vec());
        }
        received.sort_unstable();
        assert_eq!(received, requests);
    })
    .await
    .unwrap();

    let routes = pool.test_addresses(&normal("a")).await;
    assert_eq!(routes.len(), 2);
    assert_eq!(routes[0], direct);
    assert_eq!(
        pool.transport_snapshot(&normal("a"))
            .into_keys()
            .collect::<Vec<_>>(),
        vec![routes[1]]
    );
    assert!(
        identity
            .status(relay)
            .await
            .unwrap()
            .active_relay_forward_bytes
            > 0
    );
    drop((tcp, udp_control));
    pool.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_rtt_excludes_a_far_relay_for_near_socks_but_admits_five_for_far_exit() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let (a, _a) = start(root, "a", None, true).await;
    let (b, _b) = start(root, "b", Some(a), true).await;
    let (c, _c) = start(root, "c", Some(a), true).await;
    let (d, _d) = start(root, "d", Some(a), true).await;
    let (far, _far) = start(root, "far", Some(a), true).await;
    let identity = identity(root, "latency-client");
    // The last server is already listening, but some relays may still be
    // waiting for the membership exchange that makes it an eligible exit.
    timeout(Duration::from_secs(15), async {
        loop {
            let mut ready = true;
            for peer in [a, b, c, d, far] {
                ready &= identity.status(peer).await.unwrap().directly_live_peers == 4;
            }
            if ready {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("five server membership did not converge");
    let nodes = vec![
        node("a", a),
        node("b", b),
        node("c", c),
        node("d", d),
        node("far", far),
    ];
    let measurements = |far_ms| {
        nodes
            .iter()
            .cloned()
            .zip([90, 94, 105, 112, far_ms].map(Duration::from_millis))
            .collect()
    };
    let mut measured = mesh::ClientLatencies::default();
    measured.update(&nodes, measurements(255));
    let (latencies, _) = tokio::sync::watch::channel(measured);
    let pool = client::Pool::with_latencies(
        identity.clone(),
        nodes.clone(),
        vec![normal("a"), normal("far")],
        None,
        Some(latencies.clone()),
    )
    .unwrap();
    pool.set_path_limit(5);
    assert!(pool.should_warm(&normal("a")));
    assert!(!pool.should_warm(&normal("far")));
    pool.prepare_stream(&normal("a")).await.unwrap();

    async fn wait_paths(pool: &client::Pool, exit: &str, count: usize) {
        timeout(Duration::from_secs(6), async {
            loop {
                if pool.test_addresses(&normal(exit)).await.len() == count
                    && pool.transport_snapshot(&normal(exit)).len() == count
                {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "exit {exit} did not authenticate {count} paths: {:?}",
                pool.transport_snapshot(&normal(exit)),
            )
        });
    }
    async fn download(listen: SocketAddr, bytes: usize) {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = target.local_addr().unwrap();
        let send = Task(tokio::spawn(async move {
            let (mut tcp, _) = target.accept().await.unwrap();
            let payload = vec![83; bytes];
            tcp.write_all(&payload).await.unwrap();
            tcp.shutdown().await.unwrap();
        }));
        let (mut stream, status, _) = socks(listen, TCP, Address::Ip(addr)).await;
        assert_eq!(status, 0);
        let mut result = Vec::new();
        timeout(Duration::from_secs(12), stream.read_to_end(&mut result))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result.len(), bytes);
        assert!(result.iter().all(|byte| *byte == 83));
        drop(send);
    }
    wait_paths(&pool, "a", 4).await;
    let (near_socks, _near_socks) = local_listener(pool.clone(), "a").await;
    download(near_socks, 4 * 1024 * 1024).await;
    let inactive = identity.status(far).await.unwrap();
    assert_eq!(inactive.leases, 0);
    assert_eq!(inactive.active_relay_forward_bytes, 0);
    assert_eq!(inactive.active_relay_return_bytes, 0);
    assert!(pool.transport_snapshot(&normal("far")).is_empty());

    // The same node can qualify when the measured client route improves,
    // and leaves an existing near session when the route becomes slow again.
    latencies.send_modify(|current| current.update(&nodes, measurements(109)));
    wait_paths(&pool, "a", 5).await;
    latencies.send_modify(|current| current.update(&nodes, measurements(255)));
    wait_paths(&pool, "a", 4).await;
    timeout(Duration::from_secs(5), async {
        while identity.status(far).await.unwrap().leases != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    let (far_socks, _far_socks) = local_listener(pool.clone(), "far").await;
    pool.prepare_stream(&normal("far")).await.unwrap();
    wait_paths(&pool, "far", 5).await;
    let mut before = Vec::new();
    for relay in [a, b, c, d] {
        before.push(
            identity
                .status(relay)
                .await
                .unwrap()
                .active_relay_return_bytes,
        );
    }
    download(far_socks, 24 * 1024 * 1024).await;
    for (relay, previous) in [a, b, c, d].into_iter().zip(before) {
        let status = identity.status(relay).await.unwrap();
        assert!(
            status.active_relay_return_bytes > previous + 65536,
            "{relay} did not carry download data"
        );
    }
    assert_eq!(identity.status(far).await.unwrap().leases, 0);
    pool.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prepared_paths_do_not_open_targets_and_cold_relays_do_not_hold_downloads() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    let (at, _server) = start(root, "a", None, true).await;
    let identity = identity(root, "prepare-client");
    let pool = test_pool(identity.clone(), vec![node("a", at)], vec![normal("a")]);
    let blackhole = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let cold = blackhole.local_addr().unwrap();
    pool.test_set_routes(&normal("a"), vec![at, cold]);
    pool.prepare_stream(&normal("a")).await.unwrap();
    timeout(Duration::from_secs(2), async {
        while pool.transport_snapshot(&normal("a")).len() != 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    empty(&identity, at).await;
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = target.local_addr().unwrap();
    let bytes = 4 * 1024 * 1024;
    let send = Task(tokio::spawn(async move {
        let (mut tcp, _) = target.accept().await.unwrap();
        tcp.write_all(&vec![37; bytes]).await.unwrap();
        tcp.shutdown().await.unwrap();
    }));
    let (listen, listener) = local_listener(pool.clone(), "a").await;
    // A cold path's four-second connect timeout must not become a data stall.
    timeout(Duration::from_secs(2), async {
        let (mut tcp, status, _) = socks(listen, TCP, Address::Ip(address)).await;
        assert_eq!(status, 0);
        let mut received = Vec::new();
        tcp.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, vec![37; bytes]);
        tcp.shutdown().await.unwrap();
    })
    .await
    .expect("download waited for an unready optional path");
    pool.test_set_routes(&normal("a"), vec![at]);
    assert_eq!(pool.test_addresses(&normal("a")).await, [at]);
    drop(listener);
    drop(send);
    pool.shutdown().await;
    empty(&identity, at).await;
    assert!(pool.transport_snapshot(&normal("a")).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_proxy_relay_is_reported_and_replaced_by_another_server() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    let (a, _a) = start(root, "a", None, true).await;
    let (b, relay_b) = start(root, "b", Some(a), true).await;
    let (c, relay_c) = start(root, "c", Some(a), true).await;
    let (d, relay_d) = start(root, "d", Some(a), true).await;
    let identity = identity(root, "health-client");
    let pool = test_pool(
        identity.clone(),
        vec![node("a", a), node("b", b), node("c", c), node("d", d)],
        vec![normal("a")],
    );
    pool.set_path_limit(3);
    let original = timeout(Duration::from_secs(5), async {
        loop {
            let routes = pool.test_addresses(&normal("a")).await;
            if routes.len() == 3 {
                break routes;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    prepare_paths(&pool, "a", 3)
        .await
        .expect("aggregate paths did not authenticate");
    let (listen, _listener) = local_listener(pool.clone(), "a").await;
    let (target, _echo) = echo().await;
    let (mut tcp, status, _) = socks(listen, TCP, Address::Ip(target)).await;
    assert_eq!(status, 0);
    let mut relays = [(b, Some(relay_b)), (c, Some(relay_c)), (d, Some(relay_d))];
    let mut stopped = false;
    for (address, task) in &mut relays {
        if identity.status(*address).await.unwrap().leases > 0 {
            drop(task.take());
            stopped = true;
            break;
        }
    }
    assert!(stopped, "fault injection did not stop an allocated relay");
    timeout(Duration::from_secs(5), async {
        loop {
            // Exercise the same TCP socket while the runtime observes a real
            // relay shutdown and the selector replaces its lease.
            tcp.write_all(&[71; 1024]).await.unwrap();
            let mut reply = [0; 1024];
            tcp.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, [71; 1024]);
            let routes = pool.test_addresses(&normal("a")).await;
            if routes.len() == 3
                && routes.iter().any(|p| !original.contains(p))
                && pool
                    .transport_snapshot(&normal("a"))
                    .keys()
                    .all(|p| routes.contains(p))
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("failed aggregate relay was never replaced");
    tcp.shutdown().await.unwrap();
    let mut end = Vec::new();
    tcp.read_to_end(&mut end).await.unwrap();
    assert_eq!(end, b"FIN");
    empty(&identity, a).await;
    pool.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_tcp_upload_repairs_loss_without_duplicating_target_bytes() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    let (a, _a) = start(root, "a", None, true).await;
    let (b, relay_b) = start(root, "b", Some(a), true).await;
    let (c, _c) = start(root, "c", Some(a), true).await;
    let identity = identity(root, "upload-replay");
    let pool = test_pool(
        identity.clone(),
        vec![node("a", a), node("b", b), node("c", c)],
        vec![normal("a")],
    );
    wait_discovered(&pool, "a", 3, 4).await;
    prepare_paths(&pool, "a", 3)
        .await
        .expect("upload paths did not authenticate before fault injection");
    let (listen, listener) = local_listener(pool.clone(), "a").await;
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = target.local_addr().unwrap();
    let payload: Vec<_> = (0..16 * 1024 * 1024).map(|i| (i % 239) as u8).collect();
    let expected = payload.clone();
    let target_task = tokio::spawn(async move {
        let (mut tcp, _) = target.accept().await.unwrap();
        let mut received = Vec::new();
        tcp.read_to_end(&mut received).await.unwrap();
        assert!(
            received == expected,
            "payload differs: {} vs {} bytes",
            received.len(),
            expected.len()
        );
        tcp.write_all(b"complete").await.unwrap();
        tcp.shutdown().await.unwrap();
    });
    let (mut tcp, status, _) = socks(listen, TCP, Address::Ip(at)).await;
    assert_eq!(status, 0);
    let transfer = tokio::spawn(async move {
        tcp.write_all(&payload).await.unwrap();
        tcp.shutdown().await.unwrap();
        let mut response = Vec::new();
        tcp.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"complete");
    });
    let mut last_status_error = None;
    timeout(Duration::from_secs(4), async {
        loop {
            // A transient control-stream reset is not evidence that the relay
            // carried the upload. Wait for a successful counter read within
            // the original deadline before injecting the fault.
            match identity.status(b).await {
                Ok(status) if status.active_relay_forward_bytes >= 65536 => break,
                Ok(_) => {}
                Err(error) => last_status_error = Some(error.to_string()),
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!("relay upload was not observed; last status error: {last_status_error:?}")
    });
    drop(relay_b);
    timeout(Duration::from_secs(12), transfer)
        .await
        .expect("upload did not move unacknowledged records to surviving paths")
        .unwrap();
    target_task.await.unwrap();
    empty(&identity, a).await;
    drop(listener);
    pool.shutdown().await;
    assert_eq!(identity.status(c).await.unwrap().leases, 0);
}

/// Manual WAN diagnosis only. Private topology/keys and the byte budget are
/// supplied in an ignored case file; ordinary tests never generate WAN traffic.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires an explicit bounded external fixture case"]
async fn single_tcp_external_route_diagnostic() {
    use serde::Deserialize;
    #[derive(Deserialize)]
    struct Case {
        label: String,
        connection_key: std::path::PathBuf,
        bootstrap: SocketAddr,
        exit: String,
        routes: Vec<SocketAddr>,
        target: SocketAddr,
        token: String,
        direction: String,
        bytes: usize,
        sha256: String,
    }
    let file = std::env::var("BRAIDPATH_WAN_CASE").expect("explicit case file required");
    let case: Case = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
    assert!(!case.routes.is_empty() && case.routes.len() <= 8);
    assert!(case.bytes > 0 && case.bytes <= 128 * 1024 * 1024);
    assert!(["upload", "download"].contains(&case.direction.as_str()));
    let _ = tracing_subscriber::fmt()
        .with_env_filter("warn,braidpath::runtime::proxy=debug")
        .try_init();
    timeout(Duration::from_secs(45), async {
        let root = tempfile::tempdir().unwrap();
        let identity = mesh::ClientIdentity::open(root.path().join("client"), &case.connection_key).unwrap();
        let nodes = identity.discover(case.bootstrap).await.unwrap();
        let pool = test_pool(identity.clone(), nodes, vec![normal(&case.exit)]);
        pool.test_set_routes(&normal(&case.exit), case.routes);
        let (listen, listener) = local_listener(pool.clone(), &case.exit).await;
        let (mut tcp, status, _) = socks(listen, TCP, Address::Ip(case.target)).await;
        assert_eq!(status, 0);
        let request = serde_json::json!({"token":case.token,"direction":case.direction,"bytes":case.bytes});
        tcp.write_all(format!("{request}\n").as_bytes()).await.unwrap();
        let mut ready = [0;3]; tcp.read_exact(&mut ready).await.unwrap(); assert_eq!(&ready,b"OK\n");
        let start = std::time::Instant::now();
        let mut transferred = 0;
        let mut buffer = vec![b'Z';65536];
        while transferred < case.bytes {
            let n = buffer.len().min(case.bytes-transferred);
            if case.direction=="upload" { tcp.write_all(&buffer[..n]).await.unwrap(); transferred+=n; }
            else {
                let received=tcp.read(&mut buffer[..n]).await.unwrap(); assert!(received>0,"short download at {transferred}");
                assert!(buffer[..received].iter().all(|&byte|byte==b'Z'),"payload corruption"); transferred+=received;
            }
        }
        if case.direction=="upload" {tcp.shutdown().await.unwrap();}
        let mut response=Vec::new(); tcp.read_to_end(&mut response).await.unwrap();
        let seconds=start.elapsed().as_secs_f64();
        let result:serde_json::Value=serde_json::from_slice(&response).unwrap();
        assert_eq!(result["bytes"].as_u64(),Some(case.bytes as u64)); assert_eq!(result["sha256"].as_str(),Some(case.sha256.as_str()));
        drop(tcp); drop(listener); pool.shutdown().await;
        println!("WAN_CASE={}",serde_json::json!({"label":case.label,"direction":case.direction,"bytes":transferred,"seconds":seconds,"mbps":transferred as f64*8.0/seconds/1e6,"local_tcp_connections":1,"target_tcp_connections":1,"verified":true,"fixture":result}));
    }).await.expect("bounded WAN case exceeded its deadline");
}

#[tokio::test]
async fn live_lanes_deliver_interactive_turns_before_batch_completion_or_tcp_eof() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    let (a, _server) = start(root, "a", None, true).await;
    let identity = identity(root, "interactive-lane");
    let pool = test_pool(identity.clone(), vec![node("a", a)], vec![normal("a")]);
    let (listen, listener) = local_listener(pool.clone(), "a").await;
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = target.local_addr().unwrap();
    let peer = Task(tokio::spawn(async move {
        let (mut tcp, _) = target.accept().await.unwrap();
        let mut request = [0; 3];
        tcp.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"one");
        tcp.write_all(b"first").await.unwrap();
        tcp.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"two");
        tcp.write_all(b"second").await.unwrap();
        let mut rest = Vec::new();
        tcp.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty());
        tcp.shutdown().await.unwrap();
    }));
    let (mut tcp, status, _) = socks(listen, TCP, Address::Ip(at)).await;
    assert_eq!(status, 0);
    tcp.write_all(b"one").await.unwrap();
    let mut first = [0; 5];
    timeout(Duration::from_secs(3), tcp.read_exact(&mut first))
        .await
        .expect("first turn waited for an entire lane")
        .unwrap();
    assert_eq!(&first, b"first");
    tcp.write_all(b"two").await.unwrap();
    let mut second = [0; 6];
    timeout(Duration::from_secs(3), tcp.read_exact(&mut second))
        .await
        .expect("second turn waited for TCP EOF")
        .unwrap();
    assert_eq!(&second, b"second");
    tcp.shutdown().await.unwrap();
    let mut tail = Vec::new();
    tcp.read_to_end(&mut tail).await.unwrap();
    assert!(tail.is_empty());
    empty(&identity, a).await;
    drop(listener);
    pool.shutdown().await;
    drop(peer);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idle_streaming_flows_do_not_starve_an_active_flow_and_all_release() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    let (a, _server) = start(root, "a", None, true).await;
    let identity = identity(root, "idle-lanes");
    let pool = test_pool(identity.clone(), vec![node("a", a)], vec![normal("a")]);
    let (listen, listener) = local_listener_capacity(
        pool.clone(),
        "a",
        crate::runtime::tunnel::tcp::MAX_TCP_FLOWS,
    )
    .await;
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = target.local_addr().unwrap();
    let peer = Task(tokio::spawn(async move {
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                accepted=target.accept()=>{let(mut tcp,_)=accepted.unwrap();tasks.spawn(async move {let mut input=[0;4];let n=tcp.read(&mut input).await.unwrap();if n>0 {tcp.write_all(b"PONG").await.unwrap();let mut tail=Vec::new();tcp.read_to_end(&mut tail).await.unwrap();}tcp.shutdown().await.unwrap();});},
                _=tasks.join_next(),if !tasks.is_empty()=>{},
            }
        }
    }));
    // Above the former 64-flow limit; idle byte streams use no per-path RPCs.
    let flows = 96;
    let mut idle = Vec::new();
    for _ in 0..flows {
        let (tcp, status, _) = socks(listen, TCP, Address::Ip(at)).await;
        assert_eq!(status, 0);
        idle.push(tcp);
    }
    let held = identity.status(a).await.unwrap().proxy.unwrap();
    assert_eq!(held.tcp_flows, flows);
    assert_eq!(
        held.control_streams, 0,
        "TCP flows must not occupy native UDP handlers"
    );
    let (mut active, status, _) = socks(listen, TCP, Address::Ip(at)).await;
    assert_eq!(status, 0);
    active.write_all(b"PING").await.unwrap();
    let mut reply = [0; 4];
    timeout(Duration::from_secs(5), active.read_exact(&mut reply))
        .await
        .expect("idle lane requests starved active data")
        .unwrap();
    assert_eq!(&reply, b"PONG");
    drop(active);
    drop(idle);
    empty(&identity, a).await;
    drop(listener);
    pool.shutdown().await;
    drop(peer);
}

#[tokio::test]
async fn game_socks_download_and_fragmented_udp_share_one_aggregate_session() {
    let root = tempfile::tempdir().unwrap();
    let (at, _server, server_metrics) = start_metered(root.path(), "a", None, true).await;
    let identity = identity(root.path(), "game-socks");
    let game = SessionKey::new("a", SessionMode::Game);
    let pool = test_pool(identity.clone(), vec![node("a", at)], vec![game.clone()]);
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen = socket.local_addr().unwrap();
    let listener = Task(tokio::spawn(client::listen(
        socket,
        pool.clone(),
        game.clone(),
        Arc::new(Semaphore::new(16)),
        false,
    )));
    let destination = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let endpoint = destination.local_addr().unwrap();
    let echo = Task(tokio::spawn(async move {
        let mut bytes = [0; 4096];
        loop {
            let (n, peer) = destination.recv_from(&mut bytes).await.unwrap();
            destination.send_to(&bytes[..n], peer).await.unwrap();
        }
    }));
    let bulk = vec![67; 2 * 1024 * 1024];
    let tcp_target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_at = tcp_target.local_addr().unwrap();
    let expected = bulk.clone();
    let (kick, start_download) = tokio::sync::oneshot::channel();
    let bulk_source = Task(tokio::spawn(async move {
        let (mut peer, _) = tcp_target.accept().await.unwrap();
        start_download.await.unwrap();
        peer.write_all(&bulk).await.unwrap();
        peer.shutdown().await.unwrap();
        let mut upstream = Vec::new();
        peer.read_to_end(&mut upstream).await.unwrap();
        assert_eq!(upstream, b"upload stays on DATAGRAM");
    }));
    let (mut download, status, _) = socks(listen, TCP, Address::Ip(target_at)).await;
    assert_eq!(status, 0);
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (control, status, bound) =
        socks(listen, UDP, Address::Ip(client.local_addr().unwrap())).await;
    assert_eq!(status, 0);
    let Address::Ip(bound) = bound else {
        panic!("UDP relay address")
    };
    let payload = vec![53; 1800];
    let mut packet = vec![0, 0, 0];
    Address::Ip(endpoint).encode(&mut packet);
    packet.extend_from_slice(&payload);
    kick.send(()).unwrap();
    let mut delivered = Vec::new();
    let tcp = async {
        download
            .write_all(b"upload stays on DATAGRAM")
            .await
            .unwrap();
        download.shutdown().await.unwrap();
        download.read_to_end(&mut delivered).await.unwrap();
    };
    let udp = async {
        let mut response = [0; 4096];
        let mut returned = false;
        // Exercise fresh complete messages over several scheduler turns.
        // Hosted CI can deschedule the entire process beyond a 10 ms Game
        // deadline. The deterministic sender tests cover exact expiration.
        for sequence in 0..16u8 {
            *packet.last_mut().unwrap() = sequence;
            client.send_to(&packet, bound).await.unwrap();
            if let Ok(Ok((n, source))) =
                timeout(Duration::from_millis(40), client.recv_from(&mut response)).await
            {
                assert_eq!(source, bound);
                assert_eq!(n, packet.len());
                assert_eq!(&response[..n - 1], &packet[..n - 1]);
                assert!(response[n - 1] <= sequence);
                returned = true;
                break;
            }
        }
        assert!(
            returned,
            "no complete fragmented UDP response on the shared SOCKS listener"
        );
    };
    tokio::join!(
        async {
            timeout(Duration::from_secs(10), tcp)
                .await
                .expect("native TCP completion")
        },
        udp
    );
    assert_eq!(delivered, expected);
    let stream_metrics = pool.test_stream_metrics(&game);
    let observed = timeout(Duration::from_secs(3), async {
        loop {
            let mut shared_session = None;
            stream_metrics.state(|state| {
                assert_eq!(state.sessions.len(), 1);
                for (id, directions) in &state.sessions {
                    if directions
                        .get(stats::FORWARD)
                        .and_then(|d| d.tcp_streams.as_ref())
                        .is_some_and(|streams| {
                            streams.native_return_accepted_bytes > 0
                                && streams.udp_datagrams_from_tunnel >= 1
                        })
                    {
                        shared_session = Some(id.clone());
                    }
                }
            });
            if let Some(id) = shared_session {
                let mut paths = 0;
                server_metrics.state(|state| {
                    paths = state
                        .paths
                        .values()
                        .filter(|path| {
                            path.session_id == id
                                && path.authenticated
                                && path.game_originals_admitted_by_quinn > 0
                        })
                        .count();
                });
                if paths == 1 {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    if observed.is_err() {
        stream_metrics.state(|state| {
            for (session, dirs) in &state.sessions {
                for (dir, stats) in dirs {
                    eprintln!("{session} {dir} {:?}", stats.tcp_streams);
                }
            }
        });
        server_metrics.state(|state| {
            for path in state.paths.values() {
                eprintln!(
                    "{}:{} {} auth={} game={} copies={}",
                    path.session_id,
                    path.path_id,
                    path.sending_direction,
                    path.authenticated,
                    path.game_originals_admitted_by_quinn,
                    path.game_copies_admitted_by_quinn
                );
            }
        });
        panic!("mixed session needs native data and the Game UDP original");
    }

    drop(bulk_source);
    let status = identity.status(at).await.unwrap().proxy.unwrap();
    assert_eq!(status.udp_associations, 1);
    assert_eq!(status.udp_destinations, 1);
    assert_eq!(status.udp_flows, 0);
    assert_eq!(status.control_streams, 0);
    drop(control);
    drop(listener);
    pool.shutdown().await;
    drop(echo);
}

#[tokio::test]
async fn one_client_serves_fixed_exits_and_socks_tcp_udp_with_exit_failure_isolation() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    let (target_a, _echo_a) = echo_with_finish(b"A-END").await;
    let (target_b, _echo_b) = echo_with_finish(b"B-END").await;
    let (a, _server_a, _) = start_metered_target(root, "a", None, true, Some(target_a)).await;
    let (b, server_b, _) = start_metered_target(root, "b", Some(a), true, Some(target_b)).await;
    // UDP and TCP have separate port namespaces. Keep distinct TCP
    // reservations while preparing identity, then hand them to the client.
    let reserved =
        std::array::from_fn::<_, 3, _>(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
    let [socks_at, fixed_a, fixed_b] = reserved.each_ref().map(|s| s.local_addr().unwrap());
    let unified_identity = identity(root, "unified");
    drop(reserved);
    let mut process = Task(tokio::spawn(client(ClientOptions {
        identity: unified_identity,
        connect: vec![a, b],
        exits: vec!["a".into()],
        listen: socks_at,
        socks5: vec![],
        game_exits: vec![],
        game_listen: "127.0.0.1:0".parse().unwrap(),
        game_socks5: vec![],
        tcp_forward: vec![
            Listener {
                exit: "a".into(),
                address: fixed_a,
            },
            Listener {
                exit: "b".into(),
                address: fixed_b,
            },
        ],
        paths: 2,
        interface: None,
        socks5_early_reply: false,
        game_socks5_early_reply: false,
        status_socket: None,
    })));
    timeout(Duration::from_secs(5), async {
        loop {
            if process.0.is_finished() {
                panic!("unified startup: {:?}", (&mut process.0).await);
            }
            if TcpStream::connect(socks_at).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    async fn transfer(mut tcp: TcpStream, marker: &[u8]) {
        let payload: Vec<_> = (0..65_536).map(|index| (index % 251) as u8).collect();
        let (mut r, mut w) = tcp.split();
        let send = async {
            w.write_all(&payload).await.unwrap();
            w.shutdown().await.unwrap();
        };
        let read = async {
            let mut out = Vec::new();
            r.read_to_end(&mut out).await.unwrap();
            out
        };
        let (_, out) = timeout(Duration::from_secs(8), async { tokio::join!(send, read) })
            .await
            .unwrap();
        assert_eq!(&out[..payload.len()], payload.as_slice());
        assert_eq!(&out[payload.len()..], marker);
    }
    let (socks_tcp, status, _) = socks(socks_at, TCP, Address::Ip(target_a)).await;
    assert_eq!(status, 0);
    let first = TcpStream::connect(fixed_a).await.unwrap();
    let second = TcpStream::connect(fixed_b).await.unwrap();
    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target_at = target.local_addr().unwrap();
    let _echo_udp = Task(tokio::spawn(async move {
        let mut buffer = [0; 4096];
        loop {
            let (n, peer) = target.recv_from(&mut buffer).await.unwrap();
            target.send_to(&buffer[..n], peer).await.unwrap();
        }
    }));
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (_association, status, bound) =
        socks(socks_at, UDP, Address::Ip(udp.local_addr().unwrap())).await;
    assert_eq!(status, 0);
    let Address::Ip(bound) = bound else {
        panic!("UDP relay address")
    };
    let datagram = async {
        let mut packet = vec![0, 0, 0];
        Address::Ip(target_at).encode(&mut packet);
        packet.extend_from_slice(b"independent UDP");
        udp.send_to(&packet, bound).await.unwrap();
        let mut reply = [0; 4096];
        let (n, _) = timeout(Duration::from_secs(5), udp.recv_from(&mut reply))
            .await
            .unwrap()
            .unwrap();
        let (address, body) = protocol::packet(&reply[3..n]).await.unwrap();
        assert_eq!(address, Address::Ip(target_at));
        assert_eq!(body, b"independent UDP");
    };
    tokio::join!(
        transfer(first, b"A-END"),
        transfer(second, b"B-END"),
        transfer(socks_tcp, b"A-END"),
        datagram
    );
    server_b.0.abort();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    if process.0.is_finished() {
        panic!(
            "exit outage stopped unified client: {:?}",
            (&mut process.0).await
        );
    }
    let first = TcpStream::connect(fixed_a).await.unwrap();
    transfer(first, b"A-END").await;
    let (tcp, status, _) = socks(socks_at, TCP, Address::Ip(target_a)).await;
    assert_eq!(status, 0);
    transfer(tcp, b"A-END").await;
    let _restarted_b = Task(tokio::spawn(mesh::serve(mesh::ServerOptions {
        dir: root.join("b"),
        id: "b".into(),
        listen: b,
        advertise: b,
        advertise_alternate: None,
        relay_ports: None,
        target: None,
        tcp_target: Some(target_b),
        proxy: Some(ServerConfig {
            allow_private: true,
        }),
        join: Some(a),
        join_key: Some(root.join("a/server-key.json")),
        rate: crate::runtime::MAX_RATE_BPS,
        stats: stats::Metrics::new("restarted-b"),
    })));
    transfer(TcpStream::connect(fixed_b).await.unwrap(), b"B-END").await;
}

#[test]
fn fixed_forward_plans_reject_exposure_and_conflicting_listeners() {
    let socks = vec![Listener {
        exit: "a".into(),
        address: "127.0.0.1:1080".parse().unwrap(),
    }];
    for forwards in [
        vec![Listener {
            exit: "a".into(),
            address: "0.0.0.0:2080".parse().unwrap(),
        }],
        vec![Listener {
            exit: "a".into(),
            address: socks[0].address,
        }],
        vec![
            Listener {
                exit: "a".into(),
                address: "127.0.0.1:2080".parse().unwrap(),
            },
            Listener {
                exit: "a".into(),
                address: "127.0.0.1:2081".parse().unwrap(),
            },
        ],
    ] {
        assert!(client::validate_listeners(&socks, &[], &forwards).is_err());
    }
}

#[test]
fn all_listener_modes_share_address_and_session_limits() {
    let base = "127.0.0.1:1080".parse().unwrap();
    let exits: Vec<_> = (0..8).map(|index| format!("node-{index}")).collect();
    let normal = client::listener_plan(&exits, base, &[]).unwrap();
    let game = client::listener_plan(&exits, "127.0.0.1:1090".parse().unwrap(), &[]).unwrap();
    let forward = "node-0=127.0.0.1:2090".parse::<Listener>().unwrap();

    assert_eq!(
        client::validate_listeners(&normal, &game, &[])
            .unwrap()
            .len(),
        8
    );
    assert!(client::validate_listeners(&normal, &game, &[forward]).is_err());
    assert!(client::validate_listeners(&normal, &normal, &[]).is_err());
    assert!(client::validate_listeners(&normal[..1], &game[..1], &game[..1]).is_err());
    assert!(client::validate_listeners(&[], &[], &[]).is_err());

    let explicit = "node-0=127.0.0.1:0".parse::<Listener>().unwrap();
    let game = client::listener_plan(&[], base, std::slice::from_ref(&explicit)).unwrap();
    assert_eq!(game, std::slice::from_ref(&explicit));
    assert!(client::validate_listeners(&[], &game, &[]).is_ok());
    assert!(client::validate_listeners(&[], &[], &[explicit]).is_ok());
}

#[tokio::test]
async fn fixed_only_proxy_client_serves_without_any_socks_listeners() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    let (target, _echo) = echo().await;
    let (server, _server, _) = start_metered_target(root, "a", None, true, Some(target)).await;
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = reservation.local_addr().unwrap();
    let identity = identity(root, "fixed-only");
    drop(reservation);
    let mut process = Task(tokio::spawn(client(ClientOptions {
        identity,
        connect: vec![server],
        exits: vec![],
        listen: address,
        socks5: vec![],
        game_exits: vec![],
        game_listen: address,
        game_socks5: vec![],
        tcp_forward: vec![Listener {
            exit: "a".into(),
            address,
        }],
        paths: 1,
        interface: None,
        socks5_early_reply: true,
        game_socks5_early_reply: true,
        status_socket: None,
    })));
    timeout(Duration::from_secs(8), async {
        let mut stream = loop {
            tokio::select! {
                result = &mut process.0 => panic!("fixed-only client exited: {result:?}"),
                result = TcpStream::connect(address) => {
                    if let Ok(stream) = result { break stream; }
                }
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        };
        stream.write_all(b"fixed only").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"fixed onlyFIN");
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn default_ordered_udp_survives_single_path_failure_within_same_association() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    let (a, _a) = start(root, "a", None, true).await;
    let (b, relay_b) = start(root, "b", Some(a), true).await;
    let (c, _c) = start(root, "c", Some(a), true).await;
    let identity = identity(root, "udp-failover-client");
    let pool = test_pool(
        identity.clone(),
        vec![node("a", a), node("b", b), node("c", c)],
        vec![normal("a")],
    );
    wait_discovered(&pool, "a", 3, 5).await;
    prepare_paths(&pool, "a", 3).await.unwrap();
    let (listen, _listener) = local_listener(pool.clone(), "a").await;
    let echo = udp_socket("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let target = echo.local_addr().unwrap();
    let _echo = Task(tokio::spawn(echo_datagrams(echo, 65_536)));
    let udp = udp_socket("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let (control, bound) = associate_udp(listen, &udp).await;
    let mut reply = vec![0; 65_536];
    for (seq, size) in [(1u8, 1_200usize), (2u8, 32_768usize)] {
        let mut req = vec![0, 0, 0];
        Address::Ip(target).encode(&mut req);
        req.resize(req.len() + size, seq);
        udp.send_to(&req, bound).await.unwrap();
        let (n, _) = timeout(Duration::from_secs(5), udp.recv_from(&mut reply))
            .await
            .unwrap()
            .unwrap();
        let (addr, body) = protocol::packet(&reply[3..n]).await.unwrap();
        assert_eq!(addr, Address::Ip(target));
        assert_eq!(body.len(), size);
        assert!(body.iter().all(|b| *b == seq));
    }
    // Sever one relay path while keeping the same SOCKS5 UDP association alive.
    drop(relay_b);
    for seq in 10u8..18u8 {
        let size = if seq % 2 == 0 { 16_384 } else { 1_350 };
        let mut req = vec![0, 0, 0];
        Address::Ip(target).encode(&mut req);
        req.resize(req.len() + size, seq);
        udp.send_to(&req, bound).await.unwrap();
        let (n, _) = timeout(Duration::from_secs(8), udp.recv_from(&mut reply))
            .await
            .expect("ordered UDP association stalled after single path failure")
            .unwrap();
        let (addr, body) = protocol::packet(&reply[3..n]).await.unwrap();
        assert_eq!(addr, Address::Ip(target));
        assert_eq!(body.len(), size);
        assert!(body.iter().all(|b| *b == seq));
    }
    drop(control);
    empty(&identity, a).await;
    pool.shutdown().await;
}

#[tokio::test]
async fn ordered_udp_flows_do_not_consume_tcp_flow_permits() {
    let root = tempfile::tempdir().unwrap();
    let (at, _server) = start(root.path(), "a", None, true).await;
    let identity = identity(root.path(), "udp-tcp-isolation");
    let pool = test_pool(identity.clone(), vec![node("a", at)], vec![normal("a")]);
    let (listen, _listener) = local_listener(pool.clone(), "a").await;
    let mut udp_targets = Vec::new();
    let mut echoes = tokio::task::JoinSet::new();
    for _ in 0..4 {
        let sock = udp_socket("127.0.0.1:0".parse().unwrap()).await.unwrap();
        udp_targets.push(sock.local_addr().unwrap());
        echoes.spawn(async move {
            let mut buf = [0; 2048];
            loop {
                let (n, peer) = sock.recv_from(&mut buf).await.unwrap();
                sock.send_to(&buf[..n], peer).await.unwrap();
            }
        });
    }
    let udp = udp_socket("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let (control, bound) = associate_udp(listen, &udp).await;
    let mut reply = [0; 2048];
    for target in &udp_targets {
        let mut req = vec![0, 0, 0];
        Address::Ip(*target).encode(&mut req);
        req.extend_from_slice(b"dns-like");
        udp.send_to(&req, bound).await.unwrap();
        let (n, _) = timeout(Duration::from_secs(5), udp.recv_from(&mut reply))
            .await
            .unwrap()
            .unwrap();
        let (addr, body) = protocol::packet(&reply[3..n]).await.unwrap();
        assert_eq!(addr, Address::Ip(*target));
        assert_eq!(body, b"dns-like");
    }
    let snap = identity.status(at).await.unwrap().proxy.unwrap();
    assert_eq!(snap.tcp_flows, 0);
    assert_eq!(snap.udp_flows, 4);
    assert_eq!(snap.udp_destinations, 4);
    assert_eq!(snap.streams, 4);

    let (tcp_target, _echo_tcp) = echo().await;
    let (tcp1, status1, _) = socks(listen, TCP, Address::Ip(tcp_target)).await;
    let (tcp2, status2, _) = socks(listen, TCP, Address::Ip(tcp_target)).await;
    assert_eq!((status1, status2), (0, 0));
    let snap = identity.status(at).await.unwrap().proxy.unwrap();
    assert_eq!(snap.tcp_flows, 2);
    assert_eq!(snap.udp_flows, 4);
    assert_eq!(snap.streams, 6);

    drop((tcp1, tcp2, control));
    empty(&identity, at).await;
    pool.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_native_upload_handles_slow_target_backpressure_without_stalling_interactive_and_udp()
{
    let root = tempfile::tempdir().unwrap();
    let (at, _server, server_metrics) = start_metered(root.path(), "a", None, true).await;
    let identity = identity(root.path(), "native-upload-backpressure");
    let pool = test_pool(identity.clone(), vec![node("a", at)], vec![normal("a")]);
    let (listen, _listener) = local_listener(pool.clone(), "a").await;
    let slow_target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_at = slow_target.local_addr().unwrap();
    let payload: Vec<u8> = (0..2 * 1024 * 1024).map(|i| (i % 241) as u8).collect();
    let expected = payload.clone();
    let slow_reader = tokio::spawn(async move {
        let (mut tcp, _) = slow_target.accept().await.unwrap();
        let mut received = Vec::with_capacity(expected.len());
        let mut chunk = vec![0u8; 65_536];
        while received.len() < expected.len() {
            let n = tcp.read(&mut chunk).await.unwrap();
            assert!(n > 0, "unexpected EOF at {}", received.len());
            received.extend_from_slice(&chunk[..n]);
            // Pace reads to exercise server-side native receive backpressure.
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(received, expected);
        tcp.write_all(b"SLOW-OK").await.unwrap();
        tcp.shutdown().await.unwrap();
    });
    let (mut upload, status, _) = socks(listen, TCP, Address::Ip(slow_at)).await;
    assert_eq!(status, 0);
    let upload_task = tokio::spawn(async move {
        upload.write_all(&payload).await.unwrap();
        upload.shutdown().await.unwrap();
        let mut ack = Vec::new();
        upload.read_to_end(&mut ack).await.unwrap();
        assert_eq!(ack, b"SLOW-OK");
    });

    // While slow bulk upload is active, both interactive TCP and ordered UDP stay responsive.
    let (echo_at, _echo) = echo().await;
    let (mut interactive, status, _) = socks(listen, TCP, Address::Ip(echo_at)).await;
    assert_eq!(status, 0);
    interactive.write_all(b"ping-under-upload").await.unwrap();
    let mut pong = [0u8; 17];
    timeout(Duration::from_secs(3), interactive.read_exact(&mut pong))
        .await
        .expect("interactive TCP stalled under native upload")
        .unwrap();
    assert_eq!(&pong, b"ping-under-upload");
    drop(interactive);

    let udp_echo = udp_socket("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let udp_target = udp_echo.local_addr().unwrap();
    let _udp_echo = Task(tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let (n, peer) = udp_echo.recv_from(&mut buf).await.unwrap();
            udp_echo.send_to(&buf[..n], peer).await.unwrap();
        }
    }));
    let udp = udp_socket("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let (control, bound) = associate_udp(listen, &udp).await;
    let mut req = vec![0, 0, 0];
    Address::Ip(udp_target).encode(&mut req);
    req.extend_from_slice(b"udp-under-upload");
    udp.send_to(&req, bound).await.unwrap();
    let mut reply = [0u8; 2048];
    let (n, _) = timeout(Duration::from_secs(3), udp.recv_from(&mut reply))
        .await
        .expect("ordered UDP stalled under native upload")
        .unwrap();
    let (_, body) = protocol::packet(&reply[3..n]).await.unwrap();
    assert_eq!(body, b"udp-under-upload");
    drop(control);

    timeout(Duration::from_secs(15), upload_task)
        .await
        .expect("slow native upload timed out")
        .unwrap();
    slow_reader.await.unwrap();
    let mut native_accepted = 0u64;
    server_metrics.state(|state| {
        for directions in state.sessions.values() {
            for direction in directions.values() {
                if let Some(streams) = &direction.tcp_streams {
                    native_accepted += streams.native_return_accepted_bytes;
                }
            }
        }
    });
    assert!(
        native_accepted >= 1024 * 1024,
        "server accepted only {native_accepted} bytes natively"
    );
    empty(&identity, at).await;
    pool.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_cold_socks_streams_coalesce_with_background_warmup() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    let (at, _server) = start(root, "a", None, true).await;
    let identity = identity(root, "cold-coalesce-client");
    let pool = test_pool(identity.clone(), vec![node("a", at)], vec![normal("a")]);
    let (listen, _listener) = local_listener(pool.clone(), "a").await;
    let (target, _echo) = echo().await;
    let warmup = {
        let pool = pool.clone();
        tokio::spawn(async move { pool.prepare_stream(&normal("a")).await })
    };
    let mut clients = tokio::task::JoinSet::new();
    for i in 0..4u8 {
        clients.spawn(async move {
            let (mut tcp, status, _) = socks(listen, TCP, Address::Ip(target)).await;
            assert_eq!(status, 0);
            let msg = [i + 1; 4096];
            tcp.write_all(&msg).await.unwrap();
            tcp.shutdown().await.unwrap();
            let mut out = Vec::new();
            tcp.read_to_end(&mut out).await.unwrap();
            assert_eq!(&out[..msg.len()], &msg);
            assert_eq!(&out[msg.len()..], b"FIN");
        });
    }
    warmup.await.unwrap().unwrap();
    while let Some(res) = clients.join_next().await {
        res.unwrap();
    }
    let mut sessions = 0;
    pool.test_stream_metrics(&normal("a"))
        .state(|state| sessions = state.sessions.len());
    assert_eq!(
        sessions, 1,
        "warmup and 4 cold SOCKS streams must share 1 session"
    );
    empty(&identity, at).await;
    pool.shutdown().await;
}
