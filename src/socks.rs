use crate::*;
use crate::{
    datagram::MAX_UDP,
    session::Session,
    wire::{Address, Target},
};
use bytes::{BufMut, Bytes, BytesMut};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::atomic::Ordering::Relaxed,
    time::Instant,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    net::{TcpStream, UdpSocket, lookup_host},
    sync::mpsc,
    task::JoinSet,
};

fn permitted(ip: IpAddr, private: bool) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v) => {
            let [a, b, c, _] = v.octets();
            if a == 0 || a >= 224 || v.is_broadcast() {
                return false;
            }
            private
                || !(v.is_loopback()
                    || v.is_private()
                    || v.is_link_local()
                    || v.is_documentation()
                    || (a == 100 && (64..128).contains(&b))
                    || (a == 198 && (18..=19).contains(&b))
                    || (a == 192 && ((b == 0 && c == 0) || (b == 88 && c == 99))))
        }
        IpAddr::V6(v) => {
            if v.is_multicast() || v.is_unspecified() {
                return false;
            }
            let [a, b, ..] = v.segments();
            private
                || ((0x2000..0x4000).contains(&a)
                    && a != 0x2002
                    && !(a == 0x2001 && (b < 0x200 || b == 0xdb8))
                    && a & 0xfff0 != 0x3ff0)
        }
    }
}
async fn resolve(config: &cli::Services, addr: Address) -> Result<Vec<SocketAddr>> {
    ensure!(config.proxy, "proxy disabled");
    let mut addrs = match addr {
        Address::Ip(ip) => vec![ip],
        Address::Domain(name, port) => {
            ensure!(
                !name.is_empty()
                    && name.len() <= 255
                    && name
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c)),
                "invalid host"
            );
            lookup_host((name.as_str(), port)).await?.take(16).collect()
        }
    };
    // Connect only to the exact endpoints approved after resolution.
    addrs.retain(|a| a.port() != 0 && permitted(a.ip(), config.proxy_allow_private));
    ensure!(!addrs.is_empty(), "destination unavailable");
    Ok(addrs)
}
pub async fn connect_tcp(config: &cli::Services, addr: Address) -> Result<TcpStream> {
    let addrs = resolve(config, addr).await?;
    Ok(TcpStream::connect(addrs.as_slice()).await?)
}
pub async fn connect_udp(config: &cli::Services, addr: Address) -> Result<UdpSocket> {
    let target = resolve(config, addr).await?[0];
    let sock = UdpSocket::bind(net::wildcard(target)).await?;
    sock.connect(target).await?;
    Ok(sock)
}
pub fn parse(buf: &[u8]) -> Result<(Address, usize)> {
    ensure!(buf.len() >= 4, "short address");
    let port = |offset: usize| u16::from_be_bytes([buf[offset], buf[offset + 1]]);
    Ok(match buf[0] {
        1 if buf.len() >= 7 => (
            Address::Ip(SocketAddr::new(
                Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]).into(),
                port(5),
            )),
            7,
        ),
        4 if buf.len() >= 19 => {
            let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&buf[1..17])?);
            (Address::Ip(SocketAddr::new(ip.into(), port(17))), 19)
        }
        3 if buf[1] != 0 && buf.len() >= buf[1] as usize + 4 => {
            let end = 2 + buf[1] as usize;
            (
                Address::Domain(std::str::from_utf8(&buf[2..end])?.into(), port(end)),
                end + 2,
            )
        }
        _ => bail!("invalid SOCKS address"),
    })
}
async fn request(tcp: &mut TcpStream) -> Result<(u8, Address)> {
    let mut buf = [0; 259];
    tcp.read_exact(&mut buf[..2]).await?;
    ensure!(buf[0] == 5, "SOCKS5 only");
    let methods = buf[1] as usize;
    tcp.read_exact(&mut buf[..methods]).await?;
    if !buf[..methods].contains(&0) {
        tcp.write_all(&[5, 255]).await?;
        bail!("no supported method");
    }
    tcp.write_all(&[5, 0]).await?;
    tcp.read_exact(&mut buf[..3]).await?;
    ensure!(buf[0] == 5 && buf[2] == 0, "invalid request");
    let cmd = buf[1];
    tcp.read_exact(&mut buf[..2]).await?;
    let n = match buf[0] {
        1 => 7,
        4 => 19,
        3 => 4 + buf[1] as usize,
        _ => bail!("unsupported address"),
    };
    tcp.read_exact(&mut buf[2..n]).await?;
    Ok((cmd, parse(&buf[..n])?.0))
}
async fn reply(tcp: &mut TcpStream, status: u8, local: SocketAddr) -> Result<()> {
    let mut reply = vec![5, status, 0];
    match local.ip() {
        IpAddr::V4(v) => {
            reply.push(1);
            reply.extend_from_slice(&v.octets());
        }
        IpAddr::V6(v) => {
            reply.push(4);
            reply.extend_from_slice(&v.octets());
        }
    }
    reply.extend_from_slice(&local.port().to_be_bytes());
    tcp.write_all(&reply).await?;
    Ok(())
}
fn authority(line: &str) -> Result<Address> {
    let mut fields = line.split_ascii_whitespace();
    ensure!(fields.next() == Some("CONNECT"), "CONNECT required");
    let host = fields.next().context("missing authority")?;
    ensure!(
        matches!(fields.next(), Some("HTTP/1.0" | "HTTP/1.1")) && fields.next().is_none(),
        "bad HTTP version"
    );
    ensure!(!host.contains('@'), "userinfo not allowed");
    if let Ok(addr) = host.parse::<SocketAddr>() {
        return Ok(Address::Ip(addr));
    }
    let value = host.parse::<http::uri::Authority>()?;
    let port = value.port_u16().context("port required")?;
    ensure!(
        !value.host().is_empty() && value.host().len() <= 255,
        "bad name"
    );
    Ok(Address::Domain(value.host().to_string(), port))
}
async fn connect_request(tcp: &mut TcpStream) -> Result<(Address, Bytes)> {
    let mut data = BytesMut::new();
    let mut buf = [0; 1024];
    loop {
        let start = data.len().saturating_sub(3);
        let n = tcp.read(&mut buf).await?;
        ensure!(n != 0, "incomplete CONNECT request");
        data.extend_from_slice(&buf[..n]);
        if let Some(i) = data[start..].windows(4).position(|v| v == b"\r\n\r\n") {
            let end = start + i + 4;
            ensure!(end <= 8192, "header too long");
            let header = data.split_to(end);
            let first = header
                .as_ref()
                .split(|&c| c == b'\n')
                .next()
                .context("missing request line")?;
            return Ok((authority(std::str::from_utf8(first)?)?, data.freeze()));
        }
        ensure!(data.len() < 8192, "header too long");
    }
}
async fn http_connect(mut tcp: TcpStream, link: &client::Link) -> Result<()> {
    let Ok(Ok((dest, first))) = timeout(Duration::from_secs(8), connect_request(&mut tcp)).await
    else {
        tcp.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await?;
        return Ok(());
    };
    let open = async {
        let wait = if first.is_empty() {
            link.first_tcp(&dest)?
        } else {
            None
        };
        let s = link.get().await?;
        stream::open_tcp(&s, dest, &first, wait).await
    }
    .await;
    let Ok(pipe) = open else {
        tcp.write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
            .await?;
        return Ok(());
    };
    tcp.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    pipe.forward(tcp).await
}

pub async fn handle(
    mut tcp: TcpStream,
    link: &client::Link,
    udp_link: &client::Link,
) -> Result<()> {
    tcp.set_nodelay(true)?;
    let mut kind = [0];
    ensure!(
        timeout(Duration::from_secs(8), tcp.peek(&mut kind)).await?? == 1,
        "empty request"
    );
    if kind[0] != 5 {
        return http_connect(tcp, link).await;
    }
    let local = tcp.local_addr()?;
    let (cmd, dest) = timeout(Duration::from_secs(8), request(&mut tcp)).await??;
    let wait = if cmd == 1 {
        link.first_tcp(&dest)?
    } else {
        None
    };
    let Ok(s) = (if cmd == 3 { udp_link } else { link }).get().await else {
        return reply(&mut tcp, 3, local).await;
    };
    match cmd {
        1 => match stream::open_tcp(&s, dest, &[], wait).await {
            Ok(pipe) => {
                reply(&mut tcp, 0, local).await?;
                pipe.forward(tcp).await
            }
            Err(_) => reply(&mut tcp, 5, local).await,
        },
        // Register the association on the same runtime as its QUIC
        // sockets. The TCP control stream still owns its lifetime.
        3 => {
            let relay = async move {
                let udp = Arc::new(UdpSocket::bind(SocketAddr::new(local.ip(), 0)).await?);
                let peer = tcp.peer_addr()?;
                let port = if let Address::Ip(addr) = dest {
                    addr.port()
                } else {
                    0
                };
                reply(&mut tcp, 0, udp.local_addr()?).await?;
                let mut dummy = [0; 1];
                tokio::select! {
                    _ = tcp.read(&mut dummy) => Ok(()),
                    _ = s.stop.cancelled() => Ok(()),
                    result = associate(udp, peer.ip(), port, &s) => result
                }
            };
            if udp_link.driver.id() == tokio::runtime::Handle::current().id() {
                relay.await
            } else {
                tokio_util::task::AbortOnDropHandle::new(udp_link.driver.spawn(relay)).await?
            }
        }
        _ => reply(&mut tcp, 7, local).await,
    }
}

struct Subscription(Arc<Session>, u64);
impl Drop for Subscription {
    fn drop(&mut self) {
        self.0.dgrams.remove(self.1);
    }
}
// RSV, FRAG, ATYP, domain length, longest domain and port.
const MAX_UDP_HEADER: usize = 2 + 1 + 1 + 1 + 255 + 2;

struct UdpTarget {
    session: Arc<Session>,
    udp: Arc<UdpSocket>,
    client: SocketAddr,
    header: Bytes,
    requests: mpsc::Receiver<(Bytes, Instant)>,
}

impl UdpTarget {
    async fn game(mut self) -> Result<()> {
        let id = rand::random();
        let s = &self.session;
        let mut replies = s.dgrams.subscribe(id)?;
        let _subscription = Subscription(s.clone(), id);
        let mut request = BytesMut::new();
        request.put_u8(1);
        request.extend_from_slice(&self.header[3..]);
        let prefix = request.len();
        let mut response = self.header.to_vec();
        loop {
            tokio::select! {
                item = self.requests.recv() => {
                    let Some((data, time)) = item else { break };
                    request.truncate(prefix);
                    request.extend_from_slice(&data);
                    if !s.send_datagram(id, &request, time) {
                        s.count.expired.fetch_add(1, Relaxed);
                    }
                }
                item = replies.recv() => {
                    let Some(data) = item else { break };
                    response.truncate(self.header.len());
                    response.extend_from_slice(&data);
                    self.udp.send_to(&response, self.client).await?;
                }
                _ = tokio::time::sleep(Duration::from_secs(85)) => break,
            }
        }
        Ok(())
    }

    async fn ordered(mut self, dest: Address) -> Result<()> {
        let (first, _) = self
            .requests
            .recv()
            .await
            .context("UDP association closed")?;
        let (app, tunnel) = tokio::io::duplex(128 << 10);
        let (mut reader, mut writer) = tokio::io::split(app);
        let up = async {
            while let Ok(Some((data, _))) =
                timeout(Duration::from_secs(90), self.requests.recv()).await
            {
                writer.write_all(&data).await?;
            }
            Ok(())
        };
        let down = async {
            let prefix = self.header.len();
            let mut buf = [0; MAX_UDP_HEADER + MAX_UDP];
            buf[..prefix].copy_from_slice(&self.header);
            let mut burst = CatchUp::new();
            loop {
                let n = read_record(&mut reader, &mut buf[prefix..]).await?;
                burst.before_send(n).await;
                self.udp.send_to(&buf[..prefix + n], self.client).await?;
            }
        };
        tokio::select! {
            result = stream::open_and_forward(&self.session, Target::Udp(dest), &first, tunnel) => result,
            result = up => result,
            result = down => result,
        }
    }
}

async fn associate(
    udp: Arc<UdpSocket>,
    peer: IpAddr,
    mut port: u16,
    s: &Arc<Session>,
) -> Result<()> {
    if !s.game {
        reserve_udp_receive(&udp);
    }
    let mut flows = HashMap::<Address, mpsc::Sender<(Bytes, Instant)>>::new();
    let mut tasks = JoinSet::new();
    let mut buf = [0; MAX_UDP_HEADER + MAX_UDP + 1];
    loop {
        let (n, remote) = tokio::select! {
            packet = crate::net::recv_shared(&udp, &mut buf) => packet?,
            done = tasks.join_next(), if !tasks.is_empty() => {
                if !matches!(done, Some(Ok(Ok(())))) {
                    s.count.rejected.fetch_add(1, Relaxed);
                }
                continue;
            }
        };
        let start = Instant::now();
        if remote.ip() != peer
            || (port != 0 && remote.port() != port)
            || n < 4
            || buf[..3] != [0; 3]
        {
            continue;
        }
        let Ok((dest, len)) = parse(&buf[3..n]) else {
            continue;
        };
        if n - 3 - len > MAX_UDP {
            continue;
        }
        port = remote.port();
        let payload = &buf[3 + len..n];
        if let Some(tx) = flows.get(&dest)
            && !tx.is_closed()
        {
            // OPEN carries the first packet raw. Frame later ordered packets
            // in the allocation already needed for the handoff.
            let data = if s.game {
                Bytes::copy_from_slice(payload)
            } else {
                let mut record = BytesMut::with_capacity(2 + payload.len());
                record.put_u16(payload.len() as u16);
                record.extend_from_slice(payload);
                record.freeze()
            };
            if tx.try_send((data, start)).is_err() {
                s.count.expired.fetch_add(1, Relaxed);
            }
            continue;
        }
        flows.retain(|_, tx| !tx.is_closed());
        if flows.len() >= 128 {
            s.count.rejected.fetch_add(1, Relaxed);
            continue;
        }
        let (tx, requests) = mpsc::channel(128);
        tx.try_send((Bytes::copy_from_slice(payload), start))?;
        flows.insert(dest.clone(), tx);
        let target = UdpTarget {
            session: s.clone(),
            udp: udp.clone(),
            client: remote,
            header: Bytes::copy_from_slice(&buf[..3 + len]),
            requests,
        };
        if s.game {
            tasks.spawn(target.game());
        } else {
            tasks.spawn(target.ordered(dest));
        }
    }
}
async fn read_record(
    reader: &mut (impl tokio::io::AsyncRead + Unpin),
    buf: &mut [u8],
) -> Result<usize> {
    let n = reader.read_u16().await? as usize;
    ensure!(n <= MAX_UDP, "UDP too large");
    reader.read_exact(&mut buf[..n]).await?;
    Ok(n)
}

// One ordered pipe holds 128 KiB of payload. A burst of replies also
// needs space for the kernel's per-packet buffers. Respect larger defaults.
fn reserve_udp_receive(socket: &UdpSocket) {
    let fd = socket2::SockRef::from(socket);
    const SIZE: usize = 512 << 10;
    if fd.recv_buffer_size().is_ok_and(|size| size < SIZE) {
        let _ = fd.set_recv_buffer_size(SIZE);
    }
}

// Filling a gap can release hundreds of datagrams at once. Give the
// receiving application a turn between batches for a short time after
// a pause. Continuous delivery and the game path have no rate limit here.
struct CatchUp {
    last: Instant,
    until: Instant,
    remaining: usize,
}

impl CatchUp {
    const BATCH: usize = 48 << 10;

    fn new() -> Self {
        let now = Instant::now();
        Self {
            last: now,
            until: now,
            remaining: 0,
        }
    }

    fn record_gap(&mut self, now: Instant) -> bool {
        let idle = now.saturating_duration_since(self.last);
        self.last = now;
        if idle < Duration::from_millis(8) {
            return false;
        }
        // A second, shorter stall can occur while draining the same
        // backlog. It must not shorten the first catch-up interval.
        self.until = self.until.max(now + idle.min(Duration::from_millis(24)));
        true
    }

    fn pause(&mut self, now: Instant, n: usize) -> bool {
        if self.record_gap(now) {
            self.remaining = Self::BATCH;
        } else if now >= self.until {
            return false;
        }
        // Charge at least 1 KiB to bound small and empty messages too.
        let cost = n.max(1024);
        let pause = cost > self.remaining;
        if pause {
            self.remaining = Self::BATCH;
        }
        self.remaining -= cost;
        pause
    }

    async fn before_send(&mut self, n: usize) {
        if self.pause(Instant::now(), n) {
            tokio::time::sleep(Duration::from_micros(250)).await;
            // A delayed timer can outlast the entire catch-up interval.
            // Renew it without refunding the packet already charged above.
            self.record_gap(Instant::now());
        }
    }
}

pub async fn udp_bridge(app: DuplexStream, udp: UdpSocket) -> Result<()> {
    reserve_udp_receive(&udp);
    let (mut reader, mut writer) = tokio::io::split(app);
    let up = async {
        let mut buf = [0; MAX_UDP];
        let mut burst = CatchUp::new();
        loop {
            let n = timeout(Duration::from_secs(100), read_record(&mut reader, &mut buf)).await??;
            burst.before_send(n).await;
            udp.send(&buf[..n]).await?;
        }
    };
    let down = async {
        let mut buf = [0; 2 + MAX_UDP + 1];
        loop {
            let n = udp.recv(&mut buf[2..]).await?;
            if n <= MAX_UDP {
                buf[..2].copy_from_slice(&(n as u16).to_be_bytes());
                writer.write_all(&buf[..2 + n]).await?;
            }
        }
    };
    tokio::select! {
        result = up => result,
        result = down => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_shorter_second_stall_cannot_end_catch_up_early() {
        let mut burst = CatchUp::new();
        let resume = burst.last + Duration::from_millis(58);
        assert!(!burst.pause(resume, 1200));
        for ms in [9, 14] {
            for _ in 0..20 {
                assert!(!burst.pause(resume + Duration::from_millis(ms), 1200));
            }
        }
        // The second gap must not shorten the original 24 ms window.
        assert!(burst.pause(resume + Duration::from_millis(20), 1200));
    }

    #[test]
    fn delayed_batch_wakeup_keeps_the_rest_of_the_ordered_burst_bounded() {
        let mut burst = CatchUp::new();
        let start = burst.last + Duration::from_secs(1);
        for _ in 0..40 {
            assert!(!burst.pause(start, 1200));
        }
        assert!(burst.pause(start, 1200));
        let wake = start + Duration::from_millis(120);
        burst.record_gap(wake);
        for _ in 1..40 {
            assert!(!burst.pause(wake, 1200));
        }
        assert!(burst.pause(wake, 1200));
    }

    #[test]
    fn only_catch_up_bursts_pause_between_batches() {
        let mut burst = CatchUp::new();
        let start = burst.last;
        for _ in 0..128 {
            assert!(!burst.pause(start, MAX_UDP));
        }
        let resume = start + Duration::from_secs(1);
        for _ in 0..CatchUp::BATCH / MAX_UDP {
            assert!(!burst.pause(resume, MAX_UDP));
        }
        assert!(burst.pause(resume, MAX_UDP));
        for ms in 1..=24 {
            assert!(!burst.pause(resume + Duration::from_millis(ms), 64));
        }
        for _ in 0..128 {
            assert!(!burst.pause(resume + Duration::from_millis(24), MAX_UDP));
        }
        let next = resume + Duration::from_millis(32);
        for _ in 0..48 {
            assert!(!burst.pause(next, 0));
        }
        assert!(burst.pause(next, 1));
    }

    #[test]
    fn public_proxy_cannot_reach_internal_addresses() {
        for ip in [
            "::1",
            "127.0.0.2",
            "::ffff:127.0.0.1",
            "169.254.169.254",
            "10.1.2.3",
            "100.64.0.1",
            "fc00::1",
            "fe80::1",
            "::",
            "192.168.0.1",
            "224.0.0.1",
        ] {
            assert!(!permitted(ip.parse().unwrap(), false), "{ip}");
        }
        assert!(permitted("127.0.0.1".parse().unwrap(), true));
        assert!(permitted("1.1.1.1".parse().unwrap(), false));
    }
}
