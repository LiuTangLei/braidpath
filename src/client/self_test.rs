//! A finite local check. Keep every bound socket open until the exchange ends.
use super::*;
use rcgen::{CertificateParams, CertifiedIssuer, KeyPair};
use std::{io::Write, net::Ipv4Addr};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
};

const NAME: &str = "localhost";
const LOCAL: (Ipv4Addr, u16) = (Ipv4Addr::LOCALHOST, 0);

fn identity(tls: Option<WebTransportTls>) -> Result<(net::Listener, Trust)> {
    let issuer = CertifiedIssuer::self_signed(credentials::ca_params(), KeyPair::generate()?)?;
    let key = KeyPair::generate()?;
    let leaf = CertificateParams::new(vec![NAME.to_owned()])?.signed_by(&key, &issuer)?;
    let server = net::server_tls(&leaf.pem(), &key.serialize_pem())?;
    let trust = match tls {
        Some(build) => {
            // The Chromium client expects a file. Only the public CA leaves memory.
            let mut ca = tempfile::NamedTempFile::new()?;
            ca.write_all(issuer.pem().as_bytes())?;
            Trust::Chrome(build(NAME, Some(ca.path()))?)
        }
        None => Trust::Roots(net::pem_roots(&issuer.pem())?),
    };
    Ok((
        net::listen(net::socket(LOCAL.into(), None)?, server, true)?,
        trust,
    ))
}

async fn tcp_check(entry: SocketAddr, target: TcpListener) -> Result<()> {
    let mut app = TcpStream::connect(entry).await?;
    let request: [u8; 32] = rand::random();
    app.write_all(&request).await?;
    let (mut peer, _) = target.accept().await?;
    let mut buf = [0; 32];
    peer.read_exact(&mut buf).await?;
    ensure!(buf == request, "incorrect TCP request");
    buf.reverse();
    peer.write_all(&buf).await?;
    let mut reply = [0; 32];
    app.read_exact(&mut reply).await?;
    ensure!(reply == buf, "incorrect TCP response");
    Ok(())
}

async fn udp_check(entry: SocketAddr, target: UdpSocket) -> Result<()> {
    let app = UdpSocket::bind(LOCAL).await?;
    app.connect(entry).await?;
    let request: [u8; 32] = rand::random();
    app.send(&request).await?;
    let mut buf = [0; 33];
    let (n, peer) = target.recv_from(&mut buf).await?;
    ensure!(buf[..n] == request, "incorrect UDP request");
    buf[..n].reverse();
    target.send_to(&buf[..n], peer).await?;
    let mut reply = [0; 33];
    let size = app.recv(&mut reply).await?;
    ensure!(reply[..size] == buf[..n], "incorrect UDP response");
    Ok(())
}

pub(crate) async fn run(tls: Option<WebTransportTls>) -> Result<()> {
    let (listener, trust) = identity(tls).context("creating local WebTransport endpoint")?;
    let token = credentials::secret();
    let setup = Arc::new(Setup::new(
        Network::Fixed {
            entrances: vec![vec![listener.endpoint.local_addr()?]],
            webtransport: true,
            name: NAME.into(),
        },
        trust,
        token.clone(),
        &cli::Network {
            paths: 1,
            source_ip: vec![LOCAL.0.into()],
            interface: vec![],
            rate_bps: None,
            group_rate_bps: vec![],
            status_socket: None,
            stats: cli::Stats::default(),
        },
    )?);
    let route = setup.routes(NAME).pop().context("no loopback route")?;
    let tcp = Link::new(setup.clone(), NAME.into(), false, false)?;
    let udp = Link::new(setup, NAME.into(), false, true)?;
    let tcp_target = TcpListener::bind(LOCAL).await?;
    let udp_target = UdpSocket::bind(LOCAL).await?;
    let services = cli::Services {
        tcp_target: Some(tcp_target.local_addr()?),
        target: Some(udp_target.local_addr()?),
        ..Default::default()
    };
    let tcp_entry = TcpListener::bind(LOCAL).await?;
    let udp_entry = net::udp(LOCAL.into())?;
    let tcp_addr = tcp_entry.local_addr()?;
    let udp_addr = udp_entry.local_addr()?;
    let check = async {
        tokio::try_join!(tcp.get(), udp.get()).context("local WebTransport handshake")?;
        println!(
            "OK  WebTransport on 127.0.0.1 ({})",
            if tls.is_some() { "BoringSSL" } else { "rustls" }
        );
        timeout(Duration::from_secs(5), tcp_check(tcp_addr, tcp_target))
            .await
            .context("local TCP timed out")??;
        println!("OK  TCP round trip");
        timeout(Duration::from_secs(5), udp_check(udp_addr, udp_target))
            .await
            .context("local UDP timed out")??;
        println!("OK  UDP round trip");
        Ok(())
    };
    // Run the same forwarding loops as a regular client, without reconnecting.
    tokio::select! {
        result = check => return result,
        result = server::serve(listener, services, token, None, Some(NAME.into()), cli::Stats::default()) => result.context("local exit")?,
        result = tcp.route(&route, Selection::Single) => bail!("TCP path stopped during self-test ({})", result.context("opening TCP path")?),
        result = udp.route(&route, Selection::Single) => bail!("UDP path stopped during self-test ({})", result.context("opening UDP path")?),
        result = accept(tcp_entry, tcp.clone(), None, Arc::new(Semaphore::new(1))) => result.context("TCP listener")?,
        result = fixed_udp(udp_entry, udp.clone()) => result.context("UDP listener")?,
    }
    bail!("local forwarding stopped before the self-test finished")
}
