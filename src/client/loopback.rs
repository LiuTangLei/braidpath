//! Local trial and self-test. Only the public certificate may touch disk.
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
    let mut expected = request;
    expected.reverse();
    let mut buf = [0; 33];
    let mut reply = [0; 33];
    // The real forwarding path may drop an isolated datagram. Keep the
    // same challenge, sockets and overall deadline for delayed replies.
    let mut probes = tokio::time::interval(Duration::from_millis(500));
    probes.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut sent = 0;
    let mut echoed = false;
    loop {
        tokio::select! {
            received = app.recv(&mut reply), if echoed => {
                ensure!(reply[..received?] == expected, "incorrect UDP response");
                return Ok(());
            }
            received = target.recv_from(&mut buf) => {
                let (n, peer) = received?;
                ensure!(buf[..n] == request, "incorrect UDP request");
                target.send_to(&expected, peer).await?;
                echoed = true;
            }
            _ = probes.tick(), if sent < 3 => {
                sent += 1;
                if sent > 1 {
                    eprintln!("Waiting for loopback UDP response, sending probe {sent}/3");
                }
                app.send(&request).await?;
            }
        }
    }
}

pub(crate) async fn run(tls: Option<WebTransportTls>, proxy_port: Option<u16>) -> Result<()> {
    let port = proxy_port.unwrap_or(0);
    let entry = TcpListener::bind((LOCAL.0, port)).await.with_context(|| {
        if port == 0 {
            "binding a local TCP port".to_owned()
        } else {
            format!("cannot bind 127.0.0.1:{port}. Try 'local-proxy --port 0' to use a free port")
        }
    })?;
    let tcp_addr = entry.local_addr()?;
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
    let mut services = cli::Services::default();
    let targets = if proxy_port.is_some() {
        services.proxy = true;
        None
    } else {
        let tcp_target = TcpListener::bind(LOCAL).await?;
        let udp_target = UdpSocket::bind(LOCAL).await?;
        services.tcp_target = Some(tcp_target.local_addr()?);
        services.target = Some(udp_target.local_addr()?);
        Some((tcp_target, udp_target))
    };
    let forward = async {
        tokio::try_join!(tcp.get(), udp.get()).context("local WebTransport handshake")?;
        println!(
            "OK  WebTransport on 127.0.0.1 ({})",
            if tls.is_some() { "BoringSSL" } else { "rustls" }
        );
        let Some((tcp_target, udp_target)) = targets else {
            println!("SOCKS5 / HTTP CONNECT  {tcp_addr}");
            println!("Local exit. Only apps configured to use this proxy will connect through it.");
            println!("Keep this window open. Press Ctrl+C to stop.");
            return accept(
                entry,
                tcp.clone(),
                Some(udp.clone()),
                Arc::new(Semaphore::new(1024)),
            )
            .await;
        };
        let udp_entry = net::udp(LOCAL.into())?;
        let udp_addr = udp_entry.local_addr()?;
        let check = async {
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
        tokio::select! {
            result = check => result,
            result = accept(entry, tcp.clone(), None, Arc::new(Semaphore::new(1))) => result.context("TCP listener"),
            result = fixed_udp(udp_entry, udp.clone()) => result.context("UDP listener"),
        }
    };
    // Run the same forwarding loops as a regular client, without reconnecting.
    tokio::select! {
        result = forward => result,
        result = server::serve(listener, services, token, None, Some(NAME.into()), cli::Stats::default()) => {
            result.context("local exit")?;
            bail!("local exit stopped")
        }
        result = tcp.route(&route, Selection::Single) => bail!("local TCP path stopped ({})", result.context("opening TCP path")?),
        result = udp.route(&route, Selection::Single) => bail!("local UDP path stopped ({})", result.context("opening UDP path")?),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn udp_probe_survives_one_lost_request_and_one_lost_reply() -> Result<()> {
        let entry = UdpSocket::bind(LOCAL).await?;
        let target = UdpSocket::bind(LOCAL).await?;
        let dest = target.local_addr()?;
        let check = udp_check(entry.local_addr()?, target);
        let forward = async {
            let mut packet = [0; 33];
            let (_, client) = entry.recv_from(&mut packet).await?;
            for drop_reply in [true, false] {
                let (n, peer) = entry.recv_from(&mut packet).await?;
                assert_eq!(peer, client);
                entry.send_to(&packet[..n], dest).await?;
                let (n, peer) = entry.recv_from(&mut packet).await?;
                assert_eq!(peer, dest);
                if !drop_reply {
                    entry.send_to(&packet[..n], client).await?;
                }
            }
            Ok::<_, anyhow::Error>(())
        };
        timeout(Duration::from_secs(3), async {
            tokio::try_join!(check, forward)
        })
        .await??;
        Ok(())
    }

    #[tokio::test]
    async fn udp_probe_rejects_a_wrong_reply() -> Result<()> {
        let entry = UdpSocket::bind(LOCAL).await?;
        let target = UdpSocket::bind(LOCAL).await?;
        let dest = target.local_addr()?;
        let check = udp_check(entry.local_addr()?, target);
        let forward = async {
            let mut packet = [0; 33];
            let (n, client) = entry.recv_from(&mut packet).await?;
            entry.send_to(&packet[..n], dest).await?;
            let (n, _) = entry.recv_from(&mut packet).await?;
            packet[0] ^= 1;
            entry.send_to(&packet[..n], client).await?;
            Ok::<_, anyhow::Error>(())
        };
        let error = timeout(Duration::from_secs(1), async {
            tokio::try_join!(check, forward)
        })
        .await?
        .unwrap_err();
        assert!(error.to_string().contains("incorrect UDP response"));
        Ok(())
    }
}
