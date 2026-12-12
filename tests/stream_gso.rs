//! Inspect the Quinn driver's segmented sends across real loopback connections.
#![cfg(target_os = "linux")]

use braidpath::runtime::transport::{self, Congestion};
use quinn::{
    AsyncUdpSocket, ClientConfig, Endpoint, Runtime, ServerConfig, TokioRuntime, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use std::{
    io::{self, IoSliceMut},
    net::{SocketAddr, UdpSocket},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};

#[derive(Debug)]
struct ObservedSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    trace: Mutex<Trace>,
}

#[derive(Debug, Default)]
struct Trace {
    block_once: bool,
    pending: Option<Vec<u8>>,
    batches: Vec<usize>,
}

impl AsyncUdpSocket for ObservedSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, t: &Transmit<'_>) -> io::Result<()> {
        let mut trace = self.trace.lock().unwrap();
        let count = t
            .segment_size
            .map_or(1, |size| t.contents.len().div_ceil(size));
        if trace.block_once && count > 10 {
            trace.block_once = false;
            trace.pending = Some(t.contents.to_vec());
            return Err(io::ErrorKind::WouldBlock.into());
        }
        if let Some(pending) = trace.pending.take() {
            assert_eq!(pending, t.contents);
        }
        self.inner.try_send(t)?;
        trace.batches.push(count);
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.inner.poll_recv(cx, bufs, meta)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }
}

#[tokio::test]
async fn stream_batches_respect_backpressure_and_datagram_priority() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let io = Arc::new(ObservedSocket {
        inner: TokioRuntime.wrap_udp_socket(socket).unwrap(),
        trace: Mutex::default(),
    });
    if io.max_transmit_segments() <= 10 {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let identity = dir.path().join("identity");
    transport::initialize(&identity, "localhost").unwrap();
    let cert = identity.join("cert.pem");
    let mut tls = transport::server_tls(&cert, &identity.join("key.pem")).unwrap();
    tls.alpn_protocols.clear();
    let mut server_config = ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap(),
    ));
    let mut roots = rustls::RootCertStore::empty();
    for cert in transport::certificates(&cert).unwrap() {
        roots.add(cert).unwrap();
    }
    let mut client_config = ClientConfig::with_root_certificates(Arc::new(roots)).unwrap();
    let mut config = transport::config(Congestion::Bbr);
    config
        .stream_receive_window(262144u32.into())
        .mtu_discovery_config(None);
    let config = Arc::new(config);
    server_config.transport_config(config.clone());
    client_config.transport_config(config);

    let server = Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let mut client = Endpoint::new_with_abstract_socket(
        Default::default(),
        None,
        io.clone(),
        Arc::new(TokioRuntime),
    )
    .unwrap();
    client.set_default_client_config(client_config);
    tokio::time::timeout(Duration::from_secs(8), async {
        let (tx, rx) = tokio::join!(
            client
                .connect(server.local_addr().unwrap(), "localhost")
                .unwrap(),
            async { server.accept().await.unwrap().await }
        );
        let (tx, rx) = (tx.unwrap(), rx.unwrap());
        let data: Vec<_> = (0..96 * 1024).map(|i| (i * 7) as u8).collect();
        for (low_latency, datagram) in [(false, false), (true, false), (false, true)] {
            tx.set_low_latency_datagram_pacing(low_latency);
            let mut writer = tx.open_uni().await.unwrap();
            *io.trace.lock().unwrap() = Trace {
                block_once: !low_latency && !datagram,
                ..Trace::default()
            };
            // On this current-thread runtime, both writes are ready before
            // the driver runs. Only the first poll has a DATAGRAM pending.
            if datagram {
                tx.send_datagram(vec![7; 100].into()).unwrap();
            }
            writer.write_all(&data).await.unwrap();
            writer.finish().unwrap();
            if datagram {
                assert_eq!(&rx.read_datagram().await.unwrap()[..], &[7; 100]);
            }
            let mut reader = rx.accept_uni().await.unwrap();
            assert_eq!(reader.read_to_end(data.len()).await.unwrap(), data);
            assert_eq!(writer.stopped().await.unwrap(), None);
            let trace = io.trace.lock().unwrap();
            assert!(!trace.block_once && trace.pending.is_none());
            let largest = *trace.batches.iter().max().unwrap();
            assert!(largest <= io.max_transmit_segments().min(29));
            if low_latency {
                assert!(largest <= 10);
            } else if datagram {
                assert!(trace.batches[0] <= 10);
            } else {
                assert!(largest > 10);
            }
        }
    })
    .await
    .unwrap();
}
