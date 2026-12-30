//! Handle a route that rejects Linux UDP segmentation on the first write.
//! A socket can support UDP_SEGMENT while the selected device cannot.
use super::*;
use quinn::udp::UdpSocketState;
use tokio::{io::Interest, net::UdpSocket};
use tokio_util::sync::ReusableBoxFuture;

#[derive(Debug)]
pub(super) struct Linux {
    socket: Arc<SocketIo>,
    output: Option<Output>,
}

impl Linux {
    pub(super) fn new(sock: std::net::UdpSocket, dedicated: bool) -> io::Result<Self> {
        let socket = Arc::new(SocketIo {
            state: UdpSocketState::new((&sock).into())?,
            io: UdpSocket::from_std(sock)?,
        });
        let output =
            (dedicated && socket.state.max_gso_segments() > 1).then(|| Output::new(socket.clone()));
        Ok(Self { socket, output })
    }
}

#[derive(Debug)]
struct SocketIo {
    state: UdpSocketState,
    io: UdpSocket,
}

impl SocketIo {
    fn try_send(&self, tx: &Transmit<'_>) -> io::Result<()> {
        self.io.try_io(Interest::WRITABLE, || self.send(tx))
    }

    fn send(&self, tx: &Transmit<'_>) -> io::Result<()> {
        let sock = (&self.io).into();
        let Some(size) = tx.segment_size.filter(|&n| n < tx.contents.len()) else {
            return self.state.send(sock, tx);
        };
        // send() intentionally masks errors other than WouldBlock. Use
        // try_send() for a batch so we can distinguish a failed syscall
        // from a successful internal retry. Quinn may already have built
        // another batch before reading the new segment limit.
        if self.state.max_gso_segments() > 1 {
            match self.state.try_send(sock, tx) {
                Ok(()) => return Ok(()),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Err(e),
                Err(_) if self.state.max_gso_segments() > 1 => return Ok(()),
                Err(_) => {}
            }
        }
        split(tx, size, |packet| {
            self.state.send((&self.io).into(), packet)
        })
    }
}

// Quinn lends the encrypted bytes for one call. Keep a buffer for
// the kernel write and one for the next GSO submission.
const QUEUED: usize = 1;
type Batch = (Transmit<'static>, Vec<u8>);

#[derive(Debug)]
struct Output {
    ready: tokio::sync::mpsc::Sender<Batch>,
    free: Arc<parking_lot::Mutex<Vec<Vec<u8>>>>,
}

impl Output {
    fn new(socket: Arc<SocketIo>) -> Self {
        let (ready, mut batches) = tokio::sync::mpsc::channel::<Batch>(QUEUED);
        let free = Arc::new(parking_lot::Mutex::new(vec![Vec::new(); QUEUED + 1]));
        let recycle = free.clone();
        // The worker owns no sender. Dropping the endpoint closes the
        // channel. Partial GSO fallback uses this task's own retry offset.
        tokio::spawn(EGRESS.scope(Cell::default(), async move {
            while let Some((header, mut bytes)) = batches.recv().await {
                let tx = Transmit {
                    contents: &bytes,
                    ..header
                };
                loop {
                    match socket.try_send(&tx) {
                        Ok(()) => break,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            if socket.io.writable().await.is_err() {
                                return;
                            }
                        }
                        Err(_) => return,
                    }
                }
                bytes.clear();
                recycle.lock().push(bytes);
            }
        }));
        Self { ready, free }
    }

    fn submit(&self, tx: &Transmit<'_>) -> io::Result<bool> {
        use tokio::sync::mpsc::error::TrySendError;
        let batch = tx.contents.len() >= 8192
            && tx.segment_size.is_some()
            && EGRESS
                .try_with(|c| c.get().parallel && c.get().rate == 0)
                .unwrap_or(false);
        let mut free = self.free.lock();
        // A short reply can go straight to the socket only after all
        // previous writes finish, including a split batch.
        if !batch && free.len() == QUEUED + 1 {
            return Ok(false);
        }
        let permit = self.ready.try_reserve().map_err(|e| match e {
            TrySendError::Full(_) => io::ErrorKind::WouldBlock,
            TrySendError::Closed(_) => io::ErrorKind::BrokenPipe,
        })?;
        let mut bytes = free.pop().expect("reserved batch has a buffer");
        drop(free);
        bytes.extend_from_slice(tx.contents);
        permit.send((
            Transmit {
                contents: &[],
                ..tx.clone()
            },
            bytes,
        ));
        Ok(true)
    }
}

// Retry a blocked transmit on the same sending task. Keep only the
// offset, never a pointer to the borrowed ciphertext.
fn split(
    tx: &Transmit<'_>,
    size: usize,
    mut send: impl FnMut(&Transmit<'_>) -> io::Result<()>,
) -> io::Result<()> {
    let mut sent = EGRESS.try_with(|c| c.get().sent).unwrap_or(0);
    for contents in tx.contents[sent..].chunks(size) {
        let packet = Transmit {
            contents,
            segment_size: None,
            ..tx.clone()
        };
        if let Err(e) = send(&packet) {
            let _ = EGRESS.try_with(|c| c.set(Clock { sent, ..c.get() }));
            return Err(e);
        }
        sent += contents.len();
    }
    let _ = EGRESS.try_with(|c| c.set(Clock { sent: 0, ..c.get() }));
    Ok(())
}

impl AsyncUdpSocket for Linux {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable {
            ready: ReusableBoxFuture::new(self.clone().writable()),
            socket: self,
        })
    }
    fn try_send(&self, tx: &Transmit<'_>) -> io::Result<()> {
        if let Some(output) = &self.output
            && output.submit(tx)?
        {
            return Ok(());
        }
        self.socket.try_send(tx)
    }
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            std::task::ready!(self.socket.io.poll_recv_ready(cx))?;
            if let Ok(n) = self.socket.io.try_io(Interest::READABLE, || {
                self.socket.state.recv((&self.socket.io).into(), bufs, meta)
            }) {
                return Poll::Ready(Ok(n));
            }
        }
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.io.local_addr()
    }
    fn max_transmit_segments(&self) -> usize {
        self.socket.state.max_gso_segments()
    }
    fn max_receive_segments(&self) -> usize {
        self.socket.state.gro_segments()
    }
    fn may_fragment(&self) -> bool {
        self.socket.state.may_fragment()
    }
}

// Several connections can share a listening socket. Each poller must
// register its own waker instead of replacing the last writer's waker.
#[derive(Debug)]
struct Writable {
    socket: Arc<Linux>,
    ready: ReusableBoxFuture<'static, io::Result<()>>,
}
impl Linux {
    async fn writable(self: Arc<Self>) -> io::Result<()> {
        if let Some(output) = &self.output
            && output.ready.capacity() == 0
        {
            drop(
                output
                    .ready
                    .reserve()
                    .await
                    .map_err(|_| io::ErrorKind::BrokenPipe)?,
            );
        }
        self.socket.io.writable().await
    }
}
impl UdpPoller for Writable {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = std::task::ready!(self.ready.poll(cx));
        let socket = self.socket.clone();
        self.ready.set(socket.writable());
        Poll::Ready(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_blocked_batch_resumes_at_the_first_unwritten_datagram() {
        let tx = Transmit {
            destination: "127.0.0.1:9001".parse().unwrap(),
            src_ip: Some("127.0.0.1".parse().unwrap()),
            ecn: Some(quinn::udp::EcnCodepoint::Ect0),
            segment_size: Some(4),
            contents: b"abcdefghij",
        };
        let mut chunks = Vec::new();
        EGRESS.sync_scope(Cell::default(), || {
            let mut block = true;
            let mut send = |p: &Transmit<'_>| {
                assert_eq!(p.destination, tx.destination);
                assert_eq!(p.src_ip, tx.src_ip);
                assert_eq!(p.ecn, tx.ecn);
                assert_eq!(p.segment_size, None);
                if p.contents == b"efgh" && std::mem::take(&mut block) {
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                chunks.push(p.contents.to_owned());
                Ok(())
            };
            assert_eq!(
                split(&tx, 4, &mut send).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            assert_eq!(EGRESS.with(Cell::get).sent, 4);
            split(&tx, 4, &mut send).unwrap();
            assert_eq!(EGRESS.with(Cell::get).sent, 0);
        });
        assert_eq!(chunks, [b"abcd".as_slice(), b"efgh", b"ij"]);
    }

    #[tokio::test]
    async fn a_busy_sender_preserves_order_and_releases_its_socket() -> io::Result<()> {
        let rx = UdpSocket::bind("127.0.0.1:0").await?;
        let sender = std::net::UdpSocket::bind("127.0.0.1:0")?;
        sender.set_nonblocking(true)?;
        let mut socket = Linux::new(sender, false)?;
        assert!(socket.output.is_none());
        socket.output = Some(Output::new(socket.socket.clone()));
        let owner = Arc::downgrade(&socket.socket);
        let socket = Arc::new(socket);
        let mut poller = socket.clone().create_io_poller();
        let mut data = vec![1; 8 * 1200];
        let short = Transmit {
            destination: rx.local_addr()?,
            src_ip: None,
            ecn: None,
            segment_size: None,
            contents: &[2],
        };
        // This current-thread runtime cannot run the writer until we
        // yield. A short packet must not overtake a pending large one.
        let output = socket.output.as_ref().unwrap();
        assert!(!output.submit(&short)?);
        EGRESS.sync_scope(Cell::default(), || {
            let large = Transmit {
                contents: &data,
                segment_size: Some(1200),
                ..short.clone()
            };
            assert!(!output.submit(&large)?);
            arm(500_000, true, true, true);
            assert!(!output.submit(&large)?);
            arm(0, true, false, true);
            socket.try_send(&large)?;
            assert_eq!(
                socket.try_send(&short).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            Ok::<_, io::Error>(())
        })?;
        data.fill(3);
        tokio::time::timeout(Duration::from_secs(2), async {
            std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx)).await?;
            socket.try_send(&short)?;
            let mut buf = [0; 1500];
            for _ in 0..8 {
                let n = rx.recv(&mut buf).await?;
                assert_eq!(&buf[..n], &[1; 1200]);
            }
            assert_eq!(rx.recv(&mut buf).await?, 1);
            assert_eq!(buf[0], 2);
            assert_eq!(
                socket.output.as_ref().unwrap().free.lock().len(),
                QUEUED + 1
            );
            drop(poller);
            drop(socket);
            while owner.strong_count() != 0 {
                tokio::task::yield_now().await;
            }
            Ok::<_, io::Error>(())
        })
        .await??;
        Ok(())
    }

    #[tokio::test]
    async fn rejected_segmentation_still_delivers_the_entire_batch() -> io::Result<()> {
        let rx = UdpSocket::bind("127.0.0.1:0").await?;
        let sender = std::net::UdpSocket::bind("127.0.0.1:0")?;
        let socket = Driver::default().wrap_udp_socket(sender)?;
        // Exceed the Linux UDP_SEGMENT packet count limit on this test
        // socket. Only small loopback datagrams are emitted individually.
        let mut data = vec![0; 128 * 16 + 1];
        for (i, segment) in data.chunks_mut(16).enumerate() {
            segment[0] = i as u8;
        }
        let tx = Transmit {
            destination: rx.local_addr()?,
            src_ip: None,
            ecn: None,
            segment_size: Some(16),
            contents: &data,
        };
        let mut writer = socket.clone().create_io_poller();
        std::future::poll_fn(|cx| writer.as_mut().poll_writable(cx)).await?;
        socket.try_send(&tx)?;
        let mut buf = [0u8; 32];
        tokio::time::timeout(Duration::from_secs(2), async {
            for expected in data.chunks(16) {
                let n = rx.recv(&mut buf).await?;
                assert_eq!(&buf[..n], expected);
            }
            Ok::<_, io::Error>(())
        })
        .await??;
        Ok(())
    }
}
