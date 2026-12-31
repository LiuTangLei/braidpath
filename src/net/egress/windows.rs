//! Some Winsock providers reject the optional IP controls used by Quinn,
//! including IPV6_V6ONLY queries on a bound IPv4 socket. Keep the binding
//! and let QUIC use individual datagrams without ECN or MTU discovery.
use super::*;
use tokio::{io::ReadBuf, net::UdpSocket};
use tokio_util::sync::ReusableBoxFuture;

pub(super) fn wrap(socket: std::net::UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
    const WSAENOPROTOOPT: i32 = 10042;
    const WSAEOPNOTSUPP: i32 = 10045;
    match TokioRuntime.wrap_udp_socket(socket.try_clone()?) {
        Err(e) if matches!(e.raw_os_error(), Some(WSAENOPROTOOPT | WSAEOPNOTSUPP)) => {
            Ok(Arc::new(Datagrams(UdpSocket::from_std(socket)?)))
        }
        result => result,
    }
}

#[derive(Debug)]
struct Datagrams(UdpSocket);

impl AsyncUdpSocket for Datagrams {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable {
            ready: ReusableBoxFuture::new(self.clone().writable()),
            socket: self,
        })
    }

    fn try_send(&self, tx: &Transmit<'_>) -> io::Result<()> {
        self.0.try_send_to(tx.contents, tx.destination)?;
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut packet = ReadBuf::new(&mut bufs[0]);
        let addr = std::task::ready!(self.0.poll_recv_from(cx, &mut packet))?;
        let len = packet.filled().len();
        meta[0] = RecvMeta {
            addr,
            len,
            stride: len,
            ecn: None,
            dst_ip: None,
        };
        Poll::Ready(Ok(1))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }
}

impl Datagrams {
    async fn writable(self: Arc<Self>) -> io::Result<()> {
        self.0.writable().await
    }
}

// A listener can have multiple concurrent writers. Each must register
// its own waker even though the underlying socket is shared.
#[derive(Debug)]
struct Writable {
    socket: Arc<Datagrams>,
    ready: ReusableBoxFuture<'static, io::Result<()>>,
}
impl UdpPoller for Writable {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = std::task::ready!(self.ready.poll(cx));
        let socket = self.socket.clone();
        self.ready.set(socket.writable());
        Poll::Ready(result)
    }
}
