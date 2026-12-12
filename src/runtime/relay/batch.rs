//! Preserve Linux UDP GRO bursts on both legs. On a connected return socket,
//! consecutive ready packets can also share one UDP_SEGMENT send.
use super::MAX_DATAGRAM_BYTES;
use std::{io, net::SocketAddr};
use tokio::net::UdpSocket;

pub(super) struct Batch<'a> {
    pub bytes: &'a mut [u8],
    stride: usize,
}

impl<'a> Batch<'a> {
    pub fn single(bytes: &'a mut [u8]) -> Self {
        Self {
            stride: bytes.len(),
            bytes,
        }
    }

    pub fn count(&self) -> u64 {
        // An empty UDP datagram is still one packet.
        self.bytes.len().div_ceil(self.stride.max(1)).max(1) as u64
    }

    pub fn packets(&self) -> impl Iterator<Item = &[u8]> {
        let (first, rest) = self.bytes.split_at(self.stride.min(self.bytes.len()));
        std::iter::once(first).chain(rest.chunks(self.stride.max(1)))
    }

    /// Preserve the kernel's segmentation, including the optional short tail.
    /// Only compact bytes if an earlier packet in this burst was dropped.
    pub fn retain(self, mut accept: impl FnMut(usize) -> bool) -> Option<Self> {
        if self.bytes.len() <= self.stride {
            return accept(self.bytes.len()).then_some(self);
        }
        let mut written = 0;
        for start in (0..self.bytes.len()).step_by(self.stride) {
            let end = (start + self.stride).min(self.bytes.len());
            if accept(end - start) {
                if start != written {
                    self.bytes.copy_within(start..end, written);
                }
                written += end - start;
            }
        }
        (written > 0).then(|| Self {
            bytes: &mut self.bytes[..written],
            stride: self.stride.min(written),
        })
    }

    /// UDP sends are atomic. If segmentation is unavailable on this route, or
    /// the socket is busy, the caller handles each original packet individually.
    #[cfg(target_os = "linux")]
    pub fn try_segment(&self, socket: &UdpSocket, peer: Option<SocketAddr>) -> bool {
        use nix::sys::socket::{ControlMessage, MsgFlags, SockaddrStorage, sendmsg};
        use std::{io::IoSlice, os::fd::AsRawFd};

        if self.bytes.len() <= self.stride {
            return false;
        }
        let address = peer.map(SockaddrStorage::from);
        socket
            .try_io(tokio::io::Interest::WRITABLE, || {
                sendmsg(
                    socket.as_raw_fd(),
                    &[IoSlice::new(self.bytes)],
                    &[ControlMessage::UdpGsoSegments(&(self.stride as u16))],
                    MsgFlags::MSG_DONTWAIT,
                    address.as_ref(),
                )
                .map_err(Into::into)
            })
            .is_ok()
    }

    #[cfg(not(target_os = "linux"))]
    pub fn try_segment(&self, _: &UdpSocket, _: Option<SocketAddr>) -> bool {
        false
    }
}

pub(super) struct Receiver {
    buffer: Vec<u8>,
}

/// A receive can end with one incompatible packet or a socket error. Process
/// the preceding burst first, including on the error path.
pub(super) struct Responses<'a> {
    pub first: Batch<'a>,
    pub next: io::Result<Option<Batch<'a>>>,
}

#[cfg(target_os = "linux")]
const MAX_RECEIVE: usize = 65536;
#[cfg(target_os = "linux")]
const READY_PACKETS: usize = 16;

#[cfg(target_os = "linux")]
fn receive<S: nix::sys::socket::SockaddrLike>(
    socket: &UdpSocket,
    buffer: &mut [u8],
) -> io::Result<(Option<S>, usize, usize)> {
    use nix::sys::socket::{ControlMessageOwned, MsgFlags, cmsg_space, recvmsg};
    use std::{io::IoSliceMut, os::fd::AsRawFd};

    #[repr(align(8))]
    struct Control([u8; cmsg_space::<i32>()]);
    let mut bufs = [IoSliceMut::new(&mut buffer[..MAX_RECEIVE])];
    let mut control = Control([0; cmsg_space::<i32>()]);
    let msg = recvmsg::<S>(
        socket.as_raw_fd(),
        &mut bufs,
        Some(&mut control.0),
        MsgFlags::MSG_DONTWAIT,
    )?;
    let stride = msg
        .cmsgs()?
        .find_map(|c| match c {
            ControlMessageOwned::UdpGroSegments(n) if n > 0 => Some(n as usize),
            _ => None,
        })
        .unwrap_or(msg.bytes);
    Ok((msg.address, msg.bytes, stride))
}

impl Receiver {
    #[cfg(target_os = "linux")]
    pub fn new(socket: &UdpSocket) -> Self {
        Self::with_space(socket, 0)
    }

    #[cfg(target_os = "linux")]
    fn with_space(socket: &UdpSocket, extra: usize) -> Self {
        use nix::sys::socket::{setsockopt, sockopt::UdpGroSegment};
        use rustix::net::sockopt::{
            Ipv4PathMtuDiscovery, Ipv6PathMtuDiscovery, set_ip_mtu_discover, set_ipv6_mtu_discover,
        };
        // Preserve the QUIC endpoints' no-fragment probes on both relay legs.
        let _ = set_ip_mtu_discover(socket, Ipv4PathMtuDiscovery::PROBE);
        if socket.local_addr().is_ok_and(|addr| addr.is_ipv6()) {
            let _ = set_ipv6_mtu_discover(socket, Ipv6PathMtuDiscovery::PROBE);
        }
        let _ = setsockopt(socket, UdpGroSegment, &true);
        Self {
            buffer: vec![0; MAX_RECEIVE + extra],
        }
    }

    #[cfg(target_os = "linux")]
    pub fn connected(socket: &UdpSocket) -> Self {
        // Always leave room for a complete GRO burst after the ready prefix.
        Self::with_space(
            socket,
            (READY_PACKETS - 1) * usize::from(MAX_DATAGRAM_BYTES),
        )
    }

    #[cfg(not(target_os = "linux"))]
    pub fn new(_: &UdpSocket) -> Self {
        // WinSock reports WSAEMSGSIZE on truncation. Elsewhere a single
        // extra byte suffices to distinguish oversize packets.
        Self {
            buffer: vec![
                0;
                if cfg!(windows) {
                    65536
                } else {
                    usize::from(MAX_DATAGRAM_BYTES) + 1
                }
            ],
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub fn connected(socket: &UdpSocket) -> Self {
        Self::new(socket)
    }

    #[cfg(not(target_os = "linux"))]
    pub async fn recv(&mut self, socket: &UdpSocket) -> io::Result<(SocketAddr, Batch<'_>)> {
        let (len, peer) = socket.recv_from(&mut self.buffer).await?;
        Ok((peer, Batch::single(&mut self.buffer[..len])))
    }

    #[cfg(not(target_os = "linux"))]
    pub async fn responses(&mut self, socket: &UdpSocket) -> io::Result<Responses<'_>> {
        let len = socket.recv(&mut self.buffer).await?;
        Ok(Responses {
            first: Batch::single(&mut self.buffer[..len]),
            next: Ok(None),
        })
    }

    #[cfg(target_os = "linux")]
    pub async fn recv(&mut self, socket: &UdpSocket) -> io::Result<(SocketAddr, Batch<'_>)> {
        use nix::sys::socket::SockaddrStorage;
        let (addr, len, stride) = socket
            .async_io(tokio::io::Interest::READABLE, || {
                receive::<SockaddrStorage>(socket, &mut self.buffer)
            })
            .await?;
        let addr = addr.ok_or(io::ErrorKind::InvalidData)?;
        let peer = if let Some(v4) = addr.as_sockaddr_in() {
            (*v4).into()
        } else {
            (*addr.as_sockaddr_in6().ok_or(io::ErrorKind::InvalidData)?).into()
        };
        Ok((
            peer,
            Batch {
                bytes: &mut self.buffer[..len],
                stride,
            },
        ))
    }

    /// Only for the connected socket of one mapping. A single receive that
    /// already contains a GRO burst goes straight to the sender. Otherwise
    /// drain only ready bulk packets, without awaiting another arrival.
    #[cfg(target_os = "linux")]
    pub async fn responses(&mut self, socket: &UdpSocket) -> io::Result<Responses<'_>> {
        use tokio::io::Interest;
        let (_, mut len, stride) = socket
            .async_io(Interest::READABLE, || {
                receive::<()>(socket, &mut self.buffer)
            })
            .await?;
        let mut next = Ok(None);
        if len == stride
            && (super::super::MAX_PAYLOAD..=usize::from(MAX_DATAGRAM_BYTES)).contains(&len)
        {
            for _ in 1..READY_PACKETS {
                match socket.try_io(Interest::READABLE, || {
                    receive::<()>(socket, &mut self.buffer[len..])
                }) {
                    Ok((_, size, step)) if size == step && size > 0 && size <= stride => {
                        len += size;
                        if size < stride {
                            break;
                        }
                    }
                    Ok((_, size, step)) => {
                        next = Ok(Some((size, step)));
                        break;
                    }
                    Err(error) => {
                        if error.kind() != io::ErrorKind::WouldBlock {
                            next = Err(error);
                        }
                        break;
                    }
                }
            }
        }
        let (bytes, rest) = self.buffer.split_at_mut(len);
        Ok(Responses {
            first: Batch { bytes, stride },
            next: next.map(|other| {
                other.map(|(size, stride)| Batch {
                    bytes: &mut rest[..size],
                    stride,
                })
            }),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Budget, Metrics, admit, stats};
    use super::*;

    #[test]
    fn burst_charges_each_packet_and_preserves_the_short_tail() {
        let metrics = Metrics::new("relay-burst");
        let budget = Budget::new(64_000, None);
        // 32768 bytes of burst credit admit 15 full packets at 2096 bytes
        // each, then the small tail. The second datagram is impaired.
        let mut bytes = vec![0u8; 17 * 2048 + 9];
        for (index, packet) in bytes.chunks_mut(2048).enumerate() {
            packet.fill(index as u8);
        }
        let mut number = 0;
        let batch = Batch {
            bytes: &mut bytes,
            stride: 2048,
        };
        let accepted = admit(batch, &budget, &metrics, stats::FORWARD, || {
            number += 1;
            number == 2
        })
        .unwrap();
        assert_eq!(accepted.count(), 16);
        let packets: Vec<_> = accepted.packets().collect();
        assert_eq!(packets[0], &[0; 2048]);
        assert_eq!(packets[1], &[2; 2048]);
        assert_eq!(packets[14], &[15; 2048]);
        assert_eq!(packets[15], &[17; 9]);
        metrics.state(|s| {
            let d = &s.relay[stats::FORWARD];
            assert_eq!(
                (d.received, d.impairment_dropped, d.budget_dropped),
                (18, 1, 1)
            );
        });
    }

    #[test]
    fn empty_and_oversize_datagrams_keep_their_boundaries() {
        let metrics = Metrics::new("relay-boundaries");
        let budget = Budget::new(64_000, None);
        let accept = |batch| admit(batch, &budget, &metrics, stats::RETURN, || false);
        let empty = accept(Batch::single(&mut [])).unwrap();
        assert_eq!(empty.count(), 1);
        assert_eq!(empty.packets().next(), Some(&[][..]));
        let mut bytes = [7; 4099];
        let tail = accept(Batch {
            bytes: &mut bytes,
            stride: 2049,
        })
        .unwrap();
        assert_eq!(tail.count(), 1);
        assert_eq!(tail.bytes, &[7]);
        metrics.state(|s| {
            let d = &s.relay[stats::RETURN];
            assert_eq!((d.received, d.oversize_dropped), (4, 2));
        });
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn connected_receiver_drains_ready_packets_without_crossing_boundaries() {
        use tokio::time::{Duration, timeout};

        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(sender.local_addr().unwrap()).await.unwrap();
        sender.connect(socket.local_addr().unwrap()).unwrap();
        let mut receiver = Receiver::connected(&socket);
        // Exercise the relay's own grouping independent of kernel coalescing.
        let _ =
            nix::sys::socket::setsockopt(&socket, nix::sys::socket::sockopt::UdpGroSegment, &false);
        // Fill the socket before polling. Each write is a separate datagram.
        for (i, size) in [1200, 1200, 20, 1200, 1452, 1200, 0, 1200, 4096]
            .into_iter()
            .enumerate()
        {
            sender.send(&vec![i as u8; size]).unwrap();
        }
        let first = receiver.responses(&socket).await.unwrap();
        assert_eq!(first.first.count(), 3);
        assert!(first.next.unwrap().is_none());
        assert_eq!(
            first
                .first
                .packets()
                .map(|b| (b[0], b.len()))
                .collect::<Vec<_>>(),
            [(0, 1200), (1, 1200), (2, 20)]
        );
        for (index, size) in [(3, 1452), (5, 0), (7, 4096)] {
            let ready = receiver.responses(&socket).await.unwrap();
            assert_eq!(ready.first.bytes, &[index; 1200]);
            assert_eq!(
                ready.next.unwrap().unwrap().bytes,
                &vec![index + 1; size][..]
            );
        }
        sender.send(&[42; 1200]).unwrap();
        let last = timeout(Duration::from_secs(1), receiver.responses(&socket))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(last.first.bytes, &[42; 1200]);
        assert!(last.next.unwrap().is_none());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn segmented_loopback_preserves_source_and_packet_boundaries() {
        use tokio::time::{Duration, timeout};
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            let sender = UdpSocket::bind(bind).await.unwrap();
            let receiver = UdpSocket::bind(bind).await.unwrap();
            let mut input = Receiver::new(&receiver);
            let peer = receiver.local_addr().unwrap();
            let mut bytes = [0u8; 2409];
            bytes[1200..2400].fill(1);
            bytes[2400..].fill(2);
            let batch = Batch {
                bytes: &mut bytes,
                stride: 1200,
            };
            for dest in [Some(peer), None] {
                if dest.is_none() {
                    sender.connect(peer).await.unwrap();
                }
                sender.writable().await.unwrap();
                if !batch.try_segment(&sender, dest) {
                    // Linux kernels without UDP_SEGMENT support only single sends.
                    assert!(
                        nix::sys::socket::getsockopt(
                            &sender,
                            nix::sys::socket::sockopt::UdpGsoSegment
                        )
                        .is_err()
                    );
                    return;
                }
                let mut expected = batch.packets().peekable();
                while expected.peek().is_some() {
                    let (source, received) = timeout(Duration::from_secs(2), input.recv(&receiver))
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(source, sender.local_addr().unwrap());
                    for packet in received.packets() {
                        assert_eq!(Some(packet), expected.next());
                    }
                }
            }
        }
    }
}
