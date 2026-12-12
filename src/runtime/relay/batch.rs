//! Relay Linux UDP GRO bursts as UDP_SEGMENT messages. Only the kernel groups
//! packets, so a short request never waits for another packet to arrive.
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

impl Receiver {
    #[cfg(target_os = "linux")]
    pub fn new(socket: &UdpSocket) -> Self {
        use nix::sys::socket::{setsockopt, sockopt::UdpGroSegment};
        // Without GRO, each receive contains exactly one datagram.
        let _ = setsockopt(socket, UdpGroSegment, &true);
        Self {
            buffer: vec![0; 65536],
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub fn new(_: &UdpSocket) -> Self {
        // WinSock reports WSAEMSGSIZE on truncation. Elsewhere a single
        // extra byte suffices to distinguish oversize packets.
        Self {
            buffer: vec![0; if cfg!(windows) { 65536 } else { 2049 }],
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub async fn recv(&mut self, socket: &UdpSocket) -> io::Result<(SocketAddr, Batch<'_>)> {
        let (len, peer) = socket.recv_from(&mut self.buffer).await?;
        Ok((peer, Batch::single(&mut self.buffer[..len])))
    }

    #[cfg(target_os = "linux")]
    pub async fn recv(&mut self, socket: &UdpSocket) -> io::Result<(SocketAddr, Batch<'_>)> {
        use nix::sys::socket::{
            ControlMessageOwned, MsgFlags, SockaddrStorage, cmsg_space, recvmsg,
        };
        use std::{io::IoSliceMut, os::fd::AsRawFd};

        #[repr(align(8))]
        struct Control([u8; cmsg_space::<i32>()]);
        let (peer, len, stride) = socket
            .async_io(tokio::io::Interest::READABLE, || {
                let mut bufs = [IoSliceMut::new(&mut self.buffer)];
                let mut control = Control([0; cmsg_space::<i32>()]);
                let msg = recvmsg::<SockaddrStorage>(
                    socket.as_raw_fd(),
                    &mut bufs,
                    Some(&mut control.0),
                    MsgFlags::MSG_DONTWAIT,
                )?;
                let addr = msg.address.ok_or(io::ErrorKind::InvalidData)?;
                let peer = if let Some(v4) = addr.as_sockaddr_in() {
                    (*v4).into()
                } else {
                    (*addr.as_sockaddr_in6().ok_or(io::ErrorKind::InvalidData)?).into()
                };
                let stride = msg
                    .cmsgs()?
                    .find_map(|c| match c {
                        ControlMessageOwned::UdpGroSegments(n) if n > 0 => Some(n as usize),
                        _ => None,
                    })
                    .unwrap_or(msg.bytes);
                Ok((peer, msg.bytes, stride))
            })
            .await?;
        Ok((
            peer,
            Batch {
                bytes: &mut self.buffer[..len],
                stride,
            },
        ))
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
