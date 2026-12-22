//! Linux relay data plane. Drain only messages that are already queued.
//! One connected socket per peer keeps return addresses unambiguous.
use super::{Packet, Traffic};
use bytes::Bytes;
use quinn::udp::{RecvMeta, UdpSocketState};
use rustix::net::{MMsgHdr, SendAncillaryBuffer, SendFlags, SocketAddrAny, sendmmsg, sockopt};
use std::{
    array,
    cell::RefCell,
    io::{self, IoSlice, IoSliceMut},
    net::SocketAddr,
    sync::atomic::{AtomicU64, Ordering::Relaxed},
    time::Duration,
};
use tokio::{io::Interest, net::UdpSocket, sync::mpsc};

const COUNT: usize = 16;
const SIZE: usize = 65536;

struct Scratch {
    meta: [RecvMeta; COUNT],
    buffers: [Vec<u8>; COUNT],
}

thread_local! {
    // One store per active relay worker, never per peer. No borrow
    // crosses a suspension point. Each slot holds a whole GRO buffer.
    static SCRATCH: RefCell<Scratch> = RefCell::new(Scratch {
        meta: array::from_fn(|_| RecvMeta::default()),
        buffers: array::from_fn(|_| vec![0; SIZE]),
    });
}

// Quinn's UDP receiver enables UDP_GRO when the kernel supports it. A
// transparent relay must retain its original MTU/fragmentation policy.
fn receiver(socket: &UdpSocket) -> io::Result<UdpSocketState> {
    let v4 = sockopt::ip_mtu_discover(socket)?;
    let v6 = if socket.local_addr()?.is_ipv6() {
        Some(sockopt::ipv6_mtu_discover(socket)?)
    } else {
        None
    };
    let state = UdpSocketState::new(socket.into())?;
    sockopt::set_ip_mtu_discover(socket, v4)?;
    if let Some(policy) = v6 {
        sockopt::set_ipv6_mtu_discover(socket, policy)?;
    }
    Ok(state)
}

fn send(
    to: &UdpSocket,
    dest: Option<&SocketAddrAny>,
    frames: &[&[u8]],
    counter: &AtomicU64,
) -> io::Result<usize> {
    let slices: [_; COUNT] =
        array::from_fn(|i| [IoSlice::new(frames.get(i).copied().unwrap_or_default())]);
    let mut control: [SendAncillaryBuffer; COUNT] =
        array::from_fn(|_| SendAncillaryBuffer::default());
    let mut ancillary = control.iter_mut();
    let mut batch: [_; COUNT] = array::from_fn(|i| {
        let c = ancillary.next().unwrap();
        match dest {
            Some(addr) => MMsgHdr::new_with_addr(addr, &slices[i], c),
            None => MMsgHdr::new(&slices[i], c),
        }
    });
    let sent = match sendmmsg(to, &mut batch[..frames.len()], SendFlags::DONTWAIT) {
        Ok(n) => n,
        // Never clear read readiness on the *source* when the destination
        // is blocked. The caller retains the unsent suffix in order.
        Err(rustix::io::Errno::AGAIN) => 0,
        Err(e) => return Err(e.into()),
    };
    counter.fetch_add(frames[..sent].iter().map(|p| p.len() as u64).sum(), Relaxed);
    Ok(sent)
}

// UDP_GRO can append a shorter final segment. An empty UDP message is
// one datagram, even though both the length and stride can be zero.
fn segments(data: &[u8], stride: usize) -> impl Iterator<Item = &[u8]> {
    let step = stride.max(1);
    (0..data.len().max(1))
        .step_by(step)
        .map(move |i| &data[i..(i + step).min(data.len())])
}

impl Scratch {
    fn transfer(
        &mut self,
        state: &UdpSocketState,
        from: &UdpSocket,
        to: &UdpSocket,
        dest: &SocketAddrAny,
        stats: &Traffic,
    ) -> io::Result<Vec<Bytes>> {
        let mut buffers = self.buffers.each_mut().map(|b| IoSliceMut::new(b));
        let count = state.recv(from.into(), &mut buffers, &mut self.meta)?;
        let mut packets = self.meta[..count]
            .iter()
            .zip(&self.buffers)
            .flat_map(|(m, b)| segments(&b[..m.len], m.stride));
        loop {
            let mut frames = [&[][..]; COUNT];
            let mut n = 0;
            for p in packets.by_ref().take(COUNT) {
                frames[n] = p;
                n += 1;
            }
            if n == 0 {
                return Ok(Vec::new());
            }
            let sent = send(to, Some(dest), &frames[..n], &stats.down)?;
            if sent < n {
                return Ok(frames[sent..n]
                    .iter()
                    .copied()
                    .chain(packets)
                    .map(Bytes::copy_from_slice)
                    .collect());
            }
        }
    }
}

pub(super) async fn forward(
    upstream: &UdpSocket,
    listener: &UdpSocket,
    source: SocketAddr,
    packets: &mut mpsc::Receiver<Packet>,
    stats: &Traffic,
) -> anyhow::Result<()> {
    let state = receiver(upstream)?;
    let dest = source.into();
    let mut queue = Vec::with_capacity(COUNT);
    loop {
        tokio::select! {
            n = packets.recv_many(&mut queue, COUNT) => {
                if n == 0 { break; }
                let sent = if n == 1 {
                    0
                } else {
                    let frames: [&[u8]; COUNT] = array::from_fn(|i|queue.get(i).map_or(&[][..], |p|p.bytes.as_ref()));
                    send(upstream, None, &frames[..n], &stats.up)?
                };
                for packet in &queue[sent..] {
                    let len = upstream.send(&packet.bytes).await?;
                    stats.up.fetch_add(len as u64, Relaxed);
                }
                queue.clear();
            }
            pending = upstream.async_io(Interest::READABLE, || {
                SCRATCH.with_borrow_mut(|b| b.transfer(&state,upstream,listener,&dest,stats))
            }) => {
                for data in pending? {
                    let n = listener.send_to(&data, source).await?;
                    stats.down.fetch_add(n as u64, Relaxed);
                }
            }
            _ = tokio::time::sleep(Duration::from_secs(30)) => break,
        }
    }
    Ok(())
}
