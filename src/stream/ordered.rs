//! Optional parity for bursts of equal-sized ordered SOCKS datagrams.
//! Each burst of three records occupies different rows. A single repair
//! per four records still suffices. Reliable streams remain authoritative.
use super::*;

// A distinct type prevents a parity packet with a different stride
// from being applied to the wrong records during a rolling upgrade.
pub(crate) const PARITY: u8 = 13;
const STRIDE: u64 = 3;
const ROW: u64 = 4;
const GROUP: u64 = STRIDE * ROW;
const SPAN: u64 = GROUP - STRIDE;
const HISTORY: u64 = 3;
const MAX: usize = 1350;
const CHECK: u8 = 1 << ROW;

fn end(seq: u64) -> u64 {
    seq + (ROW - 1 - seq % GROUP / STRIDE) * STRIDE
}

// Leave two records between the row and its parity. Sending both
// together lets one packet burst erase them. Never postpone the FIN.
pub(super) fn due(next: u64) -> Option<u64> {
    let last = next.checked_sub(STRIDE)?;
    (last == end(last)).then_some(last)
}

fn xor(dst: &mut [u8], src: &[u8]) {
    for (x, y) in dst.iter_mut().zip(src) {
        *x ^= *y;
    }
}

// The duplex pipe can combine a burst into one large read. Retain the
// length prefix and any partial payload across a cancelled select branch.
pub(super) async fn read<R: AsyncRead + Unpin>(
    reader: &mut R,
    buffer: &mut BytesMut,
    prefix: usize,
) -> Result<()> {
    if buffer.is_empty() {
        buffer.reserve(prefix + 2 + datagram::MAX_UDP);
        buffer.resize(prefix, 0);
    }
    loop {
        let body = &buffer[prefix..];
        let need = if body.len() < 2 {
            2
        } else {
            let n = u16::from_be_bytes([body[0], body[1]]) as usize;
            ensure!(n <= datagram::MAX_UDP, "oversize ordered datagram");
            2 + n
        };
        if body.len() == need {
            return Ok(());
        }
        let left = need - body.len();
        if reader.take(left as u64).read_buf(buffer).await? == 0 {
            ensure!(buffer.len() == prefix, "truncated ordered datagram");
            return Ok(());
        }
    }
}

pub(super) fn protect<'a>(
    s: &Session,
    id: u64,
    sequence: u64,
    path: &Path,
    data: &[u8],
    previous: impl Fn(u64) -> Option<&'a [u8]>,
) {
    debug_assert_eq!(sequence, end(sequence));
    if !(SMALL + 1..=MAX).contains(&data.len()) {
        return;
    }
    let health = *path.estimate.read();
    let size = data.len() + COPY_HEADER;
    if health.standing_queue(path.conn.min_rtt())
        || (health.loss < 0.001
            && !s
                .paths
                .0
                .read()
                .iter()
                .any(|p| p.route == path.route && p.estimate.read().loss >= 0.001))
        || !path.conn.fits_datagram(size)
        || !path.udp_room(size, false)
        // Overflow on a constrained TCP uplink is not a signal to
        // spend another quarter of the UDP payload rate.
        || s.budget.routes.narrow(path, std::time::Instant::now())
    {
        return;
    }
    // Forget a row as soon as one member has left the send ledger.
    // There is no second send queue or timer for parity.
    let mut packet = BytesMut::with_capacity(size);
    packet.put_u8(PARITY);
    packet.put_u64(id);
    packet.put_u64(sequence);
    packet.extend_from_slice(data);
    for i in 1..ROW {
        let Some(part) = previous(sequence - STRIDE * i).filter(|p| p.len() == data.len()) else {
            return;
        };
        xor(&mut packet[COPY_HEADER..], part);
    }
    if path.conn.send_datagram(packet.freeze()).is_ok() {
        path.account_udp(size);
        path.repairs.fetch_add(size as u64, Relaxed);
        s.count.ordered_parity.fetch_add(1, Relaxed);
    }
}

#[derive(Default)]
struct Row {
    last: u64,
    seen: u8,
    sum: Vec<u8>,
}

// Three groups per ordered flow. Keep only a running XOR, never a slice
// into a potentially much larger QUIC batch or pinned gateway buffer.
#[derive(Default)]
pub(super) struct Decoder([Row; (HISTORY * STRIDE) as usize]);

impl Decoder {
    fn push(&mut self, sequence: u64, data: &[u8], parity: bool) -> Option<(u64, Bytes)> {
        if !(SMALL + 1..=MAX).contains(&data.len()) {
            return None;
        }
        let last = end(sequence);
        let pos = sequence % GROUP / STRIDE;
        let slot = sequence / GROUP % HISTORY * STRIDE + sequence % STRIDE;
        let row = &mut self.0[slot as usize];
        if last < row.last || (parity && last != sequence) {
            return None;
        }
        let bit = if parity { CHECK } else { 1 << pos };
        if last != row.last {
            row.last = last;
            row.seen = 0;
            row.sum.clear();
            row.sum.resize(data.len(), 0);
        }
        if row.seen & bit != 0 {
            return None;
        }
        if row.sum.len() != data.len() {
            // A mixed-size row cannot have valid equal-length parity.
            row.seen = u8::MAX;
            row.sum.clear();
            return None;
        }
        row.seen |= bit;
        xor(&mut row.sum, data);
        let missing = !row.seen & (CHECK - 1);
        if row.seen & CHECK == 0 || !missing.is_power_of_two() {
            return None;
        }
        row.seen |= missing;
        let seq = last - SPAN + STRIDE * u64::from(missing.trailing_zeros());
        Some((seq, Bytes::from(std::mem::take(&mut row.sum))))
    }
}

pub(super) fn observe(s: &Session, flow: &Flow, seq: u64, data: &[u8], parity: bool) {
    let Some(decoder) = flow.ordered.get() else {
        return;
    };
    let next = flow.consumed.load(Relaxed);
    if end(seq) < next || seq.saturating_sub(next) >= MAX_STRIPES as u64 {
        return;
    }
    let Some((sequence, data)) = decoder.lock().push(seq, data, parity) else {
        return;
    };
    if sequence < next {
        return;
    }
    let Ok(storage) = s.received.clone().try_acquire_many_owned(data.len() as u32) else {
        return;
    };
    // Use the normal ordered delivery cursor, duplicate checks and receipts.
    if flow
        .tx
        .try_send(Stripe {
            _storage: storage,
            sequence,
            data,
            retained: None,
        })
        .is_ok()
    {
        s.count.ordered_recovered.fetch_add(1, Relaxed);
    }
}

pub(crate) fn receive(s: &Session, mut packet: Bytes) {
    if !(COPY_HEADER + SMALL + 1..=COPY_HEADER + MAX).contains(&packet.len()) {
        return;
    }
    packet.advance(1);
    let id = packet.get_u64();
    let sequence = packet.get_u64();
    if sequence >= FIN - BLOCK as u64 || sequence != end(sequence) {
        return;
    }
    let flow = s.streams.lock().active.get(&id).cloned();
    if let Some(flow) = flow {
        observe(s, &flow, sequence, &packet, true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::caddy::{Event, Ingress};
    use futures_util::FutureExt;

    #[tokio::test]
    async fn partial_reads_survive_cancellation_and_keep_packet_boundaries() -> Result<()> {
        let (mut input, mut output) = tokio::io::duplex(32);
        let mut buffer = BytesMut::new();
        for part in [&[0][..], &[3, 1, 2]] {
            input.write_all(part).await?;
            assert!(read(&mut output, &mut buffer, 21).now_or_never().is_none());
        }
        input.write_all(&[3, 0, 0, 0, 4, 1]).await?;
        input.shutdown().await?;
        read(&mut output, &mut buffer, 21).await?;
        assert_eq!(&buffer[21..], &[0, 3, 1, 2, 3]);
        buffer.clear();
        read(&mut output, &mut buffer, 21).await?;
        assert_eq!(&buffer[21..], &[0, 0]);
        buffer.clear();
        assert!(read(&mut output, &mut buffer, 21).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn adjacent_losses_recover_in_order_without_replaying_late_streams() -> Result<()> {
        let s = Session::new([3; 16], false, None, path::Budget::new(None, vec![]));
        let mut pipe = outgoing(&s)?;
        let (tx, mut rx) = mpsc::unbounded_channel();
        let gateway = Ingress::new(
            "127.0.0.1:443".parse()?,
            move |e| {
                if let Event::Datagram(data) = e {
                    return tx.send(data).is_ok();
                }
                true
            },
            None,
        );
        let path = Path::new(gateway.channel.clone(), 0, "udp".into(), 0, false, 0);
        let blocks: Vec<_> = (0u8..GROUP as u8).map(|i| vec![i * i + 1; 1202]).collect();
        let send = |seq| {
            protect(&s, pipe.id, seq, &path, &blocks[seq as usize], |n| {
                Some(&blocks[n as usize])
            })
        };
        // Measured room and loss are both required.
        gateway.packet_stats(500, 0, 12800, 12000, 1219);
        send(9);
        path.estimate.write().loss = 0.01;
        gateway.packet_stats(500, 5, 12800, 12000, 1218);
        send(11);
        assert!(rx.is_empty());
        gateway.packet_stats(500, 5, 12800, 12000, 1219);
        for seq in 9..12 {
            send(seq);
        }
        let a = rx.try_recv()?;
        let b = rx.try_recv()?;
        let c = rx.try_recv()?;
        receive(&s, a.clone());
        assert!(pipe.flow.ordered.get().is_none());
        pipe.flow.ordered.get_or_init(Default::default);
        let room = s.received.available_permits();
        receive(&s, b.clone());
        receive(&s, b);
        let original = |seq: u64| {
            let mut frame = BytesMut::new();
            frame.put_u8(wire::CHUNK);
            frame.put_u64(pipe.id);
            frame.put_u64(seq);
            frame.put_u32(1202);
            frame.extend_from_slice(&blocks[seq as usize]);
            incoming(
                &s,
                None,
                Reader::Buffered {
                    capacity: frame.len(),
                    data: frame.freeze(),
                    offset: 0,
                },
                None,
            )
        };
        for seq in [0, 1, 6, 1, 7, 8, 9, 2, 10, 11] {
            original(seq).await?;
        }
        assert_eq!(s.count.ordered_recovered.load(Relaxed), 1);
        receive(&s, a.clone());
        receive(&s, a);
        assert_eq!(s.count.ordered_recovered.load(Relaxed), 2);
        receive(&s, c);
        assert_eq!(s.count.ordered_recovered.load(Relaxed), 3);
        for seq in [5, 3, 4] {
            original(seq).await?;
        }
        let mut result = Vec::new();
        assert!(
            feedback::deliver(&s, pipe.id, &pipe.flow, &mut pipe.rx, &mut result)
                .now_or_never()
                .is_none()
        );
        assert_eq!(result, blocks.concat());
        assert_eq!(s.received.available_permits(), room);
        s.stop.cancel();
        Ok(())
    }

    #[test]
    fn three_missing_records_can_straddle_groups_and_slot_reuse() {
        let mut decoder = Decoder::default();
        let mut recovered = Vec::new();
        // Only the first two groups have no holes. Later groups
        // reuse those slots. The gap crosses the last group boundary.
        let first = HISTORY * GROUP - 1;
        for sequence in 0..(HISTORY + 1) * GROUP {
            if !(first..first + STRIDE).contains(&sequence) {
                let _ = decoder.push(sequence, &[sequence as u8; 400], false);
            }
            if end(sequence) == sequence {
                let check = (0..ROW).fold(0, |v, n| v ^ (sequence - n * STRIDE) as u8);
                if let Some((seq, data)) = decoder.push(sequence, &[check; 400], true) {
                    assert_eq!(data.as_ref(), &[seq as u8; 400]);
                    recovered.push(seq);
                }
            }
        }
        assert_eq!(recovered, [first, first + 1, first + 2]);
    }

    #[test]
    fn parity_is_spaced_and_unequal_records_do_not_mix() {
        assert_eq!(
            (0..27).filter_map(due).collect::<Vec<_>>(),
            [9, 10, 11, 21, 22, 23]
        );
        let mut decoder = Decoder::default();
        for (seq, n, parity) in [
            (0, 400, false),
            (3, 399, false),
            (6, 400, false),
            (9, 400, false),
            (9, 400, true),
        ] {
            assert!(decoder.push(seq, &[0; 400][..n], parity).is_none());
        }
    }

    #[test]
    fn incomplete_or_stale_rows_never_advance_a_new_group() {
        let mut decoder = Decoder::default();
        let body = [1; 400];
        for (seq, len, parity) in [
            (0, 400, false),
            (0, 400, false),
            (3, 400, false),
            (6, 399, false),
            (9, 400, true),
            (45, 400, true),
            (6, 400, false),
            (36, 400, false),
            (39, 400, false),
        ] {
            let data = if parity { &[0; 400] } else { &body };
            assert!(decoder.push(seq, &data[..len], parity).is_none());
        }
        let (seq, recovered) = decoder.push(45, &body, false).unwrap();
        assert_eq!(seq, 42);
        assert_eq!(&*recovered, &body);
    }
}
