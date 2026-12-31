//! Each report supersedes all older reports, on every path. The receiver
//! owns a bounded window of stripe numbers. A single bit represents a
//! complete record held in reserved memory, irrespective of its length.
use super::*;

const WORDS: usize = MAX_STRIPES / 64;
const PREFIX: usize = 24;
const LIMIT: usize = PREFIX + WORDS * 8;
// The high bit belongs to the receiver, never to the ordered sequence.
// A stalled write neither acknowledges its bytes nor implies a lost packet.
const BLOCKED: u64 = 1 << 63;

#[derive(Clone, Debug, Default)]
pub(super) struct Report {
    pub tick_us: u64,
    pub through: u64,
    pub blocked: bool,
    held: [u64; WORDS],
}

impl Report {
    fn retain(&mut self, sequence: u64) {
        let n = (sequence - self.through) as usize;
        self.held[n / 64] |= 1 << (n % 64);
    }

    pub fn covers(&self, sequence: u64, fin: bool) -> bool {
        if fin {
            return self.through == (FIN | sequence);
        }
        let Some(delta) = sequence.checked_sub(self.through & !FIN) else {
            return true;
        };
        delta < MAX_STRIPES as u64 && self.held[delta as usize / 64] & (1 << (delta % 64)) != 0
    }

    pub fn furthest(&self) -> u64 {
        let cursor = self.through & !FIN;
        let Some(i) = self.held.iter().rposition(|&w| w != 0) else {
            return cursor;
        };
        cursor + (i * 64 + 64 - self.held[i].leading_zeros() as usize) as u64
    }

    fn encode(&self, id: u64) -> Bytes {
        let mut data = BytesMut::with_capacity(LIMIT);
        data.put_u64(id);
        data.put_u64(self.tick_us | if self.blocked { BLOCKED } else { 0 });
        data.put_u64(self.through);
        if let Some(i) = self.held.iter().rposition(|&w| w != 0) {
            for &word in &self.held[..=i] {
                data.put_u64(word)
            }
        }
        data.freeze()
    }

    fn decode(mut data: Bytes) -> Result<(u64, Self)> {
        ensure!(
            (PREFIX..=LIMIT).contains(&data.len()) && (data.len() - PREFIX).is_multiple_of(8),
            "invalid progress size"
        );
        let id = data.get_u64();
        let clock = data.get_u64();
        let tick_us = clock & !BLOCKED;
        let blocked = clock & BLOCKED != 0;
        let through = data.get_u64();
        ensure!(
            id != 0 && tick_us != 0 && (through & !FIN) < FIN - MAX_STRIPES as u64,
            "invalid progress"
        );
        let mut held = [0; WORDS];
        ensure!(
            through & FIN == 0 || (!blocked && data.is_empty()),
            "nonterminal FIN"
        );
        let mut count = 0;
        for word in &mut held[..data.len() / 8] {
            *word = data.get_u64();
            count += word.count_ones() as usize;
        }
        ensure!(
            held[0] & 1 == 0 && count <= SELECTIVE,
            "invalid receive bitmap"
        );
        Ok((
            id,
            Self {
                tick_us,
                through,
                blocked,
                held,
            },
        ))
    }
}

const MTU: usize = 1152;
const GROUP: usize = (MTU - 1) / (LIMIT + 1);

fn batch(reports: impl IntoIterator<Item = (u64, Report)>) -> Bytes {
    let mut packet = BytesMut::with_capacity(MTU);
    packet.put_u8(wire::PROGRESS);
    for (id, r) in reports {
        let body = r.encode(id);
        packet.put_u8(body.len() as u8);
        packet.extend_from_slice(&body);
    }
    packet.freeze()
}

pub(super) async fn receive(s: &Session, mut rx: Reader) -> Result<()> {
    let mut bytes = timeout(IO_TIMEOUT, rx.read_to_end(MTU - 1)).await??;
    ensure!(!bytes.is_empty(), "empty feedback batch");
    while bytes.has_remaining() {
        let n = bytes.get_u8() as usize;
        ensure!(n <= bytes.len(), "short feedback batch");
        let (id, new) = Report::decode(bytes.split_to(n))?;
        let flow = s.streams.lock().active.get(&id).cloned();
        if let Some(flow) = flow {
            flow.feedback.send_if_modified(|last| {
                if new.tick_us <= last.tick_us || new.through < last.through {
                    return false;
                }
                *last = new;
                true
            });
        }
    }
    Ok(())
}

async fn publish(s: &Session, frame: Bytes, closing: bool, gap: bool) -> Result<()> {
    s.count.feedback_batches.fetch_add(1, Relaxed);
    Control::Progress {
        frame,
        closing,
        gap,
    }
    .send(s)
    .await
}

#[derive(Default)]
struct Pending {
    latest: BTreeMap<u64, Report>,
    updates: usize,
}

#[derive(Default)]
pub struct Publisher {
    pending: parking_lot::Mutex<Pending>,
    ready: tokio::sync::Notify,
    full: tokio::sync::Notify,
}

impl Publisher {
    pub fn remove(&self, id: u64) {
        self.pending.lock().latest.remove(&id);
    }

    fn update(&self, id: u64, report: Report, count: usize) {
        let mut p = self.pending.lock();
        let wake = p.latest.is_empty();
        let blocked = report.blocked;
        p.latest.insert(id, report);
        p.updates += count;
        if wake {
            self.ready.notify_one();
        }
        if blocked || p.updates >= MAX_STRIPES / 8 || p.latest.len() >= GROUP {
            self.full.notify_one();
        }
    }

    async fn collect(&self, s: &Session) -> Pending {
        self.ready.notified().await;
        // Amortize WebTransport control streams on short connections.
        // Full batches and a blocked consumer still wake us immediately.
        let interval = s
            .paths
            .0
            .read()
            .iter()
            .filter(|p| !p.standby)
            .map(|p| {
                let rtt = p.estimate.read().rtt;
                if p.queue_packets > 0 && rtt <= path::SHORT_RTT {
                    path::SHORT_RTT / 4
                } else {
                    rtt / 4
                }
            })
            .min()
            .unwrap_or(net::INITIAL_RTT / 4);
        let max = if s.game {
            Duration::from_millis(3)
        } else {
            Duration::from_millis(20)
        };
        tokio::select! {
            _=sleep(interval.clamp(Duration::from_millis(1),max))=>{}
            _=self.full.notified()=>{}
        }
        std::mem::take(&mut *self.pending.lock())
    }

    pub async fn run(&self, s: &Session) {
        let mut sends = FuturesUnordered::new();
        loop {
            let collect = self.collect(s);
            tokio::pin!(collect);
            let p = loop {
                tokio::select! {
                    value=&mut collect,if sends.len()<64=>break value,
                    Some(_)=sends.next(), if !sends.is_empty()=>{}
                }
            };
            let mut items = p.latest.into_iter().peekable();
            while items.peek().is_some() {
                let group = items.by_ref().take(GROUP);
                let mut gap = false;
                let data = batch(group.inspect(|(_, r)| {
                    gap |= !r.blocked && r.furthest() >= r.through + 4;
                    r.count(s);
                }));
                sends.push(timeout(IO_TIMEOUT, publish(s, data, false, gap)));
            }
        }
    }
}

impl Report {
    fn snapshot(&mut self, s: &Session, next: u64, ordered: &BTreeMap<u64, Stripe>, blocked: bool) {
        self.tick_us = (s.started.elapsed().as_micros() as u64).max(self.tick_us + 1);
        self.through = next;
        self.blocked = blocked;
        self.held.fill(0);
        for (&seq, stripe) in ordered {
            if stripe.retained.is_some() {
                self.retain(seq);
            }
        }
    }

    fn count(&self, s: &Session) {
        s.count.reports.fetch_add(1, Relaxed);
        if self.held.iter().any(|&w| w != 0) {
            s.count.reported_gaps.fetch_add(1, Relaxed);
        }
    }
}

#[derive(Default)]
struct Delivery {
    next: u64,
    ordered: BTreeMap<u64, Stripe>,
    retained: u64,
    report: Report,
}

impl Delivery {
    fn queue(&mut self, s: &Session, mut stripe: Stripe, writing: bool) -> Result<()> {
        let seq = stripe.sequence;
        // While write_all owns the front, a duplicate must not become
        // another pending write or acquire a selective receipt for bit 0.
        if seq < self.next || (seq == self.next && writing) {
            return Ok(());
        }
        if let Some(old) = self.ordered.get(&seq) {
            ensure!(old.data == stripe.data, "conflicting stripe");
            return Ok(());
        }
        if seq > self.next && !stripe.data.is_empty() && self.ordered.len() < SELECTIVE {
            stripe.retained = s
                .reorder
                .clone()
                .try_acquire_many_owned(stripe.data.len() as u32)
                .ok();
            if stripe.retained.is_some() {
                self.retained += stripe.data.len() as u64;
            }
        }
        self.ordered.insert(seq, stripe);
        ensure!(
            self.ordered.len() <= MAX_STRIPES,
            "receive window exhausted"
        );
        Ok(())
    }

    fn snapshot(&mut self, s: &Session, flow: &Flow, blocked: bool) {
        flow.consumed.store(self.next, Relaxed);
        s.count.peak_reorder.fetch_max(self.retained, Relaxed);
        self.report.snapshot(s, self.next, &self.ordered, blocked);
    }

    // A paused target still owns the in-progress write. Collect bytes
    // already sent behind it, transferring ownership only if the bounded
    // reorder pool can guarantee their retention. Never move the cursor.
    async fn paused(
        &mut self,
        s: &Session,
        id: u64,
        flow: &Flow,
        rx: &mut mpsc::Receiver<Stripe>,
        batch: &mut std::vec::Drain<'_, Stripe>,
    ) -> Result<()> {
        let interval = net::ACK_DELAY * 2;
        sleep(interval).await;
        if !self.report.blocked {
            s.count.receiver_pauses.fetch_add(1, Relaxed);
        }
        for stripe in batch.by_ref() {
            self.queue(s, stripe, true)?;
        }
        loop {
            for _ in 0..MAX_STRIPES {
                let Ok(stripe) = rx.try_recv() else { break };
                self.queue(s, stripe, true)?;
            }
            self.snapshot(s, flow, true);
            s.progress.update(id, self.report.clone(), 1);
            // After the last flight, send just the normal heartbeat.
            // Bursts update one bitmap per interval, never one per block.
            if let Ok(stripe) = timeout(IO_TIMEOUT / 3, rx.recv()).await {
                self.queue(s, stripe.context("receive stream lost")?, true)?;
                sleep(interval).await;
            }
        }
    }
}

pub(super) async fn deliver<W: AsyncWrite + Unpin>(
    session: &Session,
    id: u64,
    flow: &Flow,
    rx: &mut mpsc::Receiver<Stripe>,
    mut writer: W,
) -> Result<()> {
    let mut d = Delivery::default();
    let mut ready = Vec::new();
    while rx.recv_many(&mut ready, 32).await > 0 {
        let count = ready.len();
        let mut items = ready.drain(..);
        while let Some(stripe) = items.next() {
            d.queue(session, stripe, false)?;
            while let Some(stripe) = d.ordered.remove(&d.next) {
                if stripe.data.is_empty() {
                    ensure!(d.ordered.is_empty(), "data after FIN");
                    writer.shutdown().await?;
                    rx.close();
                    while rx.recv().await.is_some() {}
                    d.next |= FIN;
                    break;
                }
                // Never restart write_all after a partial write.
                let write = writer.write_all(&stripe.data);
                tokio::pin!(write);
                if let std::task::Poll::Ready(result) = futures_util::poll!(&mut write) {
                    result?;
                } else {
                    tokio::select! {
                        biased;
                        result=&mut write=>result?,
                        result=d.paused(session,id,flow,rx,&mut items)=>return result,
                    }
                }
                if stripe.retained.is_some() {
                    d.retained -= stripe.data.len() as u64;
                }
                d.next += 1;
            }
            if d.next & FIN != 0 {
                break;
            }
        }
        d.snapshot(session, flow, false);
        if d.next & FIN != 0 {
            session.progress.remove(id);
            d.report.count(session);
            timeout(
                IO_TIMEOUT,
                publish(session, batch([(id, d.report)]), true, false),
            )
            .await??;
            return Ok(());
        }
        session.progress.update(id, d.report.clone(), count);
    }
    bail!("receive stream lost")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn one_session_batch_carries_the_latest_snapshot_of_each_flow() {
        let publisher = Publisher::default();
        for id in 1..=GROUP as u64 {
            for tick_us in 1..=4 {
                let mut r = Report {
                    tick_us,
                    through: id * tick_us,
                    ..Report::default()
                };
                r.retain(r.through + MAX_STRIPES as u64 - 1);
                publisher.update(id, r, 1);
            }
        }
        let p = std::mem::take(&mut *publisher.pending.lock());
        let mut packet = batch(p.latest);
        assert!(packet.len() <= MTU);
        assert_eq!(packet.get_u8(), wire::PROGRESS);
        for id in 1..=GROUP as u64 {
            let n = packet.get_u8() as usize;
            let (key, r) = Report::decode(packet.split_to(n)).unwrap();
            assert_eq!((key, r.tick_us, r.through), (id, 4, id * 4));
            assert!(r.covers(r.through + MAX_STRIPES as u64 - 1, false));
        }
        assert!(packet.is_empty());
    }
    #[test]
    fn feedback_covers_reserved_records_at_both_edges_but_never_implies_fin() {
        let mut r = Report {
            tick_us: 4,
            through: 800,
            ..Report::default()
        };
        for n in [1, 63, 64, 511] {
            r.retain(800 + n);
        }
        let bytes = r.encode(3);
        assert_eq!(bytes.len(), LIMIT);
        let (id, back) = Report::decode(bytes).unwrap();
        assert_eq!(id, 3);
        assert_eq!(back.furthest(), 1312);
        assert!(back.covers(799, false));
        assert!(!back.covers(800, false));
        for n in [1, 63, 64, 511] {
            assert!(back.covers(800 + n, false));
        }
        assert!(!back.covers(1312, false));
        assert!(!back.covers(1311, true));
        r.through |= FIN;
        assert!(Report::decode(r.encode(3)).is_err());
        r.held.fill(0);
        assert!(r.covers(800, true));
        assert!(!r.covers(799, true));
    }

    #[test]
    fn blocked_front_keeps_its_credit_and_the_original_report_clock() {
        let mut r = Report {
            tick_us: 123,
            through: 71,
            blocked: true,
            ..Default::default()
        };
        r.retain(72);
        r.retain(582);
        let wire = r.encode(3);
        assert_eq!(wire.len(), LIMIT);
        let (_, decoded) = Report::decode(wire).unwrap();
        assert!(decoded.blocked);
        assert_eq!(decoded.tick_us, 123);
        assert!(decoded.covers(70, false));
        assert!(!decoded.covers(71, false));
        assert!(decoded.covers(72, false));
        assert!(decoded.covers(582, false));
        r.held.fill(0);
        r.through |= FIN;
        assert!(Report::decode(r.encode(3)).is_err());
    }

    #[tokio::test]
    async fn paused_writer_hands_off_only_reserved_following_stripes() -> Result<()> {
        let s = Session::new([5; 16], false, None, path::Budget::new(None, vec![]));
        let mut pipe = outgoing(&s)?;
        let mut state = Delivery::default();
        let unused = s.reorder.available_permits() - 12;
        let _busy = s.reorder.clone().try_acquire_many_owned(unused as u32)?;
        let make = |sequence| Stripe {
            sequence,
            data: Bytes::from_static(b"abcdef"),
            retained: None,
            _storage: s.received.clone().try_acquire_many_owned(6).unwrap(),
        };
        // 0 is already being written. Its duplicate and both copies of
        // 1 are in the current batch. Only 1 and 2 can transfer ownership.
        let mut pending = vec![make(0), make(1), make(1)];
        pipe.flow.tx.try_send(make(2)).unwrap();
        let arrivals = async {
            while s.reorder.available_permits() != 0 {
                sleep(Duration::from_millis(1)).await;
            }
            pipe.flow.tx.try_send(make(3)).unwrap();
            // Allow a second snapshot even while the socket stays blocked.
            while s.count.reports.load(Relaxed) < 2 {
                sleep(Duration::from_millis(1)).await;
            }
            Ok::<_, anyhow::Error>(())
        };
        timeout(Duration::from_secs(1), async {
            let mut items = pending.drain(..);
            tokio::select! {
                status=state.paused(&s,pipe.id,&pipe.flow,&mut pipe.rx,&mut items)=>status,
                status=arrivals=>status,
            }
        })
        .await??;
        assert!(state.report.blocked);
        assert_eq!(state.report.through, 0);
        assert_eq!(state.ordered.len(), 3);
        assert_eq!(state.retained, 12);
        assert!(!state.report.covers(0, false));
        assert!(state.report.covers(1, false));
        assert!(state.report.covers(2, false));
        assert!(!state.report.covers(3, false));
        assert!(!state.report.covers(3, true));
        drop(state);
        assert_eq!(s.reorder.available_permits(), 12);
        assert_eq!(s.received.available_permits(), 96 << 20);
        s.stop.cancel();
        Ok(())
    }

    async fn connected_paths(
        count: u64,
    ) -> Result<(net::Listener, Arc<Session>, Vec<quinn::Connection>)> {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
        let dialer = net::Dialer::new(&cert.cert.pem(), net::Traffic::Stream)?;
        let listener = net::server(
            "127.0.0.1:0".parse()?,
            &credentials::Identity {
                cert: cert.cert.pem(),
                key: cert.signing_key.serialize_pem(),
                token: String::new(),
            },
        )?;
        let addr = listener.endpoint.local_addr()?;
        let uplink = net::Uplink::default();
        let s = Session::new([4; 16], false, None, path::Budget::new(None, vec![]));
        let mut peers = Vec::new();
        for route in 1..=count {
            let (client, peer) =
                tokio::try_join!(dialer.dial(addr, "localhost", &uplink), async {
                    Ok(listener.endpoint.accept().await.context("closed")?.await?)
                })?;
            s.attach(Path::new(
                web_transport_quinn::Session::raw(client),
                0,
                "test".into(),
                route,
                false,
                0,
            ))?;
            peers.push(peer);
        }
        Ok((listener, s, peers))
    }

    #[tokio::test]
    async fn read_reset_waits_for_delivery_and_still_returns_the_error() -> Result<()> {
        use std::io::ErrorKind;
        struct Reset;
        impl AsyncRead for Reset {
            fn poll_read(
                self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
                _: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Err(ErrorKind::ConnectionReset.into()))
            }
        }
        let (_listener, s, peers) = connected_paths(1).await?;
        let pipe = outgoing(&s)?;
        let reader = AsyncReadExt::chain(&b"last bytes"[..], Reset);
        let send = sender::send(&s, pipe.id, &pipe.flow, reader, false);
        tokio::pin!(send);
        let receive = async {
            let mut stream = peers[0].accept_uni().await?;
            Ok::<_, anyhow::Error>(stream.read_to_end(2048).await?)
        };
        let data = tokio::select! {
            res = &mut send => bail!("reset overtook the last write: {res:?}"),
            res = timeout(Duration::from_secs(3), receive) => res??,
        };
        assert_eq!(&data[repair::HEADER..], b"last bytes");
        assert!(futures_util::poll!(&mut send).is_pending());
        pipe.flow.feedback.send_replace(Report {
            tick_us: 1,
            through: 1,
            ..Report::default()
        });
        let err = timeout(Duration::from_secs(3), send).await?.unwrap_err();
        assert_eq!(
            err.downcast::<std::io::Error>()?.kind(),
            ErrorKind::ConnectionReset
        );
        s.stop.cancel();
        Ok(())
    }

    #[tokio::test]
    async fn wire_ack_frees_the_path_but_only_cross_path_delivery_frees_memory() -> Result<()> {
        let (_listener, s, peers) = connected_paths(2).await?;
        let pipe = outgoing(&s)?;
        let capacity = pipe.flow.own.available_permits();
        let (mut app, reader) = tokio::io::duplex(4096);
        let probe = async {
            app.write_all(&[42; 1024]).await?;
            let (mut data, other) = tokio::select! {
                first=peers[0].accept_uni()=>(first?,&peers[1]),
                second=peers[1].accept_uni()=>(second?,&peers[0]),
            };
            let chunk = data.read_to_end(2048).await?;
            assert_eq!(&chunk[repair::HEADER..], &[42; 1024]);
            while s.paths.0.read().iter().any(|p| p.flight.load(Relaxed) > 0) {
                sleep(Duration::from_millis(1)).await;
            }
            assert_eq!(pipe.flow.own.available_permits(), capacity - 1024);
            pipe.flow.feedback.send_replace(Report {
                tick_us: 99,
                blocked: true,
                ..Report::default()
            });
            while s.unblocked.available_permits() == MAX_FLOWS {
                sleep(Duration::from_millis(1)).await;
            }
            assert_eq!(pipe.flow.own.available_permits(), capacity - 1024);
            let mut tx = other.open_uni().await?;
            tx.write_chunk(batch([(
                pipe.id,
                Report {
                    tick_us: 100,
                    through: 1,
                    ..Report::default()
                },
            )]))
            .await?;
            tx.finish()?;
            while pipe.flow.own.available_permits() != capacity {
                sleep(Duration::from_millis(1)).await;
            }
            assert_eq!(s.unblocked.available_permits(), MAX_FLOWS);
            app.write_all(&[43; 1024]).await?;
            while pipe.flow.own.available_permits() == capacity {
                sleep(Duration::from_millis(1)).await;
            }
            pipe.flow.feedback.send_replace(Report {
                tick_us: 101,
                through: 1,
                blocked: true,
                ..Report::default()
            });
            while s.unblocked.available_permits() == MAX_FLOWS {
                sleep(Duration::from_millis(1)).await;
            }
            Ok::<_, anyhow::Error>(())
        };
        timeout(Duration::from_secs(3),async{
            tokio::select!{
                res=sender::send(&s,pipe.id,&pipe.flow,reader,false)=>bail!("sender ended early: {res:?}"),
                res=probe=>res
            }
        }).await??;
        // The sender was dropped while blocked, without another report.
        assert_eq!(s.unblocked.available_permits(), MAX_FLOWS);
        assert_eq!(pipe.flow.own.available_permits(), capacity);
        s.stop.cancel();
        Ok(())
    }
}
