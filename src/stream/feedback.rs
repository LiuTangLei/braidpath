//! Each report supersedes all older reports, on every path. The receiver
//! owns a bounded window of stripe numbers. A single bit represents a
//! complete record held in reserved memory, irrespective of its length.
use super::*;

const WORDS: usize = MAX_STRIPES / 64;
const PREFIX: usize = 24;
const LIMIT: usize = PREFIX + WORDS * 8;

#[derive(Clone, Debug, Default)]
pub(super) struct Report {
    pub tick_us: u64,
    pub through: u64,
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
        data.put_u64(self.tick_us);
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
        let tick_us = data.get_u64();
        let through = data.get_u64();
        ensure!(
            id != 0 && tick_us != 0 && (through & !FIN) < FIN - MAX_STRIPES as u64,
            "invalid progress"
        );
        let mut held = [0; WORDS];
        ensure!(through & FIN == 0 || data.is_empty(), "held data after FIN");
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

pub(super) async fn receive(s: &Session, mut rx: RecvStream) -> Result<()> {
    let mut bytes = Bytes::from(timeout(IO_TIMEOUT, rx.read_to_end(MTU - 1)).await??);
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

async fn emit(path: &Path, data: Bytes, confirm: bool) -> Result<()> {
    let mut tx = path.conn.open_uni().await?;
    tx.set_priority(100)?;
    tx.write_chunk(data).await?;
    tx.finish()?;
    if confirm {
        ensure!(tx.stopped().await?.is_none(), "progress refused");
    }
    Ok(())
}

async fn publish(s: &Session, data: Bytes, closing: bool) -> Result<()> {
    let path = s
        .paths
        .choose(data.len(), true, &[])
        .context("no return path")?;
    s.count.feedback_batches.fetch_add(1, Relaxed);
    let Some(other) = s.paths.choose(data.len(), true, &[&path]) else {
        return emit(&path, data, false).await;
    };
    if closing {
        let (a, b) = tokio::join!(emit(&path, data.clone(), false), emit(&other, data, false));
        return a.or(b);
    }
    // Control messages do not wait behind one another. Only a missed
    // transport acknowledgement warrants an extra copy on another path.
    let deadline = path.conn.rtt() * 2 + net::ACK_DELAY;
    if !matches!(
        timeout(deadline, emit(&path, data.clone(), true)).await,
        Ok(Ok(()))
    ) {
        emit(&other, data, false).await?;
    }
    Ok(())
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
        p.latest.insert(id, report);
        p.updates += count;
        if wake {
            self.ready.notify_one();
        }
        if p.updates >= MAX_STRIPES / 8 || p.latest.len() >= GROUP {
            self.full.notify_one();
        }
    }

    async fn collect(&self, s: &Session) -> Pending {
        self.ready.notified().await;
        let interval = s
            .paths
            .0
            .read()
            .iter()
            .filter(|p| !p.standby)
            .map(|p| p.estimate.read().rtt)
            .min()
            .unwrap_or(net::INITIAL_RTT)
            / 4;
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
                let data = batch(group.inspect(|(_, r)| r.count(s)));
                sends.push(timeout(IO_TIMEOUT, publish(s, data, false)));
            }
        }
    }
}

impl Report {
    fn count(&self, s: &Session) {
        s.count.reports.fetch_add(1, Relaxed);
        if self.held.iter().any(|&w| w != 0) {
            s.count.reported_gaps.fetch_add(1, Relaxed);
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
    let mut ordered = BTreeMap::<u64, Stripe>::new();
    let mut next = 0;
    let mut report = Report::default();
    let mut ready = Vec::new();
    let mut retained_bytes = 0;
    while rx.recv_many(&mut ready, 32).await > 0 {
        let count = ready.len();
        for mut stripe in ready.drain(..) {
            let start = stripe.sequence;
            if start < next {
                continue;
            }
            if let Some(old) = ordered.get(&start) {
                ensure!(old.data == stripe.data, "conflicting stripe");
                continue;
            }
            if start > next && !stripe.data.is_empty() && ordered.len() < SELECTIVE {
                stripe.retained = session
                    .reorder
                    .clone()
                    .try_acquire_many_owned(stripe.data.len() as u32)
                    .ok();
                if stripe.retained.is_some() {
                    retained_bytes += stripe.data.len() as u64;
                }
            }
            ordered.insert(start, stripe);
            ensure!(ordered.len() <= MAX_STRIPES, "receive window exhausted");
            while let Some(stripe) = ordered.remove(&next) {
                if stripe.data.is_empty() {
                    ensure!(ordered.is_empty(), "data after FIN");
                    writer.shutdown().await?;
                    rx.close();
                    // A half-closed application may continue to send for
                    // hours. Release any already queued duplicates now.
                    while rx.recv().await.is_some() {}
                    next |= FIN;
                    break;
                }
                writer.write_all(&stripe.data).await?;
                if stripe.retained.is_some() {
                    retained_bytes -= stripe.data.len() as u64;
                }
                next += 1;
            }
            if next & FIN != 0 {
                break;
            }
        }
        flow.consumed.store(next, Relaxed);
        session
            .count
            .peak_reorder
            .fetch_max(retained_bytes, Relaxed);
        // One monotonic receiver clock for every flow. Preserve strict
        // ordering even when its resolution is coarser than a burst.
        report.tick_us = (session.started.elapsed().as_micros() as u64).max(report.tick_us + 1);
        report.through = next;
        report.held.fill(0);
        for (&seq, stripe) in &ordered {
            if stripe.retained.is_some() {
                report.retain(seq);
            }
        }
        if next & FIN != 0 {
            session.progress.remove(id);
            report.count(session);
            timeout(IO_TIMEOUT, publish(session, batch([(id, report)]), true)).await??;
            return Ok(());
        }
        session.progress.update(id, report.clone(), count);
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
    #[tokio::test]
    async fn wire_ack_frees_the_path_but_only_cross_path_delivery_frees_memory() -> Result<()> {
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
        for route in 1..=2 {
            let (client, peer) =
                tokio::try_join!(dialer.dial(addr, "localhost", &uplink), async {
                    Ok(listener.endpoint.accept().await.context("closed")?.await?)
                })?;
            s.attach(Path::new(client, 0, "test".into(), route, false))?;
            peers.push(peer);
        }
        let pipe = outgoing(&s)?;
        let capacity = s.bytes.available_permits();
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
            assert_eq!(s.bytes.available_permits(), capacity - 1024);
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
            while s.bytes.available_permits() != capacity {
                sleep(Duration::from_millis(1)).await;
            }
            Ok::<_, anyhow::Error>(())
        };
        timeout(Duration::from_secs(3),async{
            tokio::select!{
                res=sender::send(&s,pipe.id,pipe.flow.feedback.subscribe(),reader)=>bail!("sender ended early: {res:?}"),
                res=probe=>res
            }
        }).await??;
        s.stop.cancel();
        Ok(())
    }
}
