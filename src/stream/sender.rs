//! A flow owns delivery, repair and memory credit. A QUIC writer only
//! submits data. Completion of a particular transport write proves neither
//! remote storage nor delivery to the application socket.
use super::*;
use feedback::Report;
use futures_util::FutureExt;
use std::time::Instant;

const COPY_DELAY: Duration = Duration::from_millis(2);

// Leave prefix space for the first Caddy stripe. A path
// may split that read into several stripes. Later slices have no headroom and
// keep separate header and payload views, without moving any payload bytes.
#[derive(Clone)]
struct Payload {
    bytes: Bytes,
    prefix: usize,
}

impl std::ops::Deref for Payload {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.bytes[self.prefix..]
    }
}

fn header(mut dst: impl BufMut, kind: u8, id: u64, sequence: u64, len: usize) {
    dst.put_u8(kind);
    dst.put_u64(id);
    dst.put_u64(sequence);
    dst.put_u32(len as u32);
}

impl Payload {
    fn new(mut data: BytesMut, prefix: usize, id: u64, sequence: u64) -> Self {
        let len = data.len() - prefix;
        if prefix != 0 {
            header(&mut data[..prefix], wire::CHUNK, id, sequence, len);
        }
        Self {
            bytes: data.freeze(),
            prefix,
        }
    }

    fn parts(&self, id: u64, sequence: u64, caddy: bool, parity: bool) -> [Bytes; 2] {
        if caddy && self.prefix != 0 {
            return [Bytes::new(), self.bytes.clone()];
        }
        let kind = if parity { wire::PROTECTED } else { wire::CHUNK };
        let mut h = BytesMut::with_capacity(repair::HEADER);
        header(&mut h, kind, id, sequence, self.len());
        [h.freeze(), self.bytes.slice(self.prefix..)]
    }
}

struct Record {
    ordered: bool,
    data: Payload,
    end: u64,
    _credit: OwnedSemaphorePermit,
    path: Arc<Path>,
    copies: Vec<Arc<Path>>,
    cancel: CancellationToken,
    issued: Instant,
    round: Duration,
    retry: bool,
    tail_probes: u8,
}

impl Drop for Record {
    fn drop(&mut self) {
        for path in std::iter::once(&self.path).chain(&self.copies) {
            if let Link::Caddy(channel) = &path.conn {
                channel.reserved.fetch_sub(self.data.len() as u64, Relaxed);
            }
        }
        if self.ordered
            && let Link::Caddy(c) = &self.path.conn
        {
            c.ordered_pending.fetch_sub(self.data.len() as u64, Relaxed);
        }
        self.cancel.cancel();
    }
}

struct Write<'a> {
    ordered: bool,
    end: u64,
    sequence: u64,
    flight: Flight<'a>,
    data: Payload,
    copy_priority: Option<i32>,
    cancel: CancellationToken,
}

impl Record {
    fn write<'a>(
        &self,
        sequence: u64,
        flight: Flight<'a>,
        copy_priority: Option<i32>,
    ) -> Write<'a> {
        // A raced copy cannot earn service on either channel. Keep
        // its reservation independent of the delivery-rate counters.
        if let Link::Caddy(channel) = &flight.path.conn {
            channel.reserved.fetch_add(self.data.len() as u64, Relaxed);
        }
        Write {
            ordered: self.ordered,
            end: self.end,
            sequence,
            flight,
            data: self.data.clone(),
            copy_priority,
            cancel: self.cancel.clone(),
        }
    }

    fn copy<'a>(
        &mut self,
        s: &'a Session,
        sequence: u64,
        through: u64,
        path: Arc<Path>,
        release: Option<Instant>,
    ) -> Write<'a> {
        let mut flight = Flight::extra(path, self.data.len(), &s.capacity);
        flight.release = release;
        self.copies.push(flight.path.clone());
        // Quinn round-robins equal priorities. A whole missing flight
        // must not finish almost simultaneously while the receiver
        // waits for the first stripe. Rank relative to this flow's
        // delivery cursor so long transfers retain the same priority.
        let ahead = sequence
            .saturating_sub(through)
            .min((MAX_STRIPES - 1) as u64);
        self.write(sequence, flight, Some(MAX_STRIPES as i32 - ahead as i32))
    }

    fn alternate(&self, s: &Session) -> Option<Arc<Path>> {
        let mut exclude = Vec::with_capacity(1 + self.copies.len());
        exclude.push(self.path.as_ref());
        exclude.extend(self.copies.iter().map(Arc::as_ref));
        s.paths.choose(
            self.data.len(),
            self.data.len() <= INTERACTIVE_MAX,
            &exclude,
        )
    }

    // Different entrances can still share the first or last link.
    // Spatial redundancy must not consume the temporal recovery budget.
    // Space the remaining attempts over the original RTT. Charge attempts to
    // this record so later writes cannot replenish an older record's budget.
    fn tail_probe(&self, s: &Session, e: path::Estimate, age: Duration) -> Option<Arc<Path>> {
        let n = self.data.len();
        if n > SMALL
            || s.budget.limited
            || self.tail_probes >= 2
            || age < self.round * (1 + u32::from(self.tail_probes)) / 4
            || age >= self.round
        {
            return None;
        }
        if (!s.game && e.protection_loss(n) < 0.025) || e.standing_queue(self.path.conn.min_rtt()) {
            return None;
        }
        self.alternate(s).or_else(|| s.paths.choose(n, true, &[]))
    }
}

impl Write<'_> {
    // Space short records across the session by 1 ms, or 20 ms on long
    // paths carrying bulk data. Each uses QUIC congestion credit. The write
    // and all of its delivery and memory accounting remain in place.
    fn send_copy(&self, s: &Session, id: u64, rtt: Duration) {
        let path = &self.flight.path;
        let size = COPY_HEADER + self.data.len();
        if self.copy_priority.is_some() || path.queue_packets == 0 || s.game || s.budget.limited {
            return;
        }
        let long = rtt > path::SHORT_RTT;
        // An urgent write often chose the idle socket while its sibling
        // is filling the same access queue.
        let companion = s.paths.busy_companion(path);
        if long && companion.is_none() && path.flight.load(Relaxed) < BLOCK as u64 {
            return;
        }
        let gap = if long { 20_000 } else { 1000 };
        let now = s.started.elapsed().as_micros() as u64;
        let next = s.next_copy_us.load(Relaxed);
        if now < next
            || s.next_copy_us
                .compare_exchange(next, now + gap, Relaxed, Relaxed)
                .is_err()
        {
            return;
        }
        let mut packet = BytesMut::with_capacity(size);
        packet.put_u8(COPY);
        packet.put_u64(id);
        packet.put_u64(self.sequence);
        packet.extend_from_slice(&self.data);
        let data = packet.freeze();
        let try_copy = |conn: &Link, data: Bytes| match conn {
            Link::Direct(conn) => {
                // Try once under the send lock. Never evict another
                // datagram or wait behind it to send an optional copy.
                let _ = conn.send_datagram_wait(data).now_or_never();
            }
            Link::Caddy(channel) => {
                let _ = channel.packet(data);
            }
        };
        if let Some(other) = companion {
            try_copy(&path.conn, data.clone());
            if long && matches!(path.conn, Link::Caddy(_)) {
                // Both sockets share the last hop. Space the second
                // datagram through a brief overflow without delaying
                // the reliable stripe or allocating another stream.
                let cancel = self.cancel.clone();
                tokio::spawn(async move {
                    sleep((rtt / 3).min(Duration::from_millis(50))).await;
                    if !cancel.is_cancelled() {
                        try_copy(&other.conn, data);
                    }
                });
            } else {
                try_copy(&other.conn, data);
            }
        } else {
            try_copy(&path.conn, data);
        }
    }

    async fn run(self, s: &Session, id: u64, paused: &watch::Sender<u64>) -> (u64, Result<()>) {
        let mut submitted = None;
        let r = tokio::select! {
            biased;
            _=self.cancel.cancelled()=> {
                // Dropping a finished stream leaves Quinn retransmitting it.
                // Once the record leaves the ledger, a silent path need not
                // replay its old flight ahead of new data on reconnection.
                if let Some(mut tx) = submitted
                    && !self.ordered && !s.game && !s.budget.limited
                    && self.data.len() > INTERACTIVE_MAX
                    && self.flight.path.repair_estimate().silent()
                    && tx.reset(repair::WITHDRAWN).is_ok()
                {
                    s.count.withdrawn.fetch_add(1, Relaxed);
                }
                Ok(())
            },
            res=self.put(s,id,paused,&mut submitted)=>res,
        };
        (self.sequence, r)
    }

    async fn put(
        &self,
        s: &Session,
        id: u64,
        paused: &watch::Sender<u64>,
        submitted: &mut Option<web_transport_quinn::SendStream>,
    ) -> Result<()> {
        if let Some(at) = self.flight.release
            && at > Instant::now()
        {
            tokio::time::sleep_until(at.into()).await;
        }
        let p = &self.flight.path;
        let n = self.data.len();
        s.budget.acquire(p.group, n).await;
        let priority = if n <= INTERACTIVE_MAX {
            Some(INTERACTIVE_PRIORITY)
        } else {
            self.copy_priority
        };
        let health = *p.estimate.read();
        if (1..=SMALL).contains(&n) {
            self.send_copy(s, id, health.rtt);
        }
        let parity = matches!(p.conn, Link::Direct(_))
            && self.copy_priority.is_none()
            && n >= repair::MIN
            && !s.game
            && !s.budget.limited
            && health.can_protect_stream(
                n,
                p.flight.load(Relaxed).saturating_sub(n as u64),
                || p.conn.min_rtt(),
            );
        let tx = match &p.conn {
            Link::Caddy(channel) => {
                let [head, body] = self.data.parts(id, self.sequence, true, false);
                use crate::StreamKind;
                let kind = if self.ordered {
                    StreamKind::OrderedUni
                } else if self.flight.short_record {
                    StreamKind::ShortUni
                } else {
                    StreamKind::Uni
                };
                channel.send(kind, head, body).await?;
                None
            }
            Link::Direct(conn)
                if p.queue_packets != 0
                    && health.rtt <= net::ACK_DELAY
                    && !parity
                    && self.copy_priority.is_none()
                    && n >= 8192 =>
            {
                // A busy QUIC driver can hold its connection lock while
                // building a packet train. Let the next path make progress.
                let parts = self.data.parts(id, self.sequence, false, false);
                let conn = (**conn).clone();
                let path = p.clone();
                let task = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
                    let mut tx = conn.start_uni(priority, parts).await?;
                    path.data.fetch_add(n as u64, Relaxed);
                    finish(&mut tx).await
                }));
                return task.await?;
            }
            Link::Direct(conn) => {
                // Quinn wakes writers blocked on MAX_DATA newest first.
                // Queue bulk submissions on this path in arrival order so
                // a later stripe cannot repeatedly spend the next grant.
                // Release before waiting for transport acknowledgement.
                let _turn = if p.queue_packets != 0 && priority.is_none() && !self.ordered {
                    Some(p.bulk_writer.lock().await)
                } else {
                    None
                };
                Some(
                    conn.start_uni(priority, self.data.parts(id, self.sequence, false, parity))
                        .await?,
                )
            }
        };
        p.data.fetch_add(n as u64, Relaxed);
        if self.copy_priority.is_some() {
            s.count.rescued.fetch_add(n as u64, Relaxed);
        }
        let Some(tx) = tx else { return Ok(()) };
        let tx = submitted.insert(tx);
        if parity {
            // Only protect a still-outstanding tail when the source pauses.
            let end = self.end;
            let mut idle = paused.subscribe();
            let protect = tokio::select! {
                tail=idle.wait_for(|&through|through>=end)=>tail.is_ok_and(|through|*through-end<512*1024),
                _=sleep(health.rtt.min(Duration::from_millis(120)))=>false,
            };
            if protect
                && let Ok(credit) = s
                    .bulk
                    .clone()
                    .try_acquire_many_owned(repair::overhead(n) as u32)
            {
                let mut pieces = [repair::parity(&self.data)];
                match tx.write_all_chunks(&mut pieces).await {
                    Ok(()) => {}
                    Err(web_transport_quinn::WriteError::Stopped(repair::COMPLETE)) => {}
                    Err(e) => return Err(e.into()),
                }
                p.repairs
                    .fetch_add((credit.num_permits() - pieces[0].len()) as u64, Relaxed);
            }
        }
        finish(tx).await
    }
}

async fn finish(tx: &mut web_transport_quinn::SendStream) -> Result<()> {
    tx.finish()?;
    // This releases path admission only. The record stays in the
    // flow ledger until a receiver snapshot confirms storage.
    if let Some(code) = tx.stopped().await? {
        ensure!(code == repair::COMPLETE, "peer stopped data");
    }
    Ok(())
}

// The cumulative cursor is advanced by writes to the destination. Selective
// ranges can only release whole records that the receiver reserved. A FIN
// at the same sequence as the cursor still needs explicit half-close proof.
#[derive(Default)]
struct Ledger {
    ordered_udp: bool,
    records: BTreeMap<u64, Record>,
    through: u64,
    sent_bytes: u64,
    accepted: u64,
    held_to: u64,
    gap_since: Option<Instant>,
    blocked: bool,
    progress: Option<Instant>,
}
impl Ledger {
    fn apply(
        &mut self,
        report: &Report,
        sent: u64,
        finished: bool,
        started: Instant,
    ) -> Result<()> {
        let cursor = report.through & !FIN;
        ensure!(
            cursor <= sent && report.furthest() <= sent,
            "progress ahead of sender"
        );
        ensure!(!report.blocked || cursor < sent, "blocked beyond data");
        ensure!(
            report.through & FIN == 0
                || (finished
                    && cursor == sent
                    && self.records.get(&sent).is_some_and(|r| r.data.is_empty())),
            "premature FIN receipt"
        );
        // A pause at the receiving application is not a delivery gap.
        // Only a second report for the same cursor can confirm a stall.
        let mut stalled = self
            .gap_since
            .filter(|_| !report.blocked && self.through == cursor)
            .and_then(|at| {
                let path = &self.records.get(&cursor)?.path;
                if path.standby || !matches!(path.conn, Link::Caddy(_)) {
                    return None;
                }
                let base = path.conn.min_rtt();
                // Leave room for both flights inside the 128-record lead.
                (base > crate::path::SHORT_RTT
                    && at.elapsed() >= base / 4
                    && path.window.load(Relaxed) <= 32 * BLOCK as u64)
                    .then(|| path.conn.stable_id())
            });
        let received = started.elapsed().as_micros() as i64;
        self.records.retain(|&seq, r| {
            if !report.covers(seq, r.data.is_empty()) {
                return true;
            }
            self.accepted += r.data.len() as u64;
            // One complete record earns service on exactly one route.
            // A raced copy cannot be attributed to either path.
            if r.copies.is_empty() && !r.data.is_empty() {
                let bulk = r.path.queue_packets > 0 && r.data.len() >= 8192;
                if bulk
                    && let Link::Caddy(channel) = &r.path.conn
                    && r.path.conn.min_rtt() > net::ACK_DELAY
                {
                    // A faster companion can itself reorder data. Require
                    // later progress on the same connection as the gap.
                    if stalled.is_some_and(|id| seq >= cursor + 3 && id == r.path.conn.stable_id())
                    {
                        channel.record_gap();
                        stalled = None;
                    }
                    // The last record in a batch is closest to the
                    // receiver's snapshot. Ignore the trip back here.
                    let issued = r.issued.saturating_duration_since(started).as_micros() as i64;
                    channel
                        .receipt_offset_us
                        .fetch_min(report.tick_us as i64 - issued, Relaxed);
                }
                // A WebTransport UDP stripe is usually just one packet.
                // Use the same receipt clock without enabling bulk grants.
                if bulk
                    || (self.ordered_udp
                        && r.path.queue_packets == 0
                        && r.path.conn.webtransport_client())
                {
                    r.path
                        .return_offset_us
                        .fetch_min(received - report.tick_us as i64, Relaxed);
                }
                r.path.received(report.tick_us, r.data.len());
            }
            false
        });
        if cursor != self.through || report.blocked || self.blocked {
            self.gap_since = None;
            self.progress = Some(Instant::now());
        }
        self.blocked = report.blocked;
        self.through = cursor;
        self.held_to = report.furthest();
        if !self.blocked && self.held_to > cursor {
            self.gap_since.get_or_insert_with(Instant::now);
        }
        Ok(())
    }

    fn insert<'a>(
        &mut self,
        s: &'a Session,
        sequence: u64,
        flight: Flight<'a>,
        data: Payload,
        credit: OwnedSemaphorePermit,
    ) -> Vec<Write<'a>> {
        let n = data.len();
        let issued = flight.release.unwrap_or_else(Instant::now);
        self.sent_bytes += n as u64;
        // A completed stream write can still be queued in QUIC. Charge only
        // the original record, until selective receipt or cancellation.
        let ordered = self.ordered_udp && !s.game && !s.budget.limited;
        if ordered && let Link::Caddy(c) = &flight.path.conn {
            c.ordered_pending.fetch_add(n as u64, Relaxed);
        }
        let mut record = Record {
            ordered,
            round: flight
                .path
                .estimate
                .read()
                .rtt
                .max(Duration::from_millis(8)),
            end: self.sent_bytes,
            data,
            _credit: credit,
            path: flight.path.clone(),
            copies: vec![],
            cancel: CancellationToken::new(),
            issued,
            retry: false,
            tail_probes: 0,
        };
        let mut writes = vec![record.write(sequence, flight, None)];
        if n > 0 && parallel(s, n) {
            let first = record.path.clone();
            let health = *first.estimate.read();
            let routes = if n > SMALL {
                2
            } else if s.game {
                4
            } else {
                3
            };
            if n <= SMALL
                && (s.game || health.protection_loss(n) >= 0.025)
                && !health.standing_queue(first.conn.min_rtt())
            {
                writes.push(record.copy(
                    s,
                    sequence,
                    self.through,
                    first.clone(),
                    Some(issued + COPY_DELAY),
                ));
                // On an asymmetric path, the fastest direction can have
                // a slow reverse leg. Waiting a quarter of that round for
                // the first retry penalizes a sparse exchange twice.
                if s.game
                    && health.loss >= 0.035
                    && record.round >= Duration::from_millis(24)
                    && self.records.last_key_value().is_none_or(|(_, previous)| {
                        issued.saturating_duration_since(previous.issued)
                            >= Duration::from_millis(8)
                    })
                {
                    record.tail_probes = 1;
                    writes.push(record.copy(
                        s,
                        sequence,
                        self.through,
                        first.clone(),
                        Some(issued + Duration::from_millis(5)),
                    ));
                }
            }
            for index in 1..routes {
                let Some(other) = record.alternate(s) else {
                    break;
                };
                let e = *other.estimate.read();
                if index > 1
                    && (e.silent()
                        || (e.rtt > health.rtt + Duration::from_millis(20)
                            && !other.close_in_direction(&first))
                        || (!s.game
                            && (other.route == first.route
                                || record.copies.iter().any(|p| p.route == other.route))))
                {
                    break;
                }
                // Sibling QUIC connections share the same access queue.
                // Keep the first reply immediate, but avoid dropping both
                // copies in a single burst. A loss probe already does this.
                let release = (!s.game
                    && first.route == other.route
                    && matches!(first.conn, Link::Caddy(_))
                    && record.copies.is_empty())
                .then_some(issued + COPY_DELAY);
                writes.push(record.copy(s, sequence, self.through, other, release));
            }
        }
        self.records.insert(sequence, record);
        writes
    }

    // One clock for the flow. A real, receiver-reported gap takes
    // precedence over speculative recovery of the rest of the flight.
    fn repair<'a>(&mut self, s: &'a Session, paused: u64) -> Result<Vec<Write<'a>>> {
        let mut writes = Vec::new();
        let mut repaired = 0;
        let now = Instant::now();
        if self.blocked {
            ensure!(
                self.progress
                    .is_some_and(|at| now.duration_since(at) < IO_TIMEOUT),
                "receiver stopped reporting"
            );
            return Ok(writes);
        }
        // A FIN immediately following a short request is not a second
        // application write. Protect both records, otherwise the peer can
        // have the bytes but wait another transport timeout to see EOF.
        let isolated_tail = self.records.len() == 1
            || (self.records.len() == 2
                && self
                    .records
                    .last_key_value()
                    .is_some_and(|(_, r)| r.data.is_empty()));
        for (&sequence, r) in &mut self.records {
            let age = now.saturating_duration_since(r.issued);
            ensure!(
                age < IO_TIMEOUT
                    || self
                        .progress
                        .is_some_and(|at| now.duration_since(at) < IO_TIMEOUT),
                "delivery timed out"
            );
            let first = &r.path;
            let e = first.repair_estimate();
            // Recovery belongs to the flight that created the gap. A
            // stalled path cannot defer repair by inflating its own RTT.
            let rtt = r.round;
            let n = r.data.len();
            let urgent = n <= INTERACTIVE_MAX;
            let failed = r.retry || !first.conn.active();
            let lost = failed || e.silent();
            if isolated_tail
                && !lost
                && let Some(path) = r.tail_probe(s, e, age)
            {
                r.tail_probes += 1;
                s.count.tail_probes.fetch_add(1, Relaxed);
                writes.push(r.copy(s, sequence, self.through, path, None));
                continue;
            }
            if !r.copies.is_empty()
                && !r.retry
                && r.copies
                    .iter()
                    .any(|p| p.conn.active() && !p.repair_estimate().silent())
            {
                continue;
            }
            let can_probe = !s.game && !s.budget.limited;
            let reported = can_probe
                && sequence < self.held_to
                && age >= rtt
                && self
                    .gap_since
                    .is_some_and(|at| now.duration_since(at) >= rtt / 2);
            // If the entire outstanding tail is on the failed route,
            // nothing can arrive beyond the cursor to signal a gap.
            // Probe only that cursor and charge it to the path's single
            // speculative block. A reported gap can move a whole flight.
            let cursor = can_probe
                && sequence != 0
                && sequence == self.through
                && self.held_to <= self.through;
            let interrupted = (reported || cursor)
                && !lost
                && !urgent
                && !self.ordered_udp
                && age >= rtt + rtt / 2
                && e.no_feedback(1);
            let gap = reported && (interrupted || sequence.saturating_sub(self.through) < 4);
            // A single read can combine several ordered UDP records.
            // A confirmed hole at the delivery cursor can then miss the
            // small-record repair path and hold every later reply. Allow
            // one sibling copy for this block only, within the usual
            // age, feedback, and outstanding-copy checks.
            let urgent = urgent
                || (gap
                    && self.ordered_udp
                    && sequence == self.through
                    && self.held_to - sequence >= 4
                    && n <= 8 * 1024
                    && (first.conn.webtransport_client() || matches!(first.conn, Link::Caddy(_))));
            let tail = !urgent
                && !s.game
                && !s.budget.limited
                && age >= rtt
                && paused
                    .checked_sub(r.end)
                    .is_some_and(|left| left < 512 * 1024);
            let isolated = urgent && age >= rtt + rtt / 4 + Duration::from_millis(4);
            let pressure = gap || interrupted;
            if !(lost || pressure || tail || isolated) {
                continue;
            }
            let Some(alt) = r.alternate(s) else {
                continue;
            };
            // A batch of ordered packets can all be waiting for the same
            // receipt. On a shared route, probe only the delivery cursor.
            // Gaps and failed writes still get an immediate repair.
            if urgent
                && n > SMALL
                && !s.game
                && sequence > self.through
                && !lost
                && !gap
                && first.route == alt.route
            {
                continue;
            }
            let other = alt.repair_estimate();
            // A quiet period before this write can leave the last
            // path sample marked silent. Give a new bulk record its own
            // round before copying it onto the same access queue. A
            // failed write or reported gap can still recover immediately.
            if lost
                && !failed
                && !urgent
                && !gap
                && first.queue_packets > 0
                && alt.route == first.route
                && (age < rtt
                    || (alt.flight.load(Relaxed) >= BLOCK as u64
                        && (!e.no_feedback(4) || other.silent())))
            {
                continue;
            }
            if !lost
                && !urgent
                && (alt.standby
                    || alt.route == first.route
                    || other.silent()
                    || !alt.repair_room(n, other, pressure)
                    || !pressure
                        && (other.loss >= 0.025
                            || other.standing_queue(alt.conn.min_rtt())
                            || !(other.rtt + other.rtt / 4 < e.rtt
                                || e.loss >= 0.003 && other.rtt <= e.rtt)))
            {
                continue;
            }
            // Only speculative gap repair borrows against path loss.
            // Failure recovery and short exchanges must remain live even
            // when the path has stopped reporting outcomes altogether.
            let speculative = if interrupted {
                !reported
            } else {
                gap && !lost && !urgent && !tail
            };
            if speculative && !first.spend_gap_credit(n) {
                continue;
            }
            if gap {
                s.count.gap_repairs.fetch_add(n as u64, Relaxed);
            } else if interrupted {
                s.count.cursor_probes.fetch_add(n as u64, Relaxed);
            }
            r.retry = false;
            writes.push(r.copy(s, sequence, self.through, alt, None));
            repaired += n;
            if repaired >= 256 * 1024 {
                break;
            }
        }
        Ok(writes)
    }
}

// A receipt can win the select while this task is waiting for memory.
// The caller owns the buffer so cancellation retains already-read bytes.
async fn read_chunk<R: AsyncRead + Unpin>(
    s: &Session,
    flow: &Flow,
    reader: &mut R,
    buffer: &mut BytesMut,
    limit: usize,
    prefix: usize,
) -> Result<OwnedSemaphorePermit> {
    if buffer.is_empty() {
        // A short read can share its block with the next few records.
        // Leave at least half a block available for a return to bulk.
        if buffer.capacity() < prefix + limit.div_ceil(2) {
            buffer.reserve(prefix + limit);
        }
        buffer.resize(prefix, 0);
    }
    if buffer.len() == prefix {
        let room = limit.min(buffer.capacity() - prefix);
        reader.take(room as u64).read_buf(buffer).await?;
    }
    flow.credit(s, buffer.len() - prefix).await
}

pub(super) async fn send<R: AsyncRead + Unpin>(
    s: &Session,
    id: u64,
    flow: &Flow,
    mut reader: R,
    ordered_udp: bool,
) -> Result<()> {
    let framed = flow.ordered.get().is_some();
    let mut reports = flow.feedback.subscribe();
    let chunk = s
        .budget
        .chunk()
        .min(if s.game { GAME_BLOCK } else { BLOCK });
    let mut sent = 0;
    let paused = watch::channel(0u64).0;
    let mut ledger = Ledger {
        ordered_udp,
        ..Ledger::default()
    };
    let mut blocked_slot = None;
    let mut tick = tokio::time::interval(Duration::from_millis(12));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut idle = None;
    let mut pending = FuturesUnordered::new();
    let (headroom, read_ahead) = {
        let paths = s.paths.0.read();
        let gateway = paths.iter().any(|p| matches!(p.conn, Link::Caddy(_)));
        // A browser may send a range request behind an upload, then
        // receive the reply behind a download on the same TCP socket.
        // Keep the next two reads ready without staging MiBs ahead of it.
        let web_tcp = !ordered_udp && paths.iter().any(|p| p.queue_packets > 0);
        (
            if gateway { repair::HEADER } else { 0 },
            if web_tcp { 2 } else { 32 },
        )
    };
    let mut short_opening = false;
    let mut buffer = BytesMut::with_capacity(chunk + headroom);
    let mut finished = false;
    let mut read_error = None;
    // Decouple the application receive window from startup and receipt
    // bursts. Staged bytes are already charged to this session but do not
    // occupy a path, start its timeout or compete in the QUIC send queue.
    let mut ready = VecDeque::<(BytesMut, usize, OwnedSemaphorePermit)>::new();
    let mut turn = None;
    while !finished || !ready.is_empty() || !ledger.records.is_empty() || ledger.blocked {
        let capacity = s.capacity.notified();
        let dispatch = !ledger.blocked
            && ledger.records.len() < MAX_STRIPES
            && sent - ledger.through < MAX_STRIPES as u64;
        let finishing = finished && ready.len() <= 16;
        // Completing a write wakes its own socket task. Without a queued
        // turn it can reclaim every released stripe before another bulk
        // flow gets scheduled. Short writes bypass the bulk queue.
        let bytes = ready
            .front()
            .map_or(0, |(data, prefix, _)| data.len() - prefix);
        // Split only at dispatch so prefetched reads cannot extend the
        // allowance. After one block compete for the ordinary bulk turn.
        let bytes = if short_opening && ledger.sent_bytes < BLOCK as u64 {
            bytes
                .min(INTERACTIVE_MAX)
                .min(BLOCK - ledger.sent_bytes as usize)
        } else {
            bytes
        };
        let bulk = dispatch && headroom != 0 && bytes > INTERACTIVE_MAX;
        if bulk && turn.is_none() {
            turn = s.bulk_turn.try_acquire().ok();
        }
        let queued = bulk && turn.is_none();
        let assigned = (dispatch && !queued && !ready.is_empty()).then(|| {
            if bytes <= INTERACTIVE_MAX && ordered_udp && !s.game && !s.budget.limited {
                return s.paths.assign_small(bytes, true, &s.capacity);
            }
            s.paths
                .assign(bytes, finishing, sent - ledger.through, s.game, &s.capacity)
        });
        // Reserve a turn only for shared capacity. A per-flow reorder
        // limit or a blocked reader must let the other sockets proceed.
        let wait_capacity = matches!(assigned, Some(Err(path::Wait::Capacity)));
        let paced = match &assigned {
            Some(Err(path::Wait::Paced(at))) => Some(tokio::time::Instant::from_std(*at)),
            _ => None,
        };
        if !wait_capacity {
            turn = None;
        }
        if let Some(Ok(flight)) = assigned {
            let (data, prefix, permit) = ready.front_mut().unwrap();
            let size = flight.len();
            let prefix = std::mem::take(prefix);
            let (data, credit) = if size + prefix == data.len() {
                let (data, _, credit) = ready.pop_front().unwrap();
                (data, credit)
            } else {
                (data.split_to(prefix + size), permit.split(size).unwrap())
            };
            let sequence = sent;
            let data = Payload::new(data, prefix, id, sequence);
            sent += u64::from(size != 0);
            if size == 0 {
                paused.send_replace(ledger.sent_bytes);
                idle = None;
            } else if !s.game && !s.budget.limited {
                idle = Some(tokio::time::Instant::now() + Duration::from_millis(14));
            }
            if framed
                && size != 0
                && let Some(target) = ordered::due(sequence)
                && let Some(last) = ledger.records.get(&target)
            {
                ordered::protect(s, id, target, &last.path, &last.data, |seq| {
                    ledger.records.get(&seq).map(|record| &*record.data)
                });
            }
            for write in ledger.insert(s, sequence, flight, data, credit) {
                pending.push(write.run(s, id, &paused));
            }
            continue;
        }
        // Staged data has no sequence or peer-side reorder slot yet.
        // Keep half the borrowing pool free for other active transfers.
        let constrained = !s.game && s.unblocked.available_permits() < MAX_FLOWS;
        // An HTTP/2 origin can close after GOAWAY while the application
        // is still reading the response. Give an established download
        // room for a short tail even when its writer pauses. Dispatch
        // still waits for the receiver and all bytes need memory credit.
        let prefetch_limit = if ledger.blocked && headroom != 0 && ledger.accepted >= 1 << 20 {
            8
        } else if constrained {
            0
        } else {
            read_ahead
        };
        let prefetch = !s.game
            && !s.budget.limited
            && ready.len() < prefetch_limit
            && s.bulk.available_permits() >= bulk_limit(false) / 2;
        // Once a peer has stopped reading, make new transfers earn their
        // borrowing window with peer receipts. The first block is
        // always available even when the shared pool has no space.
        let room = if s.game {
            ledger.sent_bytes - ledger.accepted < own_limit(true) as u64 + ledger.accepted / 2
        } else {
            !constrained
                || ledger.sent_bytes - ledger.accepted < 2 * BLOCK as u64 + ledger.accepted / 2
        };
        let can_read = !finished && room && ((dispatch && ready.is_empty()) || prefetch);
        // A reused socket can deliver the next response header and body
        // in one read. Keep its prefix in the first flight too, but don't
        // split a continuous download just because the reader paused.
        let resumed = headroom != 0
            && !s.game
            && !s.budget.limited
            && idle.is_none()
            && ready.is_empty()
            // A request can beat the previous small response's receipt
            // back to the gateway. Leave its reservation intact, but do
            // not make the next header wait for a full bulk record.
            && ledger.sent_bytes - ledger.accepted <= INTERACTIVE_MAX as u64;
        let limit = if sent == 0 || resumed {
            chunk.min(1024)
        } else {
            chunk
        };
        // A scheduled upload has a staged record. Idle flushes apply only
        // when no record is staged, so these deadlines never compete.
        let wake = if can_read && ready.is_empty() {
            idle
        } else {
            paced
        };
        tokio::select! {
            biased;
            status=reports.changed()=> {
                status?;
                ledger.apply(&reports.borrow_and_update(),sent,finished,s.started)?;
                if ledger.blocked && blocked_slot.is_none() {
                    blocked_slot = Some(s.unblocked.try_acquire()?);
                } else if !ledger.blocked {
                    blocked_slot = None;
                }
            }
            Some((sequence, status)) = pending.next(), if !pending.is_empty() => {
                if status.is_err() && let Some(r)=ledger.records.get_mut(&sequence){
                    r.retry=true;
                }
            }
            _=tick.tick(), if ledger.blocked || !ledger.records.is_empty()=> {
                for write in ledger.repair(s,*paused.borrow())?{
                    pending.push(write.run(s,id,&paused));
                }
            }
            // Transport ACKs can open a much larger window while the
            // first full stripe is still waiting for its delivery receipt.
            _ = capacity, if wait_capacity => {}
            grant = s.bulk_turn.acquire(), if queued => turn = Some(grant?),
            credit = async {
                if framed {
                    ordered::read(&mut reader, &mut buffer, headroom).await?;
                    flow.credit(s, buffer.len() - headroom).await
                } else {
                    read_chunk(s, flow, &mut reader, &mut buffer, limit, headroom).await
                }
            }, if can_read => {
                match credit {
                    Ok(credit) => {
                        // A connection may open while idle and only receive its
                        // response after another download has filled the queues.
                        // The first read fits this flow's own credit, so any
                        // shared borrowing here belongs to another flow.
                        if sent == 0 && headroom != 0 && !s.game && !s.budget.limited {
                            short_opening = s.bulk.available_permits() < bulk_limit(false)
                                && s.paths.striped();
                        }
                        finished = buffer.len() == headroom;
                        ready.push_back((buffer.split(), headroom, credit));
                    }
                    // Returning here would reset the peer before it wrote
                    // the preceding bytes. Drain them without queuing a FIN.
                    Err(e) if e.is::<std::io::Error>() => {
                        finished = true;
                        read_error = Some(e);
                    }
                    Err(e) => return Err(e),
                }
            }
            _ = async { tokio::time::sleep_until(wake.unwrap()).await }, if wake.is_some() => {
                if paced.is_none() {
                    paused.send_replace(ledger.sent_bytes);
                    idle = None;
                }
            }
        }
    }
    if let Some(error) = read_error {
        return Err(error);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn only_the_sibling_copy_of_a_small_reply_waits() -> Result<()> {
        use crate::server::caddy::Ingress;

        for same_route in [false, true] {
            let s = Session::new([8; 16], false, None, path::Budget::new(None, vec![]));
            let ingress = Ingress::new("127.0.0.1:443".parse()?, |_| true, None);
            let open = |route, spare| {
                Path::new(ingress.channel.clone(), 0, "test".into(), route, spare, 256)
            };
            let first = open(0, false);
            // Feed a clean path sample so the separate startup probe is inactive.
            ingress.packet_stats(48, 0, 38_400, 32_000, 1136);
            let ready = async {
                while first.estimate.read().protection_loss(130) > 0.0 {
                    tokio::task::yield_now().await;
                }
            };
            tokio::select! {
                _ = first.measure(&s.budget.routes, &s.paths, s.started) => panic!("measurement stopped"),
                _ = ready => (),
                _ = tokio::time::sleep(Duration::from_secs(2)) => panic!("no transport samples"),
            }
            let other = open(u64::from(!same_route), same_route);
            s.paths.0.write().extend([first.clone(), other]);
            let mut ledger = Ledger::default();
            let flight = Flight::extra(first, 130, &s.capacity);
            let data = Payload::new(BytesMut::zeroed(130), 0, 1, 0);
            let credit = Arc::new(Semaphore::new(1)).try_acquire_owned()?;
            let writes = ledger.insert(&s, 0, flight, data, credit);
            assert_eq!(writes.len(), 2);
            assert_eq!(writes[0].flight.release, None);
            assert_eq!(
                writes[1].flight.release,
                same_route.then_some(ledger.records[&0].issued + COPY_DELAY)
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn ordered_load_follows_receipts_instead_of_stream_writes() -> Result<()> {
        use crate::server::caddy::Ingress;
        let s = Session::new([8; 16], false, None, path::Budget::new(None, vec![]));
        let gateway = || Ingress::new("127.0.0.1:443".parse().unwrap(), |_| true, None);
        let a = gateway();
        let b = gateway();
        let first = Path::new(a.channel.clone(), 0, "first".into(), 0, false, 256);
        let other = Path::new(b.channel.clone(), 0, "other".into(), 0, true, 256);
        s.paths.0.write().extend([first.clone(), other.clone()]);
        let chosen = || s.paths.choose(1200, true, &[]).unwrap();
        assert!(Arc::ptr_eq(&chosen(), &first));
        let now = Instant::now();
        let mut ledger = Ledger {
            ordered_udp: true,
            ..Ledger::default()
        };
        for seq in 0..2 {
            let flight = Flight::extra(first.clone(), 1200, &s.capacity);
            let data = Payload::new(BytesMut::zeroed(1200), 0, 1, seq);
            let credit = Arc::new(Semaphore::new(1)).try_acquire_owned()?;
            let writes = ledger.insert(&s, seq, flight, data, credit);
            assert!(writes[0].ordered);
        }
        assert_eq!(first.flight.load(Relaxed), 0);
        assert_eq!(a.channel.ordered_pending.load(Relaxed), 2400);
        assert!(Arc::ptr_eq(&chosen(), &other));
        drop(
            ledger
                .records
                .get_mut(&0)
                .unwrap()
                .copy(&s, 0, 0, other.clone(), None),
        );
        assert_eq!(b.channel.ordered_pending.load(Relaxed), 0);
        assert_eq!(a.channel.reserved.load(Relaxed), 2400);
        assert_eq!(b.channel.reserved.load(Relaxed), 1200);
        let mut report = Report::default();
        report.through = 1;
        ledger.apply(&report, 2, false, now)?;
        assert_eq!(a.channel.ordered_pending.load(Relaxed), 1200);
        // Neither copy earns delivery credit. Both leave the scheduler.
        assert_eq!(first.status()["accepted_bytes"], 0);
        assert_eq!(other.status()["accepted_bytes"], 0);
        assert_eq!(a.channel.reserved.load(Relaxed), 1200);
        assert_eq!(b.channel.reserved.load(Relaxed), 0);
        drop(ledger);
        assert_eq!(a.channel.reserved.load(Relaxed), 0);
        assert_eq!(a.channel.ordered_pending.load(Relaxed), 0);
        assert!(Arc::ptr_eq(&chosen(), &first));
        Ok(())
    }

    #[tokio::test]
    async fn only_a_confirmed_ordered_udp_head_can_repair_a_coalesced_record() -> Result<()> {
        use crate::server::caddy::Ingress;

        for (ordered_udp, rate, bytes, expected) in [
            (true, None, 2404, 1),
            (true, None, 8192, 1),
            (true, None, 8193, 0),
            (false, None, 2404, 0),
            (true, Some(2_000_000), 2404, 0),
        ] {
            let s = Session::new([8; 16], false, None, path::Budget::new(rate, vec![]));
            let ingress = Ingress::new("127.0.0.1:443".parse()?, |_| true, None);
            let path = || Path::new(ingress.channel.clone(), 0, "test".into(), 0, false, 256);
            let first = path();
            s.paths.0.write().extend([first.clone(), path()]);
            let mut ledger = Ledger {
                ordered_udp,
                ..Ledger::default()
            };
            for seq in 0..2 {
                let flight = Flight::extra(first.clone(), bytes, &s.capacity);
                let data = Payload::new(BytesMut::zeroed(bytes), 0, 1, seq);
                let credit = Arc::new(Semaphore::new(1)).try_acquire_owned()?;
                assert_eq!(ledger.insert(&s, seq, flight, data, credit).len(), 1);
                let r = ledger.records.get_mut(&seq).unwrap();
                r.issued = Instant::now() - 2 * r.round;
            }
            // Age alone, or a small amount of reordering, is not enough.
            assert!(ledger.repair(&s, 0)?.is_empty());
            ledger.gap_since = Some(ledger.records[&0].issued);
            ledger.held_to = 3;
            assert!(ledger.repair(&s, 0)?.is_empty());
            ledger.held_to = 6;
            let writes = ledger.repair(&s, 0)?;
            assert_eq!(
                writes.len(),
                expected,
                "udp={ordered_udp} rate={rate:?} bytes={bytes}"
            );
            if let Some(write) = writes.first() {
                assert_eq!(write.sequence, 0);
                assert!(write.copy_priority.is_some());
                assert!(!Arc::ptr_eq(&first, &write.flight.path));
            }
            assert!(ledger.repair(&s, 0)?.is_empty());
        }
        Ok(())
    }

    #[tokio::test]
    async fn delayed_receipts_only_probe_the_head_on_a_shared_route() -> Result<()> {
        use crate::server::caddy::Ingress;

        for same_route in [true, false] {
            let s = Session::new([8; 16], false, None, path::Budget::new(None, vec![]));
            let ingress = Ingress::new("127.0.0.1:443".parse()?, |_| true, None);
            let open =
                |route| Path::new(ingress.channel.clone(), 0, "test".into(), route, false, 256);
            let first = open(0);
            s.paths
                .0
                .write()
                .extend([first.clone(), open(u64::from(!same_route))]);
            let mut ledger = Ledger::default();
            for seq in 0..3 {
                let flight = Flight::extra(first.clone(), 1202, &s.capacity);
                let data = Payload::new(BytesMut::zeroed(1202), 0, 1, seq);
                let credit = Arc::new(Semaphore::new(1)).try_acquire_owned()?;
                assert_eq!(ledger.insert(&s, seq, flight, data, credit).len(), 1);
                let r = ledger.records.get_mut(&seq).unwrap();
                r.issued = Instant::now() - 2 * r.round;
            }
            let probes = ledger.repair(&s, 0)?;
            assert_eq!(probes.len(), if same_route { 1 } else { 3 });
            assert_eq!(probes[0].sequence, 0);
            if same_route {
                ledger.records.get_mut(&2).unwrap().retry = true;
                let retries = ledger.repair(&s, 0)?;
                assert_eq!(retries.len(), 1);
                assert_eq!(retries[0].sequence, 2);
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn missing_file_flight_precedes_new_bulk_in_delivery_order() -> Result<()> {
        let s = Session::new([8; 16], false, None, path::Budget::new(None, vec![]));
        let ingress = crate::server::caddy::Ingress::new("127.0.0.1:443".parse()?, |_| true, None);
        let open = |route| Path::new(ingress.channel.clone(), 0, "test".into(), route, false, 256);
        let first = open(0);
        s.paths.0.write().extend([first.clone(), open(1)]);
        let mut ledger = Ledger {
            through: 1 << 40,
            ..Ledger::default()
        };
        for seq in ledger.through..ledger.through + 4 {
            let flight = Flight::extra(first.clone(), BLOCK, &s.capacity);
            let data = Payload::new(BytesMut::zeroed(BLOCK), 0, 1, seq);
            let credit = Arc::new(Semaphore::new(1)).try_acquire_owned()?;
            let writes = ledger.insert(&s, seq, flight, data, credit);
            assert!(writes[0].copy_priority.is_none());
            ledger.records.get_mut(&seq).unwrap().retry = true;
        }
        let repairs = ledger.repair(&s, 0)?;
        assert_eq!(repairs.len(), 4);
        let mut previous = INTERACTIVE_PRIORITY;
        for repair in repairs {
            let priority = repair.copy_priority.unwrap();
            assert!((1..previous).contains(&priority));
            previous = priority;
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_silent_flight_can_switch_only_to_an_independent_route() -> Result<()> {
        use crate::server::caddy::Ingress;

        for (same_route, resumed, reported, credit, expected) in [
            (true, false, true, false, 0),
            (false, true, true, false, 0),
            (false, false, true, false, 1),
            (true, false, false, true, 0),
            (false, true, false, true, 0),
            (false, false, false, false, 0),
            (false, false, false, true, 1),
        ] {
            let s = Session::new([8; 16], false, None, path::Budget::new(None, vec![]));
            let ingress = Ingress::new("127.0.0.1:443".parse()?, |_| true, None);
            let open =
                |route| Path::new(ingress.channel.clone(), 0, "test".into(), route, false, 256);
            let first = open(0);
            let second = open(u64::from(!same_route));
            second.window.store(256 << 10, Relaxed);
            s.paths.0.write().extend([first.clone(), second.clone()]);
            let round = Duration::from_millis(200);
            first.estimate.write().rtt = round;
            let mut ledger = Ledger {
                through: if reported { 0 } else { 4 },
                ..Ledger::default()
            };
            if !credit {
                assert!(first.spend_gap_credit(BLOCK));
            }
            let flight = Flight::extra(first.clone(), 16 << 10, &s.capacity);
            let data = Payload::new(BytesMut::zeroed(16 << 10), 0, 1, 4);
            let credit = Arc::new(Semaphore::new(1)).try_acquire_owned()?;
            let original = ledger.insert(&s, 4, flight, data, credit);
            assert_eq!(original.len(), 1);
            let now = Instant::now();
            ledger.records.get_mut(&4).unwrap().issued = now - round * 2;
            if reported {
                ledger.held_to = 6;
                ledger.gap_since = Some(now - round);
            }
            assert!(ledger.repair(&s, 0)?.is_empty());
            first.estimate.write().pending(now - round - round / 2, 0);
            assert!(!first.repair_estimate().silent());
            if resumed {
                first.received(1, 1024);
            }
            let repairs = ledger.repair(&s, 0)?;
            assert_eq!(repairs.len(), expected);
            if let Some(repair) = repairs.first() {
                assert!(Arc::ptr_eq(&repair.flight.path, &second));
                assert!(ledger.repair(&s, 0)?.is_empty());
                if !reported {
                    assert!(!first.spend_gap_credit(BLOCK));
                    assert_eq!(s.count.gap_repairs.load(Relaxed), 0);
                    assert_eq!(s.count.cursor_probes.load(Relaxed), 16 << 10);
                }
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn stale_silence_cannot_duplicate_a_fresh_bulk_write_on_its_sibling() -> Result<()> {
        use crate::server::caddy::Ingress;

        let s = Session::new([8; 16], false, None, path::Budget::new(None, vec![]));
        let ingress = Ingress::new("127.0.0.1:443".parse()?, |_| true, None);
        let open = |spare| Path::new(ingress.channel.clone(), 0, "test".into(), 0, spare, 256);
        let first = open(false);
        s.paths.0.write().extend([first.clone(), open(true)]);
        // Keep the connection open but withhold a previous probe's reply.
        first.data.store(8192, Relaxed);
        let silent = async {
            while !first.estimate.read().silent() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::select! {
            _ = first.measure(&s.budget.routes, &s.paths, s.started) => panic!("measurement stopped"),
            _ = silent => (),
            _ = tokio::time::sleep(Duration::from_secs(2)) => panic!("missing silence sample"),
        }
        for (failed, resumed) in [(false, false), (true, false), (false, true)] {
            let mut ledger = Ledger::default();
            let flight = Flight::extra(first.clone(), 8192, &s.capacity);
            let data = Payload::new(BytesMut::zeroed(8192), 0, 1, 0);
            let credit = Arc::new(Semaphore::new(1)).try_acquire_owned()?;
            let original = ledger.insert(&s, 0, flight, data, credit);
            assert_eq!(original.len(), 1);
            if failed {
                ledger.records.get_mut(&0).unwrap().retry = true;
            } else {
                assert!(ledger.repair(&s, 0)?.is_empty());
                let r = ledger.records.get_mut(&0).unwrap();
                r.issued = Instant::now() - r.round;
            }
            if resumed {
                first.received(1, 1024);
                assert!(ledger.repair(&s, 0)?.is_empty());
                continue;
            }
            let repair = ledger.repair(&s, 0)?;
            assert_eq!(repair.len(), 1);
            assert!(repair[0].flight.path.standby);
        }
        Ok(())
    }

    #[tokio::test]
    async fn short_reads_share_storage_before_bulk_resumes() -> Result<()> {
        let s = Session::new([8; 16], false, None, path::Budget::new(None, vec![]));
        let mut pipe = outgoing(&s)?;
        pipe.notify_reset = false;
        for prefix in [0, repair::HEADER] {
            let mut buffer = BytesMut::with_capacity(BLOCK + prefix);
            let mut small = &[7; 128][..];
            let credit = read_chunk(&s, &pipe.flow, &mut small, &mut buffer, 1024, prefix).await?;
            let held = buffer.split().freeze();
            assert_eq!(credit.num_permits(), 128);
            let tail = buffer.as_ptr();
            let input = vec![42; BLOCK];
            let mut source = &input[..];
            let bulk = read_chunk(&s, &pipe.flow, &mut source, &mut buffer, BLOCK, prefix).await?;
            assert_eq!(buffer.as_ptr(), tail);
            assert_eq!(bulk.num_permits(), buffer.len() - prefix);
            let first = buffer.split().freeze();
            let rest = read_chunk(&s, &pipe.flow, &mut source, &mut buffer, BLOCK, prefix).await?;
            assert!(source.is_empty());
            assert_eq!(rest.num_permits() + bulk.num_permits(), BLOCK);
            assert_eq!([&first[prefix..], &buffer[prefix..]].concat(), input);
            assert_eq!(&held[prefix..], &[7; 128]);
        }
        Ok(())
    }

    #[tokio::test]
    async fn caddy_starts_a_new_burst_with_one_short_record() -> Result<()> {
        caddy_response_prefix(true).await
    }

    #[tokio::test]
    async fn short_reply_receipt_can_trail_the_next_response() -> Result<()> {
        caddy_response_prefix(false).await
    }

    async fn caddy_response_prefix(received: bool) -> Result<()> {
        use crate::server::caddy::{Event, Ingress};

        let s = Session::new([8; 16], false, None, path::Budget::new(None, vec![]));
        let (tx, mut rx) = mpsc::unbounded_channel();
        let ingress = Ingress::new(
            "127.0.0.1:443".parse()?,
            move |event| {
                if let Event::Stream { data, .. } = event {
                    return tx.send(data).is_ok();
                }
                true
            },
            None,
        );
        let path = Path::new(ingress.channel.clone(), 0, "test".into(), 0, false, 256);
        path.window.store(BLOCK as u64, Relaxed);
        s.paths.0.write().push(path);
        let mut pipe = outgoing(&s)?;
        pipe.notify_reset = false;
        let (mut origin, reader) = tokio::io::duplex(BLOCK);
        let check = async {
            origin.write_all(&[1; 512]).await?;
            let first = rx.recv().await.context("first response")?;
            assert_eq!(&first[repair::HEADER..], &[1; 512]);
            if received {
                pipe.flow.feedback.send_modify(|r| r.through = 1);
            }
            sleep(Duration::from_millis(35)).await;
            origin.write_all(&[2; 8192]).await?;
            let head = rx.recv().await.context("response prefix")?;
            assert_eq!(head.len(), repair::HEADER + 1024);
            assert_eq!(&head[repair::HEADER..], &[2; 1024]);
            let body = rx.recv().await.context("response body")?;
            assert_eq!(&body[repair::HEADER..], &[2; 8192 - 1024]);
            // A pause with the previous bulk record still outstanding
            // must not turn each subsequent read into a short prefix.
            sleep(Duration::from_millis(35)).await;
            origin.write_all(&[3; 8192]).await?;
            let more = rx.recv().await.context("continuous body")?;
            assert_eq!(&more[repair::HEADER..], &[3; 8192]);
            Ok(())
        };
        tokio::select! {
            biased;
            result = send(&s, pipe.id, &pipe.flow, reader, false) => bail!("sender ended: {result:?}"),
            result = timeout(Duration::from_secs(2), check) => result?,
        }
    }

    #[tokio::test]
    async fn a_waiting_webtransport_download_does_not_buffer_the_whole_response() -> Result<()> {
        use crate::server::caddy::Ingress;

        let s = Session::new([9; 16], false, None, path::Budget::new(None, vec![]));
        let ingress = Ingress::new("127.0.0.1:443".parse()?, |_| true, None);
        let p = Path::new(ingress.channel.clone(), 0, "test".into(), 0, false, 256);
        s.paths.0.write().push(p);
        let mut pipe = outgoing(&s)?;
        pipe.notify_reset = false;
        // The first 1 KiB can leave immediately. Another bulk stream
        // owns the next turn and the origin already has a full response.
        let _busy = s.bulk_turn.try_acquire()?;
        let data = vec![42; 8 * BLOCK];
        let mut reader = data.as_slice();
        {
            let sender = send(&s, pipe.id, &pipe.flow, &mut reader, false);
            tokio::pin!(sender);
            assert!(futures_util::poll!(&mut sender).is_pending());
        }
        let read = data.len() - reader.len();
        assert!((BLOCK..=1024 + 2 * BLOCK).contains(&read), "read {read}");
        assert_eq!(s.bulk.available_permits(), bulk_limit(false));
        Ok(())
    }

    #[tokio::test]
    async fn a_busy_multi_route_gateway_only_prioritizes_the_first_block() -> Result<()> {
        use crate::server::caddy::{Event, Ingress};

        let s = Session::new([9; 16], false, None, path::Budget::new(None, vec![]));
        let (mut writer, reader) = tokio::io::duplex(2 * BLOCK);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let ingress = Ingress::new(
            "127.0.0.1:443".parse()?,
            move |event| {
                if let Event::Stream { header, data, .. } = event {
                    let mut packet = header.chain(data);
                    assert_eq!(packet.get_u8(), wire::CHUNK);
                    let _id = packet.get_u64();
                    let seq = packet.get_u64();
                    let n = packet.get_u32() as usize;
                    assert_eq!(packet.remaining(), n);
                    return tx.send((seq, packet.copy_to_bytes(n))).is_ok();
                }
                true
            },
            None,
        );
        for route in 0..2 {
            let path = Path::new(ingress.channel.clone(), 0, "test".into(), route, false, 256);
            path.window.store(4 * BLOCK as u64, Relaxed);
            s.paths.0.write().push(path);
        }
        let mut pipe = outgoing(&s)?;
        pipe.notify_reset = false;
        let input: Vec<u8> = (0..2 * BLOCK).map(|i| (i % 251) as u8).collect();
        let check = async {
            // Start the competing download after the connection is
            // waiting on its first read.
            let _other = s.bulk.try_acquire_many(BLOCK as u32)?;
            writer.write_all(&input).await?;
            let mut parts = std::collections::BTreeMap::new();
            let mut size = 0;
            // A short remainder of the prefetched read can follow the
            // boundary before the next full-sized read gets dispatched.
            while size <= BLOCK + INTERACTIVE_MAX {
                let (sequence, data) = rx.recv().await.context("missing stripe")?;
                if let std::collections::btree_map::Entry::Vacant(slot) = parts.entry(sequence) {
                    size += data.len();
                    slot.insert(data);
                }
            }
            let mut offset = 0;
            for (seq, (id, part)) in parts.into_iter().enumerate() {
                assert_eq!(id, seq as u64);
                assert_eq!(&part[..], &input[offset..offset + part.len()]);
                if part.len() > INTERACTIVE_MAX {
                    assert!((BLOCK..=BLOCK + INTERACTIVE_MAX).contains(&offset));
                    return Ok(());
                }
                offset += part.len();
            }
            bail!("no bulk record after the opening")
        };
        tokio::select! {
            biased;
            result = send(&s, pipe.id, &pipe.flow, reader, false) => bail!("sender ended: {result:?}"),
            result = timeout(Duration::from_secs(2), check) => result?,
        }
    }

    #[test]
    fn frame_headroom_preserves_split_offsets_and_empty_fin() {
        let mut source = BytesMut::zeroed(repair::HEADER);
        source.extend_from_slice(b"helloworld");
        let first = source[repair::HEADER..].as_ptr();
        let second = source[repair::HEADER + 5..].as_ptr();
        let head = Payload::new(source.split_to(repair::HEADER + 5), repair::HEADER, 7, 2);
        let tail = Payload::new(source, 0, 7, 3);
        let fin = Payload::new(BytesMut::zeroed(repair::HEADER), repair::HEADER, 7, 4);
        assert_eq!(head.as_ptr(), first);
        assert_eq!(tail.as_ptr(), second);
        assert!(fin.is_empty());
        for (seq, payload, expected) in [
            (2, head, &b"hello"[..]),
            (3, tail, &b"world"[..]),
            (4, fin, &b""[..]),
        ] {
            let [a, b] = payload.parts(7, seq, true, false);
            assert_eq!(a.is_empty(), seq != 3);
            let mut wire = a.chain(b);
            assert_eq!(wire.get_u8(), wire::CHUNK);
            assert_eq!(wire.get_u64(), 7);
            assert_eq!(wire.get_u64(), seq);
            assert_eq!(wire.get_u32() as usize, expected.len());
            assert_eq!(wire.remaining(), expected.len());
            assert_eq!(wire.chunk(), expected);
            // Direct QUIC can choose FEC independently on every attempt.
            let [h, body] = payload.parts(7, seq, false, true);
            assert_eq!(h[0], wire::PROTECTED);
            assert_eq!(body.as_ref(), expected);
        }
    }
}
