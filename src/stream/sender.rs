//! A flow owns delivery, repair and memory credit. A QUIC writer only
//! submits data. Completion of a particular transport write proves neither
//! remote storage nor delivery to the application socket.
use super::*;
use feedback::Report;
use std::time::Instant;

struct Record {
    data: Bytes,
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
        self.cancel.cancel();
    }
}

struct Write<'a> {
    end: u64,
    sequence: u64,
    flight: Flight<'a>,
    data: Bytes,
    replacement: bool,
    cancel: CancellationToken,
}

impl Record {
    fn write<'a>(&self, sequence: u64, flight: Flight<'a>, replacement: bool) -> Write<'a> {
        Write {
            end: self.end,
            sequence,
            flight,
            data: self.data.clone(),
            replacement,
            cancel: self.cancel.clone(),
        }
    }

    fn copy<'a>(
        &mut self,
        s: &'a Session,
        sequence: u64,
        path: Arc<Path>,
        release: Option<Instant>,
    ) -> Write<'a> {
        let mut flight = Flight::extra(path, self.data.len(), &s.capacity);
        flight.release = release;
        self.copies.push(flight.path.clone());
        self.write(sequence, flight, true)
    }

    fn alternate(&self, s: &Session) -> Option<Arc<Path>> {
        let mut exclude = Vec::with_capacity(1 + self.copies.len());
        exclude.push(self.path.as_ref());
        exclude.extend(self.copies.iter().map(Arc::as_ref));
        s.paths
            .choose(self.data.len(), self.data.len() <= 2048, &exclude)
    }

    // Different entrances can still share the first or last link.
    // Spatial redundancy must not consume the temporal recovery budget.
    // Space the remaining attempts over the original RTT. Charge attempts to
    // this record so later writes cannot replenish an older record's budget.
    fn tail_probe(&self, s: &Session, e: path::Estimate, age: Duration) -> Option<Arc<Path>> {
        let n = self.data.len();
        if n > 384
            || s.budget.limited
            || self.tail_probes >= 2
            || age < self.round * (1 + u32::from(self.tail_probes)) / 4
            || age >= self.round
        {
            return None;
        }
        if (!s.game && e.protection_loss(n, false) < 0.025)
            || e.standing_queue(self.path.conn.min_rtt())
        {
            return None;
        }
        self.alternate(s).or_else(|| s.paths.choose(n, true, &[]))
    }
}

impl Write<'_> {
    async fn run(self, s: &Session, id: u64, paused: &watch::Sender<u64>) -> (u64, Result<()>) {
        let r = tokio::select! {
            biased;
            _=self.cancel.cancelled()=>Ok(()),
            res=self.put(s,id,paused)=>res,
        };
        (self.sequence, r)
    }

    async fn put(&self, s: &Session, id: u64, paused: &watch::Sender<u64>) -> Result<()> {
        if let Some(at) = self.flight.release
            && at > Instant::now()
        {
            tokio::time::sleep_until(at.into()).await;
        }
        let p = &self.flight.path;
        let n = self.data.len();
        s.budget.acquire(p.group, n).await;
        let mut tx = p.conn.open_uni().await?;
        let health = *p.estimate.read();
        let eligible = !self.replacement && !s.game && !s.budget.limited && n >= repair::MIN;
        let kind = if eligible
            && health.can_protect_stream(
                n,
                p.flight.load(Relaxed).saturating_sub(n as u64),
                p.conn.min_rtt(),
            ) {
            wire::TAIL_REPAIR
        } else if eligible
            && health.loss < 0.15
            && n >= 8 * usize::from(net::MAX_PROBE)
            && s.streams.lock().len() == 1
            && s.paths
                .0
                .read()
                .iter()
                .filter(|q| !q.standby)
                .nth(1)
                .is_some()
            && p.protection.spend(n as u64)
        {
            wire::PATH_REPAIR
        } else {
            wire::CHUNK
        };
        let priority = if n <= 2048 {
            10
        } else if self.replacement {
            5
        } else {
            -i32::try_from(tx.id().index()).unwrap_or(i32::MAX)
        };
        tx.set_priority(priority)?;
        let mut h = BytesMut::with_capacity(repair::prefix(kind));
        h.put_u8(kind);
        h.put_u64(id);
        h.put_u64(self.sequence);
        h.put_u32(n as u32);
        if kind == wire::PATH_REPAIR {
            let prior = p
                .protection
                .previous(tx.id().index(), h[1..].try_into().unwrap());
            h.extend_from_slice(&prior);
        }
        tx.write_all_chunks(&mut [h.freeze(), self.data.clone()])
            .await?;
        p.data.fetch_add(n as u64, Relaxed);
        if self.replacement {
            s.count.rescued.fetch_add(n as u64, Relaxed);
        }
        if kind != wire::CHUNK {
            let layout = repair::Layout::decode(kind, n)?;
            let protect = if kind == wire::TAIL_REPAIR {
                // Only protect a still-outstanding tail when the source pauses.
                let end = self.end;
                let mut idle = paused.subscribe();
                tokio::select! {
                    tail=idle.wait_for(|&through|through>=end)=>tail.is_ok_and(|through|*through-end<512*1024),
                    _=sleep(health.rtt.min(Duration::from_millis(120)))=>false,
                }
            } else {
                true
            };
            // Short rows and the tail use both checks. For a larger
            // stripe, add the second only when the recent loss rate
            // predicts at least a quarter-packet of missing data.
            let double = kind == wire::TAIL_REPAIR
                || health.loss * n as f64 >= 0.25 * f64::from(net::MAX_PROBE)
                || n < 2 * repair::MIN;
            if protect
                && let Ok(credit) = s
                    .bulk
                    .clone()
                    .try_acquire_many_owned(layout.cost(double) as u32)
            {
                let mut pieces = [layout.parity(&self.data, double)];
                match tx.write_all_chunks(&mut pieces).await {
                    Ok(()) => {}
                    Err(quinn::WriteError::Stopped(code)) if code == repair::COMPLETE.into() => {}
                    Err(e) => return Err(e.into()),
                }
                p.repairs
                    .fetch_add((credit.num_permits() - pieces[0].len()) as u64, Relaxed);
            }
        }
        tx.finish()?;
        // This releases path admission only. The record stays in the
        // flow ledger until a receiver snapshot confirms storage.
        if let Some(code) = tx.stopped().await? {
            ensure!(code == repair::COMPLETE.into(), "peer stopped data");
        }
        Ok(())
    }
}

// The cumulative cursor is advanced by writes to the destination. Selective
// ranges can only release whole records that the receiver reserved. A FIN
// at the same sequence as the cursor still needs explicit half-close proof.
#[derive(Default)]
struct Ledger {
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
    fn apply(&mut self, report: &Report, sent: u64, finished: bool) -> Result<()> {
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
        let mut held = 0;
        self.records.retain(|&seq, r| {
            if !report.covers(seq, r.data.is_empty()) {
                return true;
            }
            if seq > cursor {
                held += r.data.len() as u64;
            }
            self.accepted += r.data.len() as u64;
            // One complete record earns service on exactly one route.
            // A raced copy cannot be attributed to either path.
            if r.copies.is_empty() && !r.data.is_empty() {
                r.path.received(report.tick_us, r.data.len());
            }
            false
        });
        // Selective receipts are consumed above. Repeated snapshots
        // cannot charge the same bytes to this or a different path.
        if held > 0
            && !self.blocked
            && !report.blocked
            && let Some(first) = self.records.get(&cursor)
            && first.copies.is_empty()
            // Waiting for one RTT is normal when paths have unequal delay.
            // Demand evidence that the head has missed a delivery round.
            && first.issued.elapsed() >= first.round + first.round / 4
        {
            first
                .path
                .protection
                .observe(held, first.path.window.load(Relaxed));
        }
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
        data: Bytes,
        credit: OwnedSemaphorePermit,
    ) -> Vec<Write<'a>> {
        let n = data.len();
        let issued = flight.release.unwrap_or_else(Instant::now);
        self.sent_bytes += n as u64;
        let mut record = Record {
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
        let mut writes = vec![record.write(sequence, flight, false)];
        if n > 0 && parallel(s, n) {
            let first = record.path.clone();
            let health = *first.estimate.read();
            let routes = if n > 384 {
                2
            } else if s.game {
                4
            } else {
                3
            };
            if n <= 384
                && (s.game || health.protection_loss(n, false) >= 0.025)
                && !health.standing_queue(first.conn.min_rtt())
            {
                writes.push(record.copy(
                    s,
                    sequence,
                    first.clone(),
                    Some(issued + Duration::from_millis(2)),
                ));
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
                writes.push(record.copy(s, sequence, other, None));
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
            let e = *first.estimate.read();
            // Recovery belongs to the flight that created the gap. A
            // stalled path cannot defer repair by inflating its own RTT.
            let rtt = r.round;
            let n = r.data.len();
            let urgent = n <= 2048;
            let lost = r.retry || first.conn.close_reason().is_some() || e.no_feedback(2);
            if isolated_tail
                && !lost
                && let Some(path) = r.tail_probe(s, e, age)
            {
                r.tail_probes += 1;
                s.count.tail_probes.fetch_add(1, Relaxed);
                writes.push(r.copy(s, sequence, path, None));
                continue;
            }
            if !r.copies.is_empty()
                && !r.retry
                && r.copies
                    .iter()
                    .any(|p| p.conn.close_reason().is_none() && !p.estimate.read().silent())
            {
                continue;
            }
            let gap = !s.game
                && !s.budget.limited
                && sequence < self.held_to
                && sequence.saturating_sub(self.through) < 4
                && age >= rtt
                && self
                    .gap_since
                    .is_some_and(|at| now.duration_since(at) >= rtt / 2);
            let tail = !urgent
                && !s.game
                && !s.budget.limited
                && age >= rtt
                && paused
                    .checked_sub(r.end)
                    .is_some_and(|left| left < 512 * 1024);
            let isolated = urgent && age >= rtt + rtt / 4 + Duration::from_millis(4);
            if !(lost || gap || tail || isolated) {
                continue;
            }
            let Some(alt) = r.alternate(s) else { continue };
            let other = *alt.estimate.read();
            if !lost
                && !urgent
                && (alt.standby
                    || alt.route == first.route
                    || other.silent()
                    || !alt.repair_room(n, other, gap)
                    || !gap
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
            if gap && !lost && !urgent && !tail && !first.spend_gap_credit(n) {
                continue;
            }
            if gap {
                s.count.gap_repairs.fetch_add(n as u64, Relaxed);
            }
            r.retry = false;
            writes.push(r.copy(s, sequence, alt, None));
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
) -> Result<OwnedSemaphorePermit> {
    if buffer.is_empty() {
        buffer.reserve(limit);
        reader.take(limit as u64).read_buf(buffer).await?;
    }
    flow.credit(s, buffer.len()).await
}

pub(super) async fn send<R: AsyncRead + Unpin>(
    s: &Session,
    id: u64,
    flow: &Flow,
    mut reader: R,
) -> Result<()> {
    let mut reports = flow.feedback.subscribe();
    let chunk = s
        .budget
        .chunk()
        .min(if s.game { GAME_BLOCK } else { BLOCK });
    let mut sent = 0;
    let paused = watch::channel(0u64).0;
    let mut ledger = Ledger::default();
    let mut blocked_slot = None;
    let mut tick = tokio::time::interval(Duration::from_millis(12));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut idle = None;
    let mut pending = FuturesUnordered::new();
    let mut buffer = BytesMut::with_capacity(chunk);
    let mut finished = false;
    // Decouple the application receive window from startup and receipt
    // bursts. Staged bytes are already charged to this session but do not
    // occupy a path, start its timeout or compete in the QUIC send queue.
    let mut ready = VecDeque::<(Bytes, OwnedSemaphorePermit)>::new();
    while !finished || !ready.is_empty() || !ledger.records.is_empty() {
        let capacity = s.capacity.notified();
        let dispatch = !ledger.blocked
            && ledger.records.len() < MAX_STRIPES
            && sent - ledger.through < MAX_STRIPES as u64;
        let finishing = finished && ready.len() <= 16;
        if dispatch
            && let Some((data, permit)) = ready.front_mut()
            && let Some(flight) = s.paths.assign(data.len(), finishing, &s.capacity)
        {
            let size = flight.len();
            let (data, credit) = if size == data.len() {
                ready.pop_front().unwrap()
            } else {
                (data.split_to(size), permit.split(size).unwrap())
            };
            let sequence = sent;
            sent += u64::from(size != 0);
            if size == 0 {
                paused.send_replace(ledger.sent_bytes);
                idle = None;
            } else if !s.game && !s.budget.limited {
                idle = Some(tokio::time::Instant::now() + Duration::from_millis(14));
            }
            for write in ledger.insert(s, sequence, flight, data, credit) {
                pending.push(write.run(s, id, &paused));
            }
            continue;
        }
        // Staged data has no sequence or peer-side reorder slot yet.
        // Keep half the borrowing pool free for other active transfers.
        let constrained = !s.game && s.unblocked.available_permits() < MAX_FLOWS;
        let prefetch = !s.game
            && !constrained
            && !s.budget.limited
            && ready.len() < 32
            && s.bulk.available_permits() >= bulk_limit(false) / 2;
        // Once a peer has stopped reading, make new transfers earn their
        // borrowing window with peer receipts. The first block is
        // always available even when the shared pool has no space.
        let room = !constrained
            || ledger.sent_bytes - ledger.accepted < 2 * BLOCK as u64 + ledger.accepted / 2;
        let can_read =
            !ledger.blocked && !finished && room && ((dispatch && ready.is_empty()) || prefetch);
        // A header coalesced with a large write must reach the target in
        // the first flight. The rest can immediately use full-size stripes.
        let limit = if sent == 0 { chunk.min(1024) } else { chunk };
        tokio::select! {
            biased;
            status=reports.changed()=> {
                status?;
                ledger.apply(&reports.borrow_and_update(),sent,finished)?;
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
            _ = capacity, if dispatch && !ready.is_empty() => {}
            credit = read_chunk(s, flow, &mut reader, &mut buffer, limit), if can_read => {
                finished = buffer.is_empty();
                ready.push_back((buffer.split().freeze(), credit?));
            }
            _ = async { tokio::time::sleep_until(idle.unwrap()).await }, if idle.is_some() && can_read && ready.is_empty() => {
                paused.send_replace(ledger.sent_bytes);
                idle = None;
            }
        }
    }
    Ok(())
}
