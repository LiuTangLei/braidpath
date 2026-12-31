//! Schedule Caddy writes on confirmed receiver progress. These are
//! application clocks, never additional QUIC congestion credit.
use super::*;
use crate::server::caddy::Channel;

// The gateway can finish a write long before the receiver gets the data.
// Control the connection-wide MAX_DATA grant from this end of the link,
// where actual packet delivery and the propagation floor are observable.
#[derive(Default)]
pub(super) struct ReceiveWindow {
    rate: u64,
    current: u32,
    received: u64,
    busy_low: Duration,
}

impl ReceiveFeedback {
    // Compare a full round with the rolling low. Do not absorb a large
    // change during a growing queue. The opening credit can already
    // be exhausted on a newly longer path. After startup require a
    // fast flight or infrequent blocking for that larger correction.
    pub(super) fn observe_low(&mut self, low: Duration, opening_or_fast: bool) {
        let cap = if (opening_or_fast || !self.blocked)
            && (self.base + self.queue).abs_diff(low) <= net::ACK_DELAY / 2
        {
            self.raw
        } else {
            self.raw / 4
        };
        let correction = low
            .saturating_sub(self.raw + net::ACK_DELAY / 4)
            .min(cap)
            .min(self.queue);
        self.base += correction;
        self.queue -= correction;
    }

    // Quinn renews credit after reading an eighth of the grant. Include
    // time to send a renewal and to schedule its delivery.
    fn horizon(self, uploading: bool) -> f64 {
        let rtt = self.base.as_secs_f64();
        if self.base > SHORT_RTT {
            let renewal = (rtt + net::ACK_DELAY.as_secs_f64()) / 7.;
            if uploading && self.base > MEASURE_INTERVAL {
                // A renewal may wait behind an upload for an additional
                // half flight before the next full-RTT measurement.
                // If that reserve is filling the queue, drain two units
                // of slack per unit of excess delay. Keep the renewal.
                let extra = self.queue.saturating_sub(self.base / 8);
                return rtt * 1.5 + renewal - (2. * extra.as_secs_f64()).min(rtt / 2.);
            }
            return rtt + renewal + if uploading { 0.00135 } else { 0. };
        }
        // A renewal can wait behind an upload even on a sub-ms link.
        if self.base < SUB_MS_RTT && !uploading {
            return rtt + (rtt / 7. + 0.00085).max(0.00092);
        }
        let flight = |t: f64| t + (t / 7. + 0.00085).max(0.00135);
        // A corrected low can include queueing from our own grants.
        // Avoid counting that queue twice. Always cover a full renewal
        // at the minimum RTT and allow the recent low to rise.
        // MAX_DATA itself can wait behind an upload, so avoid this
        // correction while both directions are active.
        if !uploading
            && self.base > self.raw
            && self.blocked
            && self.queue > Duration::from_millis(1)
        {
            return flight(self.raw.as_secs_f64()).max(rtt + FLOOR_MARGIN.as_secs_f64());
        }
        // Keep the full renewal and at least 550 microseconds of
        // dispatch slack. A blocked short path can absorb more of
        // the excess than an ACK waiting behind an upload.
        let excess = self.queue.saturating_sub(self.base / 5);
        let trim = if self.raw > VERY_SHORT_RTT && self.raw <= net::ACK_DELAY && self.blocked {
            excess
        } else if uploading && self.raw > net::ACK_DELAY {
            excess / 4
        } else {
            Duration::ZERO
        };
        flight(rtt) - trim.min(FLOOR_MARGIN / 2).as_secs_f64()
    }
}

impl ReceiveWindow {
    // One fast interval can be a compressed burst. Limit the probe to
    // two observed flights and five opening grants, without raising the
    // rate used for subsequent renewals.
    pub(super) fn probe(&mut self, base: Duration, bytes: u64, elapsed: Duration) -> Option<u32> {
        if self.received >= u64::from(net::OPENING_WINDOW) {
            return None;
        }
        let rate = bytes as f64 / elapsed.max(MEASURE_INTERVAL).as_secs_f64();
        if rate < 1.5 * startup::MAX_RATE as f64 {
            return None;
        }
        let initial = initial_grant(base);
        let next = ((2. * rate * base.as_secs_f64()) as u32)
            .min(5 * initial)
            .min(net::RECEIVE_WINDOW);
        if next <= initial.max(self.current) {
            return None;
        }
        self.current = next;
        Some(next)
    }

    pub(super) fn opening(&self) -> bool {
        self.received < 4 * u64::from(net::OPENING_WINDOW)
    }

    pub(super) fn open(&mut self, base: Duration, striped: bool) -> u32 {
        if !striped || base <= SHORT_RTT {
            return initial_grant(base);
        }
        // A newly joined path gets a share of an existing download
        // immediately. Start with one flight at the wire-clock ceiling.
        // Remember it so a busy first measurement can grow the grant.
        self.current = (base.as_secs_f64() * startup::MAX_RATE as f64) as u32;
        self.current = self
            .current
            .clamp(net::HANDSHAKE_WINDOW, net::RECEIVE_WINDOW);
        self.current
    }

    pub(super) fn sample(
        &mut self,
        mut feedback: ReceiveFeedback,
        bytes: u64,
        seconds: f64,
        uploading: bool,
    ) -> Option<u32> {
        let rate = (bytes as f64 / seconds) as u64;
        let narrow = rate <= startup::MAX_RATE;
        // The wire clock normally handles low rates. On a long route,
        // two full records and a standing queue can identify a saturated
        // alternate even while multipath suppresses the wire clock.
        if narrow
            && (feedback.base <= MEASURE_INTERVAL
                || bytes < 2 * wire::BLOCK as u64
                || (feedback.queue <= feedback.base / 7 && !feedback.blocked))
        {
            return None;
        }
        // A handshake can precede a route change. Remember the first
        // full-rate flight before MAX_DATA starts limiting delivery.
        // This estimate may only fall and can never add more than 25%.
        if feedback.base > MEASURE_INTERVAL && !uploading {
            let rtt = feedback.base + feedback.queue;
            if self.rate == 0 && !feedback.blocked && !narrow {
                self.busy_low = rtt;
            }
            self.busy_low = self.busy_low.min(rtt).min(feedback.raw + feedback.raw / 4);
            feedback.base = feedback.base.max(self.busy_low);
            feedback.queue = rtt - feedback.base;
        }
        let ReceiveFeedback {
            base,
            queue,
            blocked,
            ..
        } = feedback;
        // Credit can arrive late behind an upload or when the path
        // gets longer. Age the peak slowly until the RTT sample catches up.
        let short = base <= SHORT_RTT;
        let moving = short && blocked && queue > base / 4 + FLOOR_MARGIN;
        let long = base > MEASURE_INTERVAL;
        let decay = if uploading || moving {
            128
        } else if long && queue > base / 4 {
            // When a whole busy flight takes half an RTT extra, the
            // old rate can keep the queue full for many more flights.
            if narrow && queue > base / 2 && !self.opening() {
                // A deep queue and a fall to wire-clock speeds after a
                // sustained transfer invalidate the old peak in one round.
                1
            } else if blocked && queue > base / 2 {
                2
            } else {
                8
            }
        } else if base <= VERY_SHORT_RTT {
            32
        } else {
            64
        };
        // A delayed credit renewal can suppress its own rate sample.
        // Hold the peak during a bounded duplex queue instead of feeding
        // that transient slowdown back into successively smaller grants.
        let held = uploading
            && base >= Duration::from_millis(2)
            && blocked
            && queue <= base / 4 + 2 * FLOOR_MARGIN;
        // If neither the sender nor the network is backlogged, we
        // only measured application demand. Keep the last busy rate.
        let spare = short && self.current != 0 && !blocked && queue <= FLOOR_MARGIN;
        let previous_rate = self.rate;
        if held || spare {
            self.rate = self.rate.max(rate);
        } else {
            self.rate = rate.max(self.rate - self.rate / decay);
        }
        // A longer path may start with less than one flight of credit.
        // Measure how much actual delivery filled the last grant.
        let clear = blocked && queue < FLOOR_MARGIN;
        let initial = initial_grant(base);
        let flight = rate as f64 * base.as_secs_f64();
        let filled =
            self.current != 0 && queue < base / 40 && flight >= f64::from(self.current) * 0.75;
        // A post-congestion refill may start above the small cold grant.
        let reopening = long
            && filled
            && self.current <= initial.max(net::OPENING_WINDOW)
            && queue < net::ACK_DELAY / 4;
        let mut opening_probe = 0;
        if narrow && !uploading && blocked {
            // The gateway also paces narrow routes. A full opening
            // probe on each renewal fills their queue repeatedly.
            if queue <= net::ACK_DELAY / 2 {
                opening_probe = rate + rate / 16;
            }
        } else if long
            && !uploading
            && !self.opening()
            && self.current != 0
            && queue < (base / 40).min(net::ACK_DELAY / 2)
            && rate * 8 >= self.rate * 7
            && flight >= f64::from(self.current) * 0.6
        {
            // A larger renewal can eliminate DATA_BLOCKED for a flight.
            // Do not undo it on the next busy, low-delay sample. Only
            // actual delivery enters the peak used by future renewals.
            opening_probe = if blocked && filled {
                rate + rate / 2
            } else {
                rate + rate / 4
            };
        } else if base > SHORT_RTT
            && !uploading
            && blocked
            && queue < base / 20
            && (reopening || self.received < u64::from(net::RECEIVE_WINDOW))
        {
            // Multi-tick measurements span an entire flight. The next
            // one must confirm any increase before it enters the peak.
            if !long {
                self.rate = self.rate.max(rate + rate / 4);
            }
            let early = self.received < 8 * u64::from(initial);
            opening_probe =
                if (self.current == 0 && (long || clear)) || (filled && early) || reopening {
                    rate + rate / 2
                } else {
                    rate + rate / 4
                };
        } else if !uploading
            && blocked
            && queue <= net::ACK_DELAY.min(base / 6)
            && (long || (base > SHORT_RTT && (1..initial).contains(&self.current)))
        {
            // A renewal delayed by a single ACK interval can suppress
            // its own next sample. Below one measurement interval, only
            // help a grant still smaller than the normal opening window.
            // Never feed the extra renewal into the peak.
            opening_probe = rate + rate / 8;
        } else if self.current != 0 && base >= SUB_MS_RTT && clear {
            self.rate = self.rate.max(rate + rate / 8);
        }
        // Repeated full probes after the upload stops can keep
        // queueing a fraction of the same flight. Reduce the next
        // probe when delay is visible and deliveries have levelled off.
        if long
            && !narrow
            && !uploading
            && !self.opening()
            && queue >= net::ACK_DELAY / 4
            && rate <= previous_rate + previous_rate / 32
        {
            opening_probe = opening_probe.min(rate + rate / 32);
        }
        let horizon = feedback.horizon(uploading);
        let mut next = (self.rate.max(opening_probe) as f64 * horizon) as u32;
        // A busy gateway can drain a grant between two samples.
        // Keep up to two measured flights within the opening budget
        // until a standing queue calls for the normal renewal again.
        let renew = if short {
            // Several records can finish between wakeups. Allow room
            // for the next MAX_DATA while the first flight drains, but
            // don't increase credit to cover a competing upload.
            base > net::ACK_DELAY && !uploading && queue < base / 2
        } else {
            !long && queue < base / 4
        };
        if renew && !narrow && self.received >= u64::from(net::OPENING_WINDOW) {
            let recent = self.rate as f64 * base.as_secs_f64();
            let budget = if short {
                initial
            } else if !self.opening() && queue < base / 8 {
                // Cover both the flight being consumed and the next
                // renewal, even when a fast receiver wakes in batches.
                3 * net::OPENING_WINDOW
            } else {
                net::OPENING_WINDOW
            };
            next = next.max(((2. * recent) as u32).min(budget));
        } else if base > VERY_SHORT_RTT
            && base <= net::ACK_DELAY
            && blocked
            && !narrow
            && !self.opening()
            && queue <= base / 6
            && self.current != 0
            && flight >= f64::from(self.current) * 0.6
        {
            // When another transfer leaves, MAX_DATA can limit a busy
            // sender for every round between samples. Cover one more
            // flight at the current rate, never at an old peak.
            next = next.max(((2. * flight) as u32).min(initial));
        }
        // Withdrawing a full flight at once can leave the peer blocked
        // until the next sample. Retire at most one renewal at a time on
        // a busy medium path, unless the queue is already deep.
        if !short
            && !long
            && !narrow
            && !self.opening()
            && queue < base / 2
            && self.current > net::OPENING_WINDOW
        {
            next = next.max(self.current * 7 / 8);
        }
        // On a very short path a rate drop can inflate even the recent
        // low RTT. Multiplying it by the old peak would grant the queue
        // more space. Allow growth from current delivery plus one eighth.
        if short
            && feedback.raw <= VERY_SHORT_RTT
            && self.current != 0
            && base > feedback.raw + FLOOR_MARGIN
            && rate < self.rate * 3 / 4
            && next > self.current
        {
            let probe = ((rate + rate / 8) as f64 * horizon) as u32;
            next = next.min(self.current.max(probe));
        }
        // A single record can span several LAN round trips. A reader
        // consuming chunks can renew credit inside the record. An
        // upload can delay that renewal, so leave room for a full
        // record and half of the next one during duplex transfers.
        let fast = feedback.raw <= VERY_SHORT_RTT && short;
        let minimum = if fast && !uploading {
            // A low-delay link can drain multiple records before its
            // next renewal. Move the minimum by the amount of data
            // corresponding to the measured spare time or excess delay.
            // Frequent DATA_BLOCKED reports need less dispatch slack.
            let cap = (3 * wire::BLOCK) as u32;
            let target = if blocked {
                FLOOR_MARGIN
            } else {
                4 * FLOOR_MARGIN
            };
            let start = if self.current == 0 && !blocked && queue <= target {
                cap
            } else {
                self.current.min(cap)
            };
            let delta = self.rate as f64 * (target.as_secs_f64() - queue.as_secs_f64());
            let floor = ((f64::from(start) + delta) as u32).clamp(PACED_BLOCK as u32, cap);
            // A fast reader can drain a whole record between MAX_DATA
            // updates. Cover one more record beyond the last busy flight
            // while the queue is small. Never extend the three-record cap.
            const RECORD_RATE: u64 =
                wire::BLOCK as u64 * 1_000_000 / net::ACK_DELAY.as_micros() as u64;
            if self.current != 0
                && bytes >= 8 * wire::BLOCK as u64
                && rate >= RECORD_RATE
                && queue <= 4 * FLOOR_MARGIN
            {
                let busy = (rate as f64 * (base + queue).as_secs_f64()) as u32;
                floor.max(busy.saturating_add(wire::BLOCK as u32).min(cap))
            } else {
                floor
            }
        } else if fast {
            (wire::BLOCK + wire::BLOCK / 2) as u32
        } else {
            2 * wire::BLOCK as u32
        };
        let next = next.clamp(minimum, net::RECEIVE_WINDOW);
        // The first sample can contain mostly idle time or slow start.
        // Allow immediate growth but wait for full flights before shrinking.
        self.received += bytes;
        // A queue can form before the first DATA_BLOCKED. Require at
        // least as much previous delivery as the current sample before
        // inferring pressure from the delay of an unblocked download.
        let sustained = self.received >= 2 * bytes;
        // A sudden RTT step during slow start can look like a narrow,
        // loaded route. Check the whole shift, including the part already
        // absorbed into the floor. Cutting a small opening grant at this
        // point can leave too few bytes to measure the next increase.
        let opening_step = narrow
            && !uploading
            && self.current <= initial
            && base + queue > feedback.raw + feedback.raw / 4;
        let queued = (base > SHORT_RTT
            && queue > base / 7
            && !opening_step
            && (blocked || (!uploading && sustained)))
            || (fast
                && (!uploading || sustained)
                && (moving || queue > base / 2 + FLOOR_MARGIN)
                && self.received >= 2 * u64::from(net::HANDSHAKE_WINDOW));
        if self.opening() && next < initial && (self.current == 0 || next < self.current) && !queued
        {
            return None;
        }
        // The next measurement may include time spent waiting for the
        // previous grant. Let the first clean flights confirm the probe.
        if long
            && next < self.current
            && self.received < 8 * u64::from(initial)
            && base + queue < feedback.raw + net::ACK_DELAY / 2
        {
            return None;
        }
        if self.current.abs_diff(next) < self.current / 64 {
            return None;
        }
        self.current = next;
        Some(next)
    }
}

// A small congestion window can take seconds to recover after a loss.
// Use the companion when even a short record takes a full ACK interval
// to serialize. Reserve its writes against the same route budget.
const SHORT_BLOCK: usize = wire::BLOCK / 8;
pub(super) const PAIR_MAX_RATE: u64 =
    SHORT_BLOCK as u64 * 1_000_000 / net::ACK_DELAY.as_micros() as u64;
pub(super) const PACED_BLOCK: usize = wire::BLOCK / 4;

// Amortize the stream header and FIN when the larger record still
// fits in one ACK interval. Use the same size for receipt timing.
pub(super) fn record_size(clock: u64) -> usize {
    if clock >= 2 * PAIR_MAX_RATE {
        PACED_BLOCK
    } else {
        SHORT_BLOCK
    }
}

pub(super) fn record_time(clock: u64, rate: u64) -> Duration {
    let (size, service) = if (1..=startup::MAX_RATE).contains(&clock) {
        (record_size(clock), if rate == 0 { clock } else { rate })
    } else {
        (wire::BLOCK, rate.max(startup::MAX_RATE))
    };
    Duration::from_micros(size as u64 * 1_000_000 / service)
}

// A low one-way reading alone can be caused by a new clock offset
// sample. Require both a prompt receipt and little round-trip queue.
fn early_receipt(path: &Path, lag: Option<Duration>, record: Duration) -> bool {
    let Some(delay) = lag.filter(|d| *d < record / 2) else {
        return false;
    };
    if path.estimate.read().queue < net::ACK_DELAY.as_secs_f64() {
        return true;
    }
    // The smoothed queue can lag behind a cleared return leg. Require a
    // faster delivery and a fresh matched round trip before probing up.
    delay < record / 3 && path.recent_clear_reply()
}

fn pair_pace(rate: u64, uploading: bool) -> u64 {
    rate * if uploading { 85 } else { 92 } / 100
}

#[derive(Default)]
struct PairDelivery {
    sample: Option<(Instant, u64)>,
    lag: Option<Duration>,
}
impl PairDelivery {
    fn observe(
        &mut self,
        now: Instant,
        total: u64,
        lag: Option<Duration>,
        pending: bool,
        rate: u64,
        uploading: bool,
    ) -> u64 {
        let (start, first) = *self.sample.get_or_insert((now, total));
        if let Some(lag) = lag {
            self.lag = Some(self.lag.map_or(lag, |low| low.min(lag)));
        }
        let elapsed = now.duration_since(start);
        if elapsed < Duration::from_millis(240) {
            return rate;
        }
        self.sample = Some((now, total));
        let bytes = total.saturating_sub(first);
        let Some(low) = self.lag.take() else {
            return rate;
        };
        if !pending || bytes < 2 * PACED_BLOCK as u64 {
            return rate;
        }
        let pace = pair_pace(rate, uploading);
        let observed = (bytes as f64 / elapsed.as_secs_f64()) as u64;
        // The whole record must arrive before it can earn a receipt.
        let record = Duration::from_secs_f64(PACED_BLOCK as f64 / pace.max(1) as f64);
        // An upload can push a whole receipt into the next interval.
        // Allow one such record when testing for a shortfall. Only
        // actual deliveries can justify an increase.
        let (short, clear) = if uploading {
            let expected = (pace as f64 * elapsed.as_secs_f64()) as u64;
            (
                bytes.saturating_add(PACED_BLOCK as u64) < expected * 90 / 100,
                net::ACK_DELAY,
            )
        } else {
            (observed < pace * 99 / 100, Duration::from_millis(3))
        };
        if low > record + net::ACK_DELAY && short {
            rate * 98 / 100
        } else if low <= record + clear && observed >= pace * 92 / 100 {
            rate + rate / 60
        } else {
            rate
        }
    }
}

pub(super) fn shared([primary, other]: [&Path; 2]) -> Option<(&Path, u64)> {
    let Link::Caddy(channel) = &primary.conn else {
        return None;
    };
    let rate = paired_rate(primary, channel);
    if !(1..PAIR_MAX_RATE).contains(&rate)
        || primary.conn.min_rtt() <= net::ACK_DELAY
        || other.conn.min_rtt() <= net::ACK_DELAY
    {
        return None;
    }
    Some((primary, pair_pace(rate, channel.uploading())))
}

fn paired_rate(primary: &Path, channel: &Channel) -> u64 {
    let recent = channel.pair_rate.load(Relaxed);
    if recent == 0 {
        primary.startup.rate()
    } else {
        recent
    }
}

#[derive(Default)]
pub(super) struct Downlink {
    pair: PairDelivery,
    duplex: Duplex,
    last_upload: Option<Instant>,
    wire: Option<(Instant, u64)>,
}
impl Downlink {
    pub(super) fn update(
        &mut self,
        path: &Path,
        paths: &Paths,
        channel: &Channel,
        now: Instant,
        rate: u64,
        uploading: bool,
    ) {
        let base = path.conn.min_rtt();
        let lag = path.receipt_delay(now, channel.receipt_offset_us.swap(i64::MAX, Relaxed));
        let (duplex, solo) = self.rates(now, base, lag, rate, uploading, path);
        // At high rates quic-go already paces a full flight. Metering
        // partial upload-delayed receipts here would apply a second cut.
        // The first receipts on the primary can also be late during
        // startup. Require a train or receiver sample before pacing
        // them. A standby has no independent startup train.
        let duplex = if base > SHORT_RTT
            && uploading
            && (self.duplex.peak > startup::MAX_RATE
                || (!path.standby && self.wire.is_none() && path.startup.rate() == 0))
        {
            0
        } else {
            duplex
        };
        channel.solo_rate.store(solo, Relaxed);
        path.pace.store(duplex, Relaxed);
        if path.standby || base <= net::ACK_DELAY {
            return;
        }
        let mut hint = paired_rate(path, channel);
        if hint >= PAIR_MAX_RATE {
            return;
        }
        let members = paths.0.read();
        let Some([_, other]) = companions(&members) else {
            return;
        };
        if hint == 0 && !channel.slow_return.load(Relaxed) {
            if path.accepted.load(Relaxed) >= 4 * wire::BLOCK as u64
                && let Some((_, recent)) = self.wire
            {
                hint = recent.max(rate);
            } else if rate > 0
                && base > MEASURE_INTERVAL
                && lag.is_some_and(|d| d > base)
                && path.estimate.read().queue > base.as_secs_f64() / 8.
                && let Some(peer) = path.peer_rate.recent(now).filter(|&n| n != 0)
            {
                // Coalesced packets can invalidate the opening train. Require
                // both records and UDP feedback before pacing a queued route.
                // Each connection's rate covers only its own records.
                let second = other.service.load(Relaxed);
                if second != 0 {
                    hint = rate.max(peer).saturating_add(second);
                }
            }
        }
        // After a handoff the primary sees only part of the download.
        // Never turn that partial measurement into a route-wide cap.
        if !(1..PAIR_MAX_RATE).contains(&hint) {
            return;
        }
        let accepted = path
            .accepted
            .load(Relaxed)
            .saturating_add(other.accepted.load(Relaxed));
        let pending = path.flight.load(Relaxed) != 0;
        let mut rate = self
            .pair
            .observe(now, accepted, lag, pending, hint, uploading);
        if rate > hint {
            let record = Duration::from_secs_f64(PACED_BLOCK as f64 / hint as f64);
            // A busy upload can keep RTT high after the downlink clears.
            // Require both a fast receipt and a fresh forward probe.
            let drained = base > MEASURE_INTERVAL
                && lag.is_some_and(|d| d < record / 3)
                && path
                    .forward_delay(now)
                    .is_some_and(|d| d <= net::ACK_DELAY / 4);
            if drained || (!uploading && early_receipt(path, lag, record)) {
                rate = hint + hint / 2;
            }
        }
        if rate >= PAIR_MAX_RATE {
            // The primary is about to carry the whole route again.
            self.wire = Some((now, rate));
        }
        channel.pair_rate.store(rate, Relaxed);
    }

    // An upload can keep a previous download's duplex limit alive
    // indefinitely between segments. Retain it while waiting for
    // receipts or pacing a narrow link with a measured wire clock.
    fn idle_download(&mut self, base: Duration, pending: u64) {
        if base > MEASURE_INTERVAL
            && pending == 0
            && self.wire.is_none()
            && self.duplex.peak > startup::MAX_RATE
        {
            self.duplex = Duplex::default();
        }
    }

    fn rates(
        &mut self,
        now: Instant,
        base: Duration,
        lag: Option<Duration>,
        rate: u64,
        uploading: bool,
        path: &Path,
    ) -> (u64, u64) {
        // An unused standby must first grow its transport window.
        // Its first receipts include waiting for the opening flight.
        if base <= net::ACK_DELAY
            || (base <= SHORT_RTT && rate > startup::MAX_RATE)
            || (path.standby && path.accepted.load(Relaxed) < OPENING_BYTES)
        {
            return (0, 0);
        }
        // The receipts belong to writes scheduled under the previous
        // clock. Charge serialization once, before judging queue delay.
        let clock = path.sending_rate(uploading);
        let queue = lag.map(|d| d.saturating_sub(record_time(clock, rate)));
        if uploading && rate == 0 && lag.is_none() {
            self.idle_download(base, path.flight.load(Relaxed));
        }
        if uploading {
            self.last_upload = Some(now);
        }
        let duplex = self.duplex.observe(now, base, queue, rate, uploading);
        let report = path.peer_rate.recent(now);
        let peer = report.unwrap_or_default();
        // A startup measurement expires after its opening bytes.
        // On a solo transfer let the full-flight pacer follow changes
        // in capacity. Keep the hint for a simultaneous upload.
        let trained = if base > MEASURE_INTERVAL && !uploading {
            path.cold_pace()
        } else {
            path.startup.rate()
        };
        // On a long solo transfer the old wire estimate can pace its own
        // measurements after the bottleneck clears. Require a prompt
        // receipt and growth in both delivered bytes and peer UDP rate.
        let solo_download = base > MEASURE_INTERVAL && trained == 0 && !uploading;
        let faster = self.wire.is_some_and(|(_, service)| {
            service >= PAIR_MAX_RATE
                && rate.min(peer) >= service * 11 / 10
                && lag.is_some_and(|d| d <= record_time(clock, service))
        });
        if self
            .wire
            .is_some_and(|(at, _)| now.duration_since(at) > SERVICE_IDLE)
            || (peer == 0 && rate > startup::MAX_RATE)
            || (solo_download && (report == Some(0) || faster))
        {
            self.wire = None;
        }
        // An incomplete first flight can look slow even on a fast link.
        // Seed the first UDP sample with the train or actual delivery.
        // Neither imposes a floor on subsequent receiver measurements.
        // On a long path a receipt can spend several rounds behind
        // QUIC slow start. With no train, require delay on a recent
        // outbound probe even during concurrent uploads. A smoothed
        // round trip can retain the old queue or include a slow return.
        let late = (1..=startup::MAX_RATE).contains(&rate)
            && lag.is_some_and(|d| d > Duration::from_millis(28))
            && (base <= SHORT_RTT
                || path.forward_delay(now).is_some_and(|d| {
                    // A route step during slow start delays the probe
                    // and the receipt together. Allow several opening
                    // grants before classifying this as narrow.
                    let grants = if !uploading && d > base / 4 { 4 } else { 1 };
                    d >= 2 * net::ACK_DELAY
                        && path.accepted.load(Relaxed) >= grants * u64::from(initial_grant(base))
                }));
        if peer != 0 && (self.wire.is_some() || trained != 0 || late) {
            let opening = if trained == 0 { rate } else { trained };
            let prior = self.wire.map_or(peer.max(opening), |(_, r)| r);
            // The first two grants can be limited by the peer's slow
            // start. Reduce the weight of a low sample only while a
            // recent forward probe still rules out a standing queue.
            let weight = if uploading
                && base > MEASURE_INTERVAL
                && trained != 0
                && peer < prior
                && path.accepted.load(Relaxed) < 2 * u64::from(initial_grant(base))
                && path.forward_delay(now).is_some_and(|d| d < net::ACK_DELAY)
            {
                32
            } else {
                8
            };
            let smoothed =
                (prior * (weight - 1) + peer.clamp(prior * 3 / 4, prior * 5 / 4)) / weight;
            self.wire = Some((now, smoothed));
        }
        if let Some((_, service)) = self.wire {
            // Avoid sending all unused credit as a burst when an upload ends.
            // Keep the narrow clock for three flights and, while fresh
            // peer samples still confirm it, at most one duplex interval.
            let above_pair = solo_download && service >= PAIR_MAX_RATE;
            if above_pair
                && (path.startup.rate() == 0
                    || self.last_upload.is_none_or(|at| {
                        let age = now.duration_since(at);
                        age > 3 * base && (peer == 0 || age > DUPLEX_IDLE)
                    }))
            {
                return (duplex, 0);
            }
            let record = record_time(clock, service);
            let drain = service * 83 / 100;
            let steady = service * 95 / 100;
            if let Some(delay) = lag.and_then(|d| d.checked_sub(record)) {
                if delay > 2 * net::ACK_DELAY {
                    return (drain, drain);
                }
                if delay > net::ACK_DELAY {
                    return (drain, steady);
                }
            }
            // Avoid treating a paced sender's self-imposed limit as
            // path capacity when a full record arrives much sooner.
            let solo = if !uploading && rate >= service * 9 / 10 && early_receipt(path, lag, record)
            {
                if above_pair {
                    service * 9 / 8
                } else {
                    rate + rate / 2
                }
            } else if base > MEASURE_INTERVAL
                && !uploading
                && trained == 0
                && rate >= service * 9 / 10
                && peer >= service * 9 / 10
                && lag.is_some_and(|d| d <= record)
            {
                // A changed route may never return to the handshake RTT.
                // When both delivery clocks keep up and a receipt fits in
                // one record, probe without counting the probe as service.
                service + service / 4
            } else {
                service * 104 / 100
            };
            let duplex = if uploading
                && base > MEASURE_INTERVAL
                && rate.min(peer) >= service * 9 / 10
                && lag.is_some_and(|d| d <= record + net::ACK_DELAY / 4)
                && path
                    .forward_delay(now)
                    .is_some_and(|d| d <= net::ACK_DELAY / 2)
            {
                // The first receipts may still include transport slow
                // start. Approach the initial train gradually while both
                // measurements keep up. Never add a probe to wire service.
                service + (trained.saturating_sub(service) / 3).clamp(service / 32, service / 6)
            } else {
                steady
            };
            return (duplex, solo);
        }
        // A pause can end a delivery sample well before the path is
        // idle. Retain the last busy rate until fresh receipts arrive.
        let peak = self.duplex.peak;
        // Standbys do not send startup trains. A paced return on
        // such a connection relies on its own application receipts.
        let floor = if path.standby { 0 } else { startup::MAX_RATE };
        // The client regulates high-rate downloads over a full RTT.
        // Don't turn partial application receipts into a second cap.
        // Duplex traffic still needs room for upload ACKs.
        let solo = if peak <= floor || rate > startup::MAX_RATE {
            0
        } else if rate <= floor {
            peak
        } else if let Some(extra) = queue.and_then(|d| d.checked_sub(Duration::from_millis(6))) {
            let cut = (extra.as_millis() * 4).min(125) as u64;
            rate * (1000 - cut) / 1000
        } else if queue.is_some_and(|d| d < Duration::from_millis(2)) {
            peak.max(rate * 112 / 100)
        } else {
            peak
        };
        (duplex, solo)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feedback(base: Duration, blocked_ms: Option<u64>) -> ReceiveFeedback {
        ReceiveFeedback {
            raw: base,
            base,
            queue: Duration::from_millis(blocked_ms.unwrap_or(1)),
            blocked: blocked_ms.is_some(),
        }
    }

    #[test]
    fn a_continuing_upload_only_releases_an_idle_fast_download() {
        let mut d = Downlink::default();
        let now = Instant::now();
        let base = MEASURE_INTERVAL * 2;
        let late = Some(Duration::from_millis(20));
        let rate = 2 * startup::MAX_RATE;
        let busy = d.duplex.observe(now, base, late, rate, true);
        assert!(busy > 0);
        d.idle_download(base, 1);
        d.idle_download(MEASURE_INTERVAL, 0);
        d.wire = Some((now, startup::MAX_RATE));
        d.idle_download(base, 0);
        assert_eq!(d.duplex.observe(now + base, base, None, 0, true), busy);
        d.wire = None;
        d.idle_download(base, 0);
        assert_eq!(d.duplex.observe(now + 2 * base, base, None, 0, true), 0);
        d.duplex
            .observe(now + 3 * base, base, late, startup::MAX_RATE, true);
        d.idle_download(base, 0);
        assert_eq!(d.duplex.peak, startup::MAX_RATE);
    }

    #[test]
    fn recent_delay_can_reopen_a_long_download_without_hiding_new_queues() {
        let base = Duration::from_millis(80);
        let mut grant = ReceiveWindow::default();
        let bytes = 1_000_000;
        grant.sample(feedback(base, None), bytes, 0.1, false);
        let mut next = feedback(base, Some(16));
        next.observe_low(Duration::from_millis(96), true);
        assert_eq!(next.base, Duration::from_millis(94));
        assert_eq!(next.queue, Duration::from_millis(2));
        grant.sample(next, bytes, 0.1, false);
        assert!(grant.current > bytes as u32);
        let mut high = feedback(base, Some(60));
        high.observe_low(Duration::from_millis(140), false);
        assert_eq!(high.queue, Duration::from_millis(40));
        let mut clear = feedback(base, Some(1));
        clear.observe_low(Duration::from_millis(96), true);
        assert_eq!(clear.base, Duration::from_millis(81));
        assert!(clear.queue.is_zero());
    }

    #[test]
    fn a_delay_step_cannot_lock_a_slow_start_to_its_first_grant() {
        let base = Duration::from_millis(100);
        let longer = Duration::from_millis(160);
        let mut grant = ReceiveWindow::default();
        let mut opening = feedback(base, None);
        opening.queue = longer - base;
        for _ in 0..8 {
            assert_eq!(grant.sample(opening, 176_000, 0.1, false), None);
        }
        let mut steady = opening;
        steady.observe_low(longer, false);
        assert_eq!(steady.queue, net::ACK_DELAY / 4);
        let mut busy = feedback(base, Some(60));
        busy.observe_low(longer, true);
        assert_eq!(busy.queue, net::ACK_DELAY / 4);
        assert!(grant.sample(busy, 512_000, 0.1, false).unwrap() > initial_grant(base));
        let mut growing = feedback(base, Some(72));
        growing.observe_low(longer, true);
        assert_eq!(growing.queue, Duration::from_millis(47));
    }

    #[test]
    fn a_partial_blocked_flight_cannot_shrink_the_grant_during_a_route_step() {
        let raw = Duration::from_millis(100);
        let mut grant = ReceiveWindow::default();
        // DATA_BLOCKED can arrive before the two rolling minima catch up.
        // Narrow samples before and after the new low describe the same path.
        for low_ms in [105, 120, 120, 160] {
            let mut next = feedback(raw, Some(60));
            next.observe_low(Duration::from_millis(low_ms), grant.opening());
            assert_eq!(grant.sample(next, 188_000, 0.1, false), None);
            assert_eq!(grant.current, 0);
        }
        let mut full = feedback(raw, Some(60));
        full.observe_low(Duration::from_millis(160), grant.opening());
        assert_eq!(full.queue, net::ACK_DELAY / 4);
        assert!(grant.sample(full, 490_000, 0.1, false).unwrap() > initial_grant(raw));
    }

    #[test]
    fn a_sudden_fall_to_wire_speeds_releases_the_peak_only_after_startup() {
        let base = Duration::from_millis(100);
        let mut grant = ReceiveWindow::default();
        let clear = feedback(base, None);
        let slow = feedback(base, Some(96));
        for _ in 0..4 {
            grant.sample(clear, 2_000_000, 0.1, false);
        }
        assert!(grant.rate >= 20_000_000);
        let smaller = grant.sample(slow, 150_000, 0.1, false).unwrap();
        assert_eq!(grant.rate, 1_500_000);
        assert!(smaller < initial_grant(base));
        let restored = grant.sample(clear, 2_000_000, 0.1, false).unwrap();
        assert!(restored > initial_grant(base));
    }

    #[test]
    fn stale_peak_cannot_multiply_a_rising_delay_floor() {
        let mut grant = ReceiveWindow {
            current: 160 << 10,
            received: 10 << 20,
            rate: 160_000_000,
            ..Default::default()
        };
        let path = ReceiveFeedback {
            base: Duration::from_micros(2500),
            ..feedback(Duration::from_micros(500), Some(2))
        };
        // 60 MB/s plus 1/8 of probing room, over 3.1 ms.
        let probe = grant.sample(path, 3_000_000, 0.05, false).unwrap();
        assert!(probe.abs_diff(209_250) <= 1);
        assert_eq!(grant.sample(path, 2_000_000, 0.05, false), None);
        assert_eq!(grant.current, probe);
        // Once delivery recovers, use the measured peak again.
        assert!(grant.sample(path, 7_500_000, 0.05, false).unwrap() > 450_000);
    }

    #[test]
    fn duplex_trims_only_dispatch_slack_above_one_ack_delay() {
        let short = feedback(net::ACK_DELAY, Some(6));
        assert_eq!(short.horizon(true), short.horizon(false));
        let mut path = feedback(Duration::from_millis(10), Some(2));
        let full = path.horizon(false);
        assert_eq!(path.horizon(true), full);
        path.queue += Duration::from_micros(400);
        assert!((full - path.horizon(true) - 0.0001).abs() < 1e-8);
        path.queue = path.base;
        assert!((full - path.horizon(true) - 0.0003).abs() < 1e-8);
        assert_eq!(path.horizon(false), full);
    }

    #[test]
    fn a_corrected_low_does_not_add_a_second_renewal_to_a_busy_queue() {
        let raw = Duration::from_millis(10);
        let normal = feedback(raw, Some(2));
        let mut busy = ReceiveFeedback {
            base: Duration::from_millis(14),
            ..normal
        };
        let queued = busy.horizon(false);
        assert!(queued >= normal.horizon(false));
        assert!((queued - 0.0146).abs() < 1e-8);
        busy.queue = Duration::ZERO;
        assert!(busy.horizon(false) > queued);
        assert_eq!(
            busy.horizon(false),
            ReceiveFeedback {
                queue: Duration::from_millis(2),
                ..busy
            }
            .horizon(true)
        );
        busy.queue = Duration::from_millis(2);
        busy.base = raw + Duration::from_micros(300);
        assert_eq!(busy.horizon(false), normal.horizon(false));
    }

    #[test]
    fn a_shallow_application_pause_preserves_the_busy_delivery_rate() {
        let base = Duration::from_millis(5);
        let mut grant = ReceiveWindow::default();
        let open = ReceiveFeedback {
            queue: Duration::ZERO,
            ..feedback(base, None)
        };
        let full = grant.sample(open, 15_000_000, 0.05, false).unwrap();
        for _ in 0..64 {
            grant.sample(open, 5_000_000, 0.05, false);
        }
        assert_eq!(grant.current, full);
        // A real queue must still allow the window to shrink.
        for _ in 0..64 {
            grant.sample(feedback(base, None), 5_000_000, 0.05, false);
        }
        assert!(grant.current < full / 2);
    }

    #[test]
    fn short_opening_waits_for_full_flights_before_shrinking() {
        assert_eq!(
            initial_grant(Duration::from_micros(600)),
            net::HANDSHAKE_WINDOW
        );
        let base = Duration::from_millis(1);
        let period = MEASURE_INTERVAL.as_secs_f64();
        assert_eq!(initial_grant(base), net::HANDSHAKE_WINDOW);
        assert!(initial_grant(2 * base) > net::HANDSHAKE_WINDOW);
        assert_eq!(initial_grant(3 * base), 2 * net::HANDSHAKE_WINDOW);
        assert_eq!(initial_grant(Duration::from_millis(5)), 1 << 20);
        let mut grant = ReceiveWindow::default();
        // Without evidence of a full queue, a partial first interval
        // must not shrink even the smallest opening grant.
        assert_eq!(
            grant.sample(feedback(base, None), 3_200_000, period, false),
            None
        );
        let next = grant
            .sample(feedback(base, None), 3_200_000, period, false)
            .unwrap();
        assert!(next < net::HANDSHAKE_WINDOW);

        let bytes = u64::from(net::HANDSHAKE_WINDOW);
        let busy = feedback(base, Some(2));
        let mut opening = ReceiveWindow::default();
        assert_eq!(opening.sample(busy, bytes, period, false), None);
        assert!(opening.sample(busy, bytes, period, false).unwrap() < net::HANDSHAKE_WINDOW);
        assert_eq!(
            ReceiveWindow::default().sample(busy, 2 * bytes, period, true),
            None
        );
        let longer = Duration::from_millis(10);
        assert_eq!(
            ReceiveWindow::default().sample(
                feedback(longer, Some(5)),
                2 * u64::from(initial_grant(longer)),
                period,
                false
            ),
            None
        );
    }

    #[test]
    fn a_short_duplex_grant_reserves_room_for_a_delayed_renewal() {
        let mut grant = ReceiveWindow::default();
        let base = Duration::from_millis(1);
        let busy = feedback(base, Some(3));
        assert_eq!(grant.sample(busy, 800_000, 0.05, true), None);
        let next = grant.sample(busy, 800_000, 0.05, true).unwrap();
        assert_eq!(next, 96 * 1024);
        let faster = grant.sample(busy, 4_000_000, 0.05, true).unwrap();
        assert!(faster > next);
    }

    #[test]
    fn short_download_adjusts_record_headroom_to_queue_delay() {
        let mut grant = ReceiveWindow {
            received: 8 << 20,
            ..Default::default()
        };
        let base = Duration::from_millis(1);
        let cap = 3 * wire::BLOCK as u32;
        let free = feedback(base, None);
        assert_eq!(grant.sample(free, 1_000_000, 0.05, false), Some(cap));
        let busy = feedback(base, Some(3));
        let trimmed = grant.sample(busy, 1_000_000, 0.05, false).unwrap();
        assert!(trimmed.abs_diff(cap - 48_000) <= 1);
        let renewed = grant.sample(free, 1_000_000, 0.05, false).unwrap();
        assert!(renewed > trimmed && renewed < cap);
    }

    #[test]
    fn a_busy_lan_download_keeps_one_record_until_the_queue_grows() {
        let mut grant = ReceiveWindow {
            current: wire::BLOCK as u32,
            received: 8 << 20,
            ..Default::default()
        };
        let base = Duration::from_millis(1);
        let busy = feedback(base, Some(2));
        // At 20 MB/s a 3 ms flight consumes 60,000 bytes.
        let renewed = grant.sample(busy, 1_000_000, 0.05, false).unwrap();
        assert_eq!(renewed, 60_000 + wire::BLOCK as u32);
        let queued = feedback(base, Some(3));
        let trimmed = grant.sample(queued, 1_000_000, 0.05, false).unwrap();
        assert!(trimmed < renewed);

        let capped = grant.sample(busy, 3_000_000, 0.05, false).unwrap();
        assert_eq!(capped, 3 * wire::BLOCK as u32);
        let draining = grant.sample(queued, 1_000_000, 0.05, false).unwrap();
        assert!(draining < capped);
    }

    #[test]
    fn a_queued_lan_download_can_renew_inside_a_record() {
        let mut grant = ReceiveWindow::default();
        let busy = feedback(Duration::from_millis(2), Some(3));
        assert_eq!(grant.sample(busy, 300_000, 0.05, false), None);
        let next = grant.sample(busy, 300_000, 0.05, false).unwrap();
        assert!((PACED_BLOCK as u32..wire::BLOCK as u32).contains(&next));
        assert!(grant.sample(busy, 6_000_000, 0.05, false).unwrap() > next);
    }

    #[test]
    fn sustained_bulk_keeps_renewal_room_only_on_a_clear_path() {
        let base = Duration::from_millis(20);
        for uploading in [false, true] {
            let mut window = ReceiveWindow {
                received: u64::from(net::OPENING_WINDOW),
                ..Default::default()
            };
            let period = MEASURE_INTERVAL.as_secs_f64();
            let busy = window
                .sample(feedback(base, None), 2_000_000, period, uploading)
                .unwrap();
            assert_eq!(busy, net::OPENING_WINDOW);
            assert!(busy * 7 / 8 >= 800_000);
            let loaded = window
                .sample(feedback(base, Some(6)), 2_000_000, period, uploading)
                .unwrap();
            assert!(loaded < busy);
            assert!(loaded * 7 / 8 >= 800_000);
        }
    }

    #[test]
    fn short_download_can_cover_a_batched_renewal_without_growing_duplex_credit() {
        let base = Duration::from_millis(12);
        let grant = |queued, uploading| {
            ReceiveWindow {
                received: 4 * u64::from(net::OPENING_WINDOW),
                ..Default::default()
            }
            .sample(feedback(base, queued), 2_000_000, 0.05, uploading)
            .unwrap()
        };
        // Two 12 ms flights at 40 MB/s, bounded by the opening grant.
        let renewed = grant(None, false);
        assert!((960_000..=initial_grant(base)).contains(&renewed));
        assert!(grant(Some(6), false) < renewed);
        assert!(grant(None, true) < renewed);
    }

    #[test]
    fn a_busy_short_receiver_reclaims_a_renewal_only_after_the_queue_drains() {
        let base = Duration::from_millis(6);
        let grant = |current, queued, upload| {
            let mut window = ReceiveWindow {
                current,
                received: 8 << 20,
                ..Default::default()
            };
            window.sample(feedback(base, queued), 1_500_000, 0.05, upload);
            window.current
        };
        for upload in [false, true] {
            let free = grant(244_000, Some(1), upload);
            assert_eq!(free, 360_000, "repeatedly blocked on a free link");
            assert!(grant(244_000, Some(2), upload) < free);
            assert!(grant(244_000, None, upload) < free);
            assert!(grant(420_000, Some(1), upload) < free);
        }
        let mut longer = ReceiveWindow {
            current: 480_000,
            received: 8 << 20,
            ..Default::default()
        };
        let busy = feedback(2 * base, Some(1));
        longer.sample(busy, 1_500_000, 0.05, true);
        assert!(longer.current < 720_000);
    }

    #[test]
    fn a_fast_receiver_renews_two_measured_flights_after_the_opening() {
        let mut window = ReceiveWindow {
            received: 4 * u64::from(net::OPENING_WINDOW),
            ..Default::default()
        };
        let base = Duration::from_millis(30);
        let grant = window
            .sample(feedback(base, None), 3_000_000, 0.05, false)
            .unwrap();
        assert!((3_600_000..=3 * net::OPENING_WINDOW).contains(&grant));
        let reduced = window
            .sample(feedback(base, Some(5)), 2_800_000, 0.05, false)
            .unwrap();
        assert_eq!(reduced, grant * 7 / 8);
        let congested = window
            .sample(feedback(base, Some(16)), 2_000_000, 0.05, false)
            .unwrap();
        assert!(congested < reduced * 7 / 8);
    }

    #[test]
    fn a_longer_flight_can_outgrow_the_opening_grant() {
        let base = Duration::from_millis(40);
        let period = MEASURE_INTERVAL.as_secs_f64();
        let blocked = feedback(base, Some(1));
        let mut grant = ReceiveWindow::default();
        // Do not shrink on an early partial flight. A blocked sender
        // with a short queue needs more credit to discover capacity.
        assert_eq!(
            grant.sample(feedback(base, None), 1_500_000, period, false),
            None
        );
        let first = grant.sample(blocked, 1_500_000, period, false).unwrap();
        assert!(first > net::OPENING_WINDOW);
        // A fully drained first interval may probe further. Without
        // faster delivery, the very next grant returns to the usual one.
        let mut clear = ReceiveWindow::default();
        let drained = feedback(base, Some(0));
        let probe = clear.sample(drained, 1_500_000, period, false).unwrap();
        assert!(probe > first);
        assert_eq!(clear.sample(drained, 1_500_000, period, false), Some(first));
        // Once a flight fills the grant, another probe is possible.
        // Without a further rate increase the extra credit expires.
        let growing = clear.sample(drained, 2_500_000, period, false).unwrap();
        assert!(growing > 3_400_000);
        assert_eq!(clear.rate, 62_500_000);
        assert!(clear.sample(drained, 2_500_000, period, false).unwrap() < growing);
        let bytes = 6_250_000;
        let full = grant
            .sample(feedback(base, None), bytes, period, false)
            .unwrap();
        assert!(full * 7 / 8 >= 5_000_000 && full < 6_000_000);
        for _ in 0..6 {
            assert_eq!(
                grant.sample(feedback(base, None), bytes, period, false),
                None
            );
        }
        // The extra startup probe expires even on frequent DATA_BLOCKED.
        assert_eq!(grant.sample(blocked, bytes, period, false), None);
        let duplex = grant.sample(blocked, bytes, period, true).unwrap();
        assert!(duplex > full);
    }

    #[test]
    fn a_busy_resume_does_not_require_every_renewal_to_block() {
        let base = Duration::from_millis(100);
        let mut grant = ReceiveWindow {
            rate: 16_000_000,
            current: 2_200_000,
            received: 64 << 20,
            ..Default::default()
        };
        let next = grant
            .sample(feedback(base, None), 1_600_000, 0.1, false)
            .unwrap();
        assert!(next > 2_200_000);
        assert_eq!(grant.rate, 16_000_000);
        let busy = grant
            .sample(feedback(base, Some(20)), 1_600_000, 0.1, false)
            .unwrap();
        assert!(busy < 2_200_000);
    }

    #[test]
    fn long_flights_start_bounded_and_grow_only_on_bulk_delivery() {
        let base = Duration::from_millis(80);
        let period = (MEASURE_INTERVAL * 2).as_secs_f64();
        assert_eq!(initial_grant(SHORT_RTT), 16 * wire::BLOCK as u32);
        assert_eq!(
            initial_grant(SHORT_RTT + Duration::from_micros(1)),
            net::OPENING_WINDOW
        );
        assert_eq!(initial_grant(MEASURE_INTERVAL), net::OPENING_WINDOW);
        assert_eq!(initial_grant(base), 8 * wire::BLOCK as u32);
        assert_eq!(initial_grant(Duration::from_millis(500)), 2_250_000);
        assert_eq!(initial_grant(Duration::from_secs(8)), net::RECEIVE_WINDOW);
        let mut grant = ReceiveWindow::default();
        assert_eq!(
            grant.sample(feedback(base, None), 4096, period, false),
            None
        );
        let full = grant
            .sample(feedback(base, None), 2_500_000, period, false)
            .unwrap();
        assert!(full * 7 / 8 >= 2_000_000 && full < 2_500_000);
        assert_eq!(
            grant.sample(feedback(base, None), 4096, period, false),
            None
        );
        assert_eq!(grant.current, full);
        // Uploading delays an otherwise timely renewal. The extra
        // credit must not inflate the delivery peak on the next sample.
        let duplex = grant
            .sample(feedback(base, None), 2_500_000, period, true)
            .unwrap();
        assert!((3_000_000..4_000_000).contains(&duplex));
        assert_eq!(
            grant.sample(feedback(base, None), 2_500_000, period, false),
            Some(full)
        );
    }

    #[test]
    fn a_clean_duplex_renewal_preserves_the_opening_probe() {
        let base = Duration::from_millis(110);
        let mut grant = ReceiveWindow::default();
        let opening = grant.probe(base, 350_000, MEASURE_INTERVAL).unwrap();
        let clean = feedback(base, None);
        assert_eq!(grant.sample(clean, 720_000, 0.15, true), None);
        assert_eq!(grant.current, opening);
        assert_eq!(grant.rate, 4_800_000);
        let queued = feedback(base, Some(28));
        let next = grant.sample(queued, 720_000, 0.15, true).unwrap();
        assert!(next < opening);

        grant.received = 4 * u64::from(net::OPENING_WINDOW);
        let steady = grant.sample(clean, 3_000_000, 0.15, true).unwrap();
        let renewal = (20_000_000. * clean.horizon(false)) as u32;
        assert_eq!(steady, (20_000_000. * clean.horizon(true)) as u32);
        assert!(steady > renewal);
        let drain = grant.sample(queued, 3_000_000, 0.15, true).unwrap();
        assert!(renewal < drain && drain < steady);
        let full = feedback(base, Some(60));
        assert_eq!(grant.sample(full, 3_000_000, 0.15, true), Some(renewal));
        assert_eq!(grant.rate, 20_000_000);
    }

    #[test]
    fn a_flat_rate_with_delay_does_not_reopen_the_full_download_window() {
        let base = Duration::from_millis(100);
        let delayed = feedback(base, Some(3));
        let sample = |previous| {
            let mut grant = ReceiveWindow {
                rate: previous,
                current: 2_000_000,
                received: 12 << 20,
                ..Default::default()
            };
            grant.sample(delayed, 1_600_000, 0.1, false).unwrap()
        };
        let renewal = delayed.horizon(false);
        assert_eq!(sample(16_000_000), (16_500_000. * renewal) as u32);
        assert!(sample(12_000_000) >= (18_000_000. * renewal) as u32);
    }

    #[test]
    fn a_fast_opening_burst_can_only_borrow_bounded_credit() {
        let base = Duration::from_millis(100);
        let mut grant = ReceiveWindow::default();
        let tick = MEASURE_INTERVAL;
        assert_eq!(grant.probe(base, 200_000, tick / 2), None);
        assert_eq!(grant.probe(base, 300_000, tick), Some(1_200_000));
        assert_eq!(grant.probe(base, 250_000, tick), None);
        let cap = 5 * initial_grant(base);
        assert_eq!(grant.probe(base, 2_000_000, tick), Some(cap));
        assert_eq!(grant.rate, 0);
        assert_eq!(
            grant.sample(feedback(base, None), 550_000, 0.1, false),
            None
        );
        assert_eq!(grant.current, cap);
        assert_eq!(grant.rate, 5_500_000);
        let lower = grant
            .sample(feedback(base, Some(35)), 1_100_000, 0.1, false)
            .unwrap();
        assert!(lower < cap);
        assert_eq!(grant.probe(base, 2_000_000, tick), None);
    }

    #[test]
    fn an_additional_route_starts_with_its_own_renewable_grant() {
        let base = Duration::from_millis(90);
        let mut grant = ReceiveWindow::default();
        assert_eq!(grant.open(base, false), initial_grant(base));
        assert_eq!(grant.open(SHORT_RTT, true), initial_grant(SHORT_RTT));
        assert_eq!(
            grant.open(Duration::from_millis(30), true),
            net::HANDSHAKE_WINDOW
        );
        let start = grant.open(base, true);
        assert_eq!(start, 270_000);
        let next = grant
            .sample(feedback(base, Some(1)), 260_000, 0.1, false)
            .unwrap();
        assert!(next > start && next < initial_grant(base));
    }

    #[test]
    fn renewals_on_a_restored_route_can_cover_small_rtt_variations() {
        let base = Duration::from_millis(30);
        let mut grant = ReceiveWindow::default();
        let mut f = feedback(base, None);
        let sample = 550_000;
        assert_eq!(grant.sample(f, sample, 0.05, false), None);
        f.queue = Duration::from_millis(10);
        let busy = grant.sample(f, sample, 0.05, false).unwrap();
        assert!(busy < net::OPENING_WINDOW);
        let limited = feedback(base, Some(3));
        let probe = grant.sample(limited, sample, 0.05, false).unwrap();
        assert!(probe > busy && probe <= busy * 9 / 8 + 1);
        assert_eq!(grant.rate, 11_000_000);
        let loaded = feedback(base, Some(8));
        assert_eq!(grant.sample(loaded, sample, 0.05, false), Some(busy));
    }

    #[test]
    fn a_paced_solo_download_does_not_charge_the_wire_clock_twice() {
        let path = Path::new(
            crate::server::caddy::Ingress::new("127.0.0.1:443".parse().unwrap(), |_| true, None)
                .channel
                .clone(),
            0,
            "test".into(),
            1,
            false,
            256,
        );
        let now = Instant::now();
        let base = 2 * MEASURE_INTERVAL;
        let late = Some(Duration::from_millis(40));
        let mut d = Downlink::default();
        for service in [PAIR_MAX_RATE - 1, PAIR_MAX_RATE, startup::MAX_RATE] {
            d.wire = Some((now, service));
            let (_, solo) = d.rates(now, base, late, service, false, &path);
            assert_eq!(solo == 0, service >= PAIR_MAX_RATE);
            let (duplex, _) = d.rates(now, base, late, service, true, &path);
            assert!(duplex > 0 && duplex <= service);
        }
    }

    #[test]
    fn a_loaded_narrow_route_can_drain_and_recover() {
        let base = Duration::from_millis(84);
        let mut grant = ReceiveWindow::default();
        let mut low = feedback(base, None);
        let bytes = 260_000;
        assert_eq!(grant.sample(low, bytes, 0.1, false), None);
        low.queue = base / 2;
        assert_eq!(grant.sample(low, 64 << 10, 0.1, false), None);
        assert_eq!(grant.sample(low, bytes, 0.1, false), None);
        // The first few unblocked flights can still be in slow
        // start on a longer route. A sustained queue must drain.
        let rounds = (4 * u64::from(net::OPENING_WINDOW)).div_ceil(bytes);
        for _ in 1..rounds - 1 {
            assert_eq!(grant.sample(low, bytes, 0.1, false), None);
        }
        let busy = grant.sample(low, bytes, 0.1, false).unwrap();
        assert!(busy > 218_400 && busy < 260_000);
        // The queued RTT is not the propagation floor. Once the
        // sender is credit limited, allow the next flight to grow.
        assert!(grant.busy_low <= base);
        let grown = grant.sample(feedback(base, Some(0)), bytes, 0.1, false);
        assert!(grown.is_some_and(|n| n > busy));
        let full = grant.sample(feedback(base, None), 2_000_000, 0.1, false);
        assert!(full.is_some_and(|n| n > busy * 4));
    }

    #[test]
    fn a_long_duplex_reserve_drains_without_losing_renewal_credit() {
        let base = Duration::from_millis(96);
        let mut f = feedback(base, None);
        let full = f.horizon(true);
        let solo = f.horizon(false);
        f.queue = base / 8;
        assert_eq!(f.horizon(true), full);
        f.queue = base / 3;
        assert!(f.horizon(true) < full && f.horizon(true) > solo);
        f.queue = base;
        assert!((f.horizon(true) - solo).abs() < 1e-9);
    }

    #[test]
    fn a_growing_queue_can_precede_the_first_blocked_frame() {
        let base = Duration::from_millis(90);
        let mut grant = ReceiveWindow::default();
        let mut rising = feedback(base, None);
        rising.queue = Duration::from_millis(4);
        assert_eq!(grant.sample(rising, 430_000, 0.1, false), None);
        rising.queue = Duration::from_millis(20);
        let next = grant.sample(rising, 430_000, 0.1, false).unwrap();
        assert!(next < initial_grant(base));
        assert!(next >= 430_000);
    }

    #[test]
    fn a_long_download_can_outlive_the_handshake_route() {
        let base = Duration::from_millis(84);
        let mut grant = ReceiveWindow::default();
        let first = ReceiveFeedback {
            queue: Duration::from_millis(20),
            ..feedback(base, None)
        };
        let mut busy = first;
        busy.blocked = true;
        let full = grant.sample(first, 2_000_000, 0.1, false).unwrap();
        assert!(full * 7 / 8 >= 2_080_000);
        // An exhausted renewal must not ratchet the grant down.
        grant.sample(busy, 2_000_000, 0.1, false);
        assert!(grant.current >= full);
        // A later queue cannot add more delay to the observed floor.
        busy.queue = Duration::from_millis(60);
        grant.sample(busy, 1_500_000, 0.1, false);
        assert!(grant.current < full);
        assert_eq!(grant.busy_low, Duration::from_millis(104));
        busy.queue = Duration::ZERO;
        grant.sample(busy, 1_500_000, 0.1, false);
        assert_eq!(grant.busy_low, base);

        // A blocked first delivery did not measure a new route.
        let mut limited = ReceiveWindow::default();
        limited.sample(feedback(base, Some(20)), 2_000_000, 0.1, false);
        assert!(limited.current < full);
    }

    #[test]
    fn a_blocked_short_path_uses_only_queued_dispatch_time() {
        let base = Duration::from_millis(5);
        let mut path = feedback(base, None);
        let full = path.horizon(false);
        path.blocked = true;
        path.queue = base / 5;
        assert_eq!(path.horizon(true), full);
        path.queue += Duration::from_micros(150);
        assert!((full - path.horizon(false) - 0.00015).abs() < 1e-9);
        path.queue = base;
        assert!((full - path.horizon(true) - 0.0003).abs() < 1e-9);
        path.blocked = false;
        assert_eq!(path.horizon(false), full);
    }

    #[test]
    fn a_busy_long_download_can_recover_after_a_rate_cut() {
        let base = Duration::from_millis(80);
        let mut grant = ReceiveWindow {
            rate: 20_000_000,
            current: 1_850_000,
            received: 64 << 20,
            ..Default::default()
        };
        let low = grant
            .sample(feedback(base, Some(48)), 1_000_000, 0.1, false)
            .unwrap();
        assert_eq!(grant.rate, 10_000_000);
        assert!(low > initial_grant(base) && low < net::OPENING_WINDOW);
        let drained = feedback(base, Some(1));
        let probe = grant.sample(drained, 1_000_000, 0.1, false).unwrap();
        assert!(probe > low * 7 / 5);
        assert_eq!(grant.rate, 10_000_000);
        // The probe is not a new delivery measurement.
        assert!(grant.sample(drained, 1_000_000, 0.1, false).unwrap() < probe);
    }

    #[test]
    fn long_credit_probes_expire_and_a_full_queue_can_shrink_early() {
        let base = Duration::from_millis(80);
        let period = (MEASURE_INTERVAL * 2).as_secs_f64();
        let mut grant = ReceiveWindow::default();
        let shallow = feedback(base, Some(2));
        let queued = feedback(base, Some(15));
        let high = grant.sample(shallow, 500_000, period, false).unwrap();
        assert!(high > initial_grant(base));
        assert_eq!(grant.rate, 5_000_000);
        let low = grant.sample(queued, 500_000, period, false).unwrap();
        assert!(low < initial_grant(base));
        assert!(low * 7 / 8 >= 400_000);
        // Restoring some of that credit need not wait for 6 MiB.
        let growing = grant
            .sample(feedback(base, None), 550_000, period, false)
            .unwrap();
        assert!(growing > low && growing < initial_grant(base));
    }

    #[test]
    fn receive_credit_tracks_the_pipe_not_the_loaded_rtt() {
        let mut grant = ReceiveWindow::default();
        let base = Duration::from_millis(5);
        let bytes = 15_000_000;
        let period = 0.05;
        assert_eq!(
            grant.sample(feedback(base, None), 4096, period, false),
            None
        );
        assert_eq!(
            grant.sample(feedback(base, None), 512 * 1024, period, false),
            None
        );
        let first = grant
            .sample(feedback(base, None), bytes, period, false)
            .unwrap();
        // A 1.5 MB pipe should keep moving between credit renewals.
        assert!(first * 7 / 8 >= 1_500_000);
        assert!(first < 2 * 1_500_000);
        assert_eq!(
            grant.sample(feedback(base, None), 1024, period, false),
            None
        );
        assert_eq!(
            grant.sample(feedback(base, None), bytes, period, false),
            None
        );
        let blocked = feedback(base, Some(1));
        for _ in 0..64 {
            assert_eq!(grant.sample(blocked, bytes / 2, period, true), None);
        }
        assert_eq!(grant.current, first);
        // A deeper queue must release the hold even if the sender is
        // reporting DATA_BLOCKED on every renewal.
        for _ in 0..64 {
            grant.sample(feedback(base, Some(5)), bytes / 2, period, true);
        }
        assert!(grant.current < first * 2 / 3);
        let raised = grant
            .sample(feedback(base, Some(0)), bytes, period, false)
            .unwrap();
        assert!(raised > first);
        for _ in 0..64 {
            grant.sample(feedback(base, None), bytes / 2, period, false);
        }
        assert!(grant.current < first * 2 / 3);
        assert_eq!(
            ReceiveWindow::default().sample(feedback(SHORT_RTT, None), 200_000_000, period, false),
            Some(net::RECEIVE_WINDOW)
        );
    }

    #[test]
    fn paced_record_allowance_tracks_the_size_actually_scheduled() {
        let rate = PAIR_MAX_RATE;
        assert_eq!(record_size(rate), 8192);
        assert_eq!(record_size(2 * rate), 16384);
        assert_eq!(record_time(rate, rate), net::ACK_DELAY);
        assert_eq!(record_time(2 * rate, 0), net::ACK_DELAY);
        assert_eq!(record_time(2 * rate, rate), 2 * net::ACK_DELAY);
        // Before the first paced write the sender still uses a full block.
        assert!(record_time(0, startup::MAX_RATE) > Duration::from_millis(20));
    }

    #[test]
    fn duplex_receipt_slack_does_not_grant_delivery_credit() {
        let rate = 640_000;
        let sample = |blocks, lag, uploading| {
            let mut pair = PairDelivery::default();
            let now = Instant::now();
            pair.observe(now, 0, None, true, rate, uploading);
            pair.observe(
                now + Duration::from_millis(250),
                blocks * PACED_BLOCK as u64,
                Some(Duration::from_millis(lag)),
                true,
                rate,
                uploading,
            )
        };
        // Eight records fit in a quarter second at the duplex pace.
        assert_eq!(sample(7, 90, true), rate);
        assert!(sample(6, 90, true) < rate);
        assert_eq!(sample(7, 36, true), rate);
        assert!(sample(8, 36, true) > rate);
        assert!(sample(7, 90, false) < rate);
    }

    #[test]
    fn pair_probes_past_record_serialization_and_drains_on_excess_delay() {
        let mut pair = PairDelivery::default();
        let now = Instant::now();
        let step = Duration::from_millis(250);
        let rate = 600_000;
        let block = PACED_BLOCK as u64;
        let normal = Some(Duration::from_millis(30));
        let late = Some(Duration::from_millis(85));
        // At this rate just writing one record takes nearly 30 ms.
        assert_eq!(pair.observe(now, 0, None, true, rate, false), rate);
        let faster = pair.observe(now + step, 9 * block, normal, true, rate, false);
        assert!(faster > rate);
        let slower = pair.observe(now + step * 2, 15 * block, late, true, faster, false);
        assert!(slower < faster);
        // No new delay evidence or no pending demand cannot establish capacity.
        assert_eq!(
            pair.observe(now + step * 3, 25 * block, None, true, slower, false),
            slower
        );
        assert_eq!(
            pair.observe(now + step * 4, 35 * block, normal, false, slower, false),
            slower
        );
    }
}
