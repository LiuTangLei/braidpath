//! Pacing of packet transmissions.

use crate::{Duration, Instant};

use tracing::warn;

/// A simple token-bucket pacer
///
/// The pacer's capacity is derived on a fraction of the congestion window
/// which can be sent in regular intervals
/// Once the bucket is empty, further transmission is blocked.
/// The bucket refills at a rate slightly faster
/// than one congestion window per RTT, as recommended in
/// <https://tools.ietf.org/html/draft-ietf-quic-recovery-34#section-7.7>
pub(super) struct Pacer {
    capacity: u64,
    last_window: u64,
    last_mtu: u16,
    tokens: u64,
    prev: Instant,
    rate: Option<u64>,
    waiting_until: Option<Instant>,
    timer_late_ewma_us: u64,
    observation: Observation,
}

#[derive(Default)]
struct Observation {
    refills: u64,
    refill_bytes: u64,
    discarded_bytes: u64,
    late_us: u64,
    max_late_us: u64,
}

impl Pacer {
    /// Obtains a new [`Pacer`].
    pub(super) fn new(smoothed_rtt: Duration, window: u64, mtu: u16, now: Instant) -> Self {
        let capacity = optimal_capacity(smoothed_rtt, window, mtu);
        Self {
            capacity,
            last_window: window,
            last_mtu: mtu,
            tokens: capacity,
            prev: now,
            rate: None,
            waiting_until: None,
            timer_late_ewma_us: 0,
            observation: Observation::default(),
        }
    }

    /// Preserve the congestion window as an in-flight bound, while a model-based
    /// controller independently controls the rate at which that window is sent.
    pub(super) fn set_rate(&mut self, rate: Option<u64>) {
        let rate = rate.filter(|&rate| rate > 0);
        if self.rate != rate {
            self.rate = rate;
            self.last_window = 0; // Recompute and clamp the burst before sending.
            self.waiting_until = None;
        }
    }

    /// Record that a packet has been transmitted.
    pub(super) fn on_transmit(&mut self, packet_length: u16) {
        self.tokens = self.tokens.saturating_sub(packet_length.into())
    }

    /// Return how long we need to wait before sending `bytes_to_send`
    ///
    /// If we can send a packet right away, this returns `None`. Otherwise, returns `Some(d)`,
    /// where `d` is the time before this function should be called again.
    ///
    /// The 5/4 ratio used here comes from the suggestion that N = 1.25 in the draft IETF RFC for
    /// QUIC.
    pub(super) fn delay(
        &mut self,
        next_packet: bool,
        smoothed_rtt: Duration,
        bytes_to_send: u64,
        mtu: u16,
        window: u64,
        now: Instant,
    ) -> Option<Instant> {
        debug_assert_ne!(
            window, 0,
            "zero-sized congestion control window is nonsense"
        );

        if window != self.last_window || mtu != self.last_mtu {
            self.capacity = match self.rate {
                Some(rate) => ((rate as u128 * BURST_INTERVAL_NANOS / 1_000_000_000)
                    .min(u64::MAX as u128) as u64)
                    .clamp(MIN_BURST_SIZE * mtu as u64, MAX_BURST_SIZE * mtu as u64),
                None => optimal_capacity(smoothed_rtt, window, mtu),
            };

            // Clamp the tokens
            self.tokens = self.capacity.min(self.tokens);
            self.last_window = window;
            self.last_mtu = mtu;
        }

        // Settle a full bucket before spending saved packet credit. Otherwise
        // an idle connection could spend its old balance, then refill another
        // whole bucket at the same instant. Below capacity, keep the old clock
        // so frequent packet polls do not discard fractional-byte credit.
        // Windows may report zero elapsed time for a slightly earlier instant,
        // so compare timestamps directly before moving the bucket's clock.
        if next_packet && self.tokens >= bytes_to_send && now >= self.prev {
            if let Some(elapsed) = now.checked_duration_since(self.prev) {
                let refill = match self.rate {
                    Some(rate) => {
                        Some(elapsed.as_nanos().saturating_mul(u128::from(rate)) / 1_000_000_000)
                    }
                    None if window <= u64::from(u32::MAX) && !smoothed_rtt.is_zero() => Some(
                        elapsed
                            .as_nanos()
                            .saturating_mul(u128::from(window))
                            .saturating_mul(5)
                            / smoothed_rtt.as_nanos().saturating_mul(4),
                    ),
                    None => None,
                };
                if let Some(refill) =
                    refill.filter(|refill| *refill >= u128::from(self.capacity - self.tokens))
                {
                    if self.rate.is_some() {
                        self.observe_refill(
                            now,
                            refill.min(u128::from(u64::MAX)) as u64,
                            self.capacity,
                        );
                    }
                    self.tokens = self.capacity;
                    self.prev = now;
                }
            }
        }

        // if we can already send a packet, there is no need for delay
        if self.tokens >= bytes_to_send {
            return None;
        }

        if let Some(rate) = self.rate {
            let elapsed = now.checked_duration_since(self.prev).unwrap_or_default();
            let refill =
                (elapsed.as_nanos() * rate as u128 / 1_000_000_000).min(u64::MAX as u128) as u64;
            self.observe_refill(now, refill, self.capacity);
            self.tokens = self.tokens.saturating_add(refill).min(self.capacity);
            self.prev = now;
            if self.tokens >= bytes_to_send {
                return None;
            }
            // Ask the runtime to wake a little before the bucket is full if its
            // recent wakeups were late. Only elapsed time adds tokens, and the
            // refill still cannot exceed the ordinary burst capacity.
            let lead_bytes =
                (rate as u128 * u128::from(self.timer_late_ewma_us.min(1_000)) / 1_000_000) as u64;
            // A latency-sensitive connection needs credit for this packet, not
            // for a full GSO burst. Keep capacity and real elapsed-time refill
            // unchanged; even this target may exceed one MTU during assembly.
            let target = if next_packet {
                bytes_to_send
            } else {
                self.capacity
                    .saturating_sub(lead_bytes)
                    .max(self.capacity / 2)
                    .max(bytes_to_send)
            };
            let missing = target - self.tokens;
            let nanos = (missing as u128 * 1_000_000_000).div_ceil(rate as u128);
            let until = now + Duration::from_nanos(nanos.min(u64::MAX as u128) as u64);
            self.waiting_until = Some(until);
            return Some(until);
        }

        // we disable pacing for extremely large windows
        if window > u64::from(u32::MAX) {
            return None;
        }

        let window = window as u32;

        let time_elapsed = now.checked_duration_since(self.prev).unwrap_or_else(|| {
            warn!("received a timestamp early than a previous recorded time, ignoring");
            Default::default()
        });

        if smoothed_rtt.as_nanos() == 0 {
            return None;
        }

        // Match floor-rounded credit with the ceil-rounded deadline below.
        // Floating-point rounding can otherwise repeatedly lose the last byte.
        let new_tokens = time_elapsed
            .as_nanos()
            .saturating_mul(u128::from(window))
            .saturating_mul(5)
            / smoothed_rtt.as_nanos().saturating_mul(4);
        self.tokens = self
            .tokens
            .saturating_add(new_tokens.min(u128::from(self.capacity)) as u64)
            .min(self.capacity);

        self.prev = now;

        // if we can already send a packet, there is no need for delay
        if self.tokens >= bytes_to_send {
            return None;
        }

        let target = if next_packet {
            bytes_to_send
        } else {
            bytes_to_send.max(self.capacity)
        };
        let nanos = smoothed_rtt
            .as_nanos()
            .saturating_mul(u128::from(target - self.tokens))
            .saturating_mul(4)
            .div_ceil(u128::from(window) * 5);
        Some(self.prev + Duration::from_nanos(nanos.min(u64::MAX as u128) as u64))
    }

    fn observe_refill(&mut self, now: Instant, refill: u64, limit: u64) {
        let Some(until) = self.waiting_until.take() else {
            return;
        };
        let Some(late) = now.checked_duration_since(until) else {
            return;
        };
        // Long idle gaps do not establish loss of backlogged pacing service.
        if late > Duration::from_millis(20) {
            return;
        }
        self.observation.refills += 1;
        self.observation.refill_bytes = self.observation.refill_bytes.saturating_add(refill);
        self.observation.discarded_bytes = self
            .observation
            .discarded_bytes
            .saturating_add(self.tokens.saturating_add(refill).saturating_sub(limit));
        let micros = late.as_micros() as u64;
        self.timer_late_ewma_us = (self.timer_late_ewma_us * 7 + micros) / 8;
        self.observation.late_us = self.observation.late_us.saturating_add(micros);
        self.observation.max_late_us = self.observation.max_late_us.max(micros);
    }
}

impl Drop for Pacer {
    fn drop(&mut self) {
        if self.observation.refills > 0 {
            tracing::info!(target: "quinn_proto::pacing_observation",
                refills=self.observation.refills, refill_bytes=self.observation.refill_bytes,
                discarded_bytes=self.observation.discarded_bytes,
                timer_late_us=self.observation.late_us,
                max_timer_late_us=self.observation.max_late_us,
                rate_bytes_per_second=?self.rate, last_window=self.last_window,
                "backlogged pacing observations");
        }
    }
}

/// Calculates a pacer capacity for a certain window and RTT
///
/// The goal is to emit a burst (of size `capacity`) in timer intervals
/// which compromise between
/// - ideally distributing datagrams over time
/// - constantly waking up the connection to produce additional datagrams
///
/// Too short burst intervals means we will never meet them since the timer
/// accuracy in user-space is not high enough. If we miss the interval by more
/// than 25%, we will lose that part of the congestion window since no additional
/// tokens for the extra-elapsed time can be stored.
///
/// Too long burst intervals make pacing less effective.
fn optimal_capacity(smoothed_rtt: Duration, window: u64, mtu: u16) -> u64 {
    let rtt = smoothed_rtt.as_nanos().max(1);

    let capacity = ((window as u128 * BURST_INTERVAL_NANOS) / rtt) as u64;

    // Small bursts are less efficient (no GSO), could increase latency and don't effectively
    // use the channel's buffer capacity. Large bursts might block the connection on sending.
    capacity.clamp(MIN_BURST_SIZE * mtu as u64, MAX_BURST_SIZE * mtu as u64)
}

/// The burst interval
///
/// The capacity will we refilled in 4/5 of that time.
/// 2ms is chosen here since framework timers might have 1ms precision.
/// If kernel-level pacing is supported later a higher time here might be
/// more applicable.
const BURST_INTERVAL_NANOS: u128 = 2_000_000; // 2ms

/// Allows some usage of GSO, and doesn't slow down the handshake.
const MIN_BURST_SIZE: u64 = 10;

/// Creating 256 packets took 1ms in a benchmark, so larger bursts don't make sense.
const MAX_BURST_SIZE: u64 = 256;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_packet_idle_credit_cannot_spend_two_buckets_at_one_instant() {
        let start = Instant::now();
        let rtt = Duration::from_millis(100);
        let window = 10_000;
        let mtu = 1000;
        for rate in [Some(125_000), None] {
            for next_packet in [true, false] {
                for remaining_packets in [0, 3, 10] {
                    let mut pacer = Pacer::new(rtt, window, mtu, start);
                    pacer.set_rate(rate);
                    // Even a full bucket must not move its clock backwards.
                    assert_eq!(
                        pacer.delay(
                            next_packet,
                            rtt,
                            mtu.into(),
                            mtu,
                            window,
                            start - Duration::from_nanos(1),
                        ),
                        None
                    );
                    assert_eq!(pacer.prev, start);
                    for _ in remaining_packets..10 {
                        pacer.on_transmit(mtu);
                    }
                    let now = start + Duration::from_secs(1);
                    // Ordinary batching retains its existing accounting path.
                    let packets = if next_packet {
                        10
                    } else {
                        10 + remaining_packets
                    };
                    for _ in 0..packets {
                        assert_eq!(
                            pacer.delay(next_packet, rtt, mtu.into(), mtu, window, now),
                            None
                        );
                        pacer.on_transmit(mtu);
                    }
                    assert_eq!(pacer.capacity, 10_000);
                    assert_eq!(pacer.tokens, 0);
                    assert_eq!(pacer.prev, now);
                    assert!(
                        pacer
                            .delay(next_packet, rtt, mtu.into(), mtu, window, now)
                            .is_some()
                    );
                    assert_eq!(pacer.tokens, 0, "the same instant earns no new credit");
                }
            }
        }
    }

    #[test]
    fn next_packet_keeps_fractional_time_while_the_bucket_is_not_full() {
        let start = Instant::now();
        let rtt = Duration::from_millis(100);
        let window = 10_000;
        for rate in [Some(125_000), None] {
            let mut pacer = Pacer::new(rtt, window, 1000, start);
            pacer.set_rate(rate);
            pacer.on_transmit(7000);
            // Both rate sources earn one byte every eight microseconds. These
            // successful polls must retain their sub-byte elapsed time.
            for micros in 1..8 {
                let now = start + Duration::from_micros(micros);
                assert_eq!(pacer.delay(true, rtt, 1000, 1000, window, now), None);
                assert_eq!(pacer.tokens, 3000);
                assert_eq!(pacer.prev, start);
            }
            let now = start + Duration::from_micros(8);
            assert_eq!(pacer.delay(true, rtt, 3000, 1000, window, now), None);
            assert_eq!(pacer.prev, start, "one byte does not fill the bucket");
            pacer.on_transmit(3000);
            assert_eq!(pacer.delay(true, rtt, 1, 1000, window, now), None);
            assert_eq!(
                pacer.tokens, 1,
                "the original eight microseconds earn one byte"
            );
            pacer.on_transmit(1);
            assert_eq!(
                pacer.delay(true, rtt, 1, 1000, window, now),
                Some(now + Duration::from_micros(8))
            );
            assert_eq!(pacer.tokens, 0);
        }
    }

    #[test]
    fn next_packet_idle_refill_keeps_unpaced_window_boundaries() {
        let start = Instant::now();
        for (rtt, window) in [
            (Duration::ZERO, 10_000),
            (Duration::from_millis(100), u64::from(u32::MAX) + 1),
        ] {
            let mut pacer = Pacer::new(rtt, window, 1000, start);
            let now = start + Duration::from_secs(1);
            assert_eq!(pacer.delay(true, rtt, 1000, 1000, window, now), None);
            assert_eq!(pacer.prev, start);
            while pacer.tokens > 0 {
                pacer.on_transmit(1000);
            }
            assert_eq!(pacer.delay(true, rtt, 1000, 1000, window, now), None);
            assert_eq!(pacer.tokens, 0);
            assert_eq!(pacer.prev, start);
        }
    }

    #[test]
    fn next_packet_waits_for_two_mtu_credit_without_inventing_tokens() {
        let now = Instant::now();
        let rtt = Duration::from_millis(100);
        let window = 1_000_000;
        let mut pacer = Pacer::new(rtt, window, 1000, now);
        pacer.set_rate(Some(500_000));
        for _ in 0..10 {
            assert_eq!(pacer.delay(false, rtt, 1000, 1000, window, now), None);
            pacer.on_transmit(1000);
        }
        assert_eq!(pacer.capacity, 10_000);
        assert_eq!(pacer.tokens, 0);
        assert_eq!(
            pacer.delay(false, rtt, 2000, 1000, window, now),
            Some(now + Duration::from_millis(20))
        );
        assert_eq!(
            pacer.delay(true, rtt, 2000, 1000, window, now),
            Some(now + Duration::from_millis(4))
        );
        assert_eq!(pacer.tokens, 0);
        assert_eq!(
            pacer.delay(
                true,
                rtt,
                2000,
                1000,
                window,
                now + Duration::from_millis(2)
            ),
            Some(now + Duration::from_millis(4))
        );
        assert_eq!(
            pacer.tokens, 1000,
            "early wake only earns elapsed-time credit"
        );
        let sent = now + Duration::from_millis(4);
        assert_eq!(pacer.delay(true, rtt, 2000, 1000, window, sent), None);
        assert_eq!(pacer.tokens, 2000);
        pacer.on_transmit(1000);
        pacer.on_transmit(1000);
        // Disabling next-packet pacing restores the ordinary target.
        assert_eq!(
            pacer.delay(false, rtt, 1000, 1000, window, sent),
            Some(sent + Duration::from_millis(20))
        );
        // A lower rate still requires more real time, with no added burst credit.
        pacer.set_rate(Some(250_000));
        assert_eq!(
            pacer.delay(true, rtt, 2000, 1000, window, sent),
            Some(sent + Duration::from_millis(8))
        );
        assert_eq!(pacer.tokens, 0);
        assert_eq!(
            pacer.delay(true, rtt, 2000, 1000, window, sent + Duration::from_secs(1)),
            None
        );
        assert_eq!(pacer.tokens, 10_000);
        assert_eq!(pacer.capacity, 10_000);
    }

    #[test]
    fn next_packet_without_model_rate_still_waits_for_window_credit() {
        let now = Instant::now();
        let rtt = Duration::from_millis(100);
        let window = 10_000;
        let mut pacer = Pacer::new(rtt, window, 1000, now);
        for _ in 0..10 {
            pacer.on_transmit(1000);
        }
        assert_eq!(
            pacer.delay(false, rtt, 2000, 1000, window, now),
            Some(now + Duration::from_millis(80))
        );
        assert_eq!(
            pacer.delay(true, rtt, 2000, 1000, window, now),
            Some(now + Duration::from_millis(16))
        );
        assert!(
            pacer
                .delay(
                    true,
                    rtt,
                    2000,
                    1000,
                    window,
                    now + Duration::from_millis(8)
                )
                .is_some()
        );
        assert_eq!(pacer.tokens, 1000);
        assert_eq!(
            pacer.delay(
                true,
                rtt,
                2000,
                1000,
                window,
                now + Duration::from_millis(16)
            ),
            None
        );
        assert_eq!(pacer.tokens, 2000);
        assert_eq!(pacer.capacity, 10_000);
    }

    #[test]
    fn window_pacing_deadline_earns_the_last_byte_without_early_credit() {
        let start = Instant::now();
        for (window, rtt, wait) in [
            (
                10_000,
                Duration::from_millis(100),
                Duration::from_nanos(8000),
            ),
            (
                23_616,
                Duration::from_millis(160),
                Duration::from_nanos(5421),
            ),
        ] {
            let mut pacer = Pacer::new(rtt, window, 1000, start);
            for _ in 0..9 {
                pacer.on_transmit(1000);
            }
            pacer.on_transmit(1);
            assert_eq!(pacer.tokens, 999);
            let due = pacer.delay(true, rtt, 1000, 1000, window, start).unwrap();
            assert_eq!(due, start + wait);
            assert_eq!(pacer.tokens, 999);
            assert_eq!(pacer.delay(true, rtt, 1000, 1000, window, due), None);
            assert_eq!(pacer.tokens, 1000);

            pacer.on_transmit(1);
            let next = pacer.delay(true, rtt, 1000, 1000, window, due).unwrap();
            let early = next - Duration::from_nanos(1);
            let retry = pacer.delay(true, rtt, 1000, 1000, window, early).unwrap();
            assert_eq!(pacer.tokens, 999, "an early wake cannot invent the byte");
            assert!(retry > early);
            assert_eq!(pacer.delay(true, rtt, 1000, 1000, window, retry), None);
            assert_eq!(pacer.tokens, 1000);
        }
    }

    #[test]
    fn modeled_rate_does_not_send_an_inflated_window_per_rtt() {
        let now = Instant::now();
        let rtt = Duration::from_millis(100);
        let window = 20 * 1024 * 1024;
        let mut pacer = Pacer::new(rtt, window, 1000, now);
        pacer.set_rate(Some(10_000_000));
        for _ in 0..20 {
            assert_eq!(pacer.delay(false, rtt, 1000, 1000, window, now), None);
            pacer.on_transmit(1000);
        }
        assert_eq!(pacer.capacity, 20_000);
        assert_eq!(
            pacer.delay(false, rtt, 1000, 1000, window, now),
            Some(now + Duration::from_millis(2))
        );
        let next = now + Duration::from_millis(1);
        assert_eq!(pacer.delay(false, rtt, 1000, 1000, window, next), None);
        assert_eq!(pacer.tokens, 10_000);
        // A lower model rate immediately clamps saved tokens and burst credit.
        pacer.set_rate(Some(1_000_000));
        assert_eq!(pacer.delay(false, rtt, 1000, 1000, window, next), None);
        assert_eq!(pacer.capacity, 10_000);
        assert_eq!(pacer.tokens, 10_000);
        pacer.set_rate(None);
        pacer.delay(false, rtt, 1000, 1000, window, next);
        assert_eq!(pacer.capacity, optimal_capacity(rtt, window, 1000));
    }

    #[test]
    fn modeled_rate_advances_repeatedly_late_wakes_without_larger_bursts() {
        let start = Instant::now();
        let rtt = Duration::from_millis(88);
        let window = 4 * 1024 * 1024;
        let mtu = 1_000;
        let mut pacer = Pacer::new(rtt, window, mtu, start);
        pacer.set_rate(Some(10_000_000));
        let mut now = start;

        for lap in 0..16 {
            for _ in 0..20 {
                assert_eq!(pacer.delay(false, rtt, 1_000, mtu, window, now), None);
                pacer.on_transmit(mtu);
            }
            let due = pacer.delay(false, rtt, 1_000, mtu, window, now).unwrap();
            assert!(due >= now + Duration::from_millis(1));
            if lap == 0 {
                assert_eq!(due, now + Duration::from_millis(2));
            } else {
                assert!(due < now + Duration::from_millis(2));
            }
            now = due + Duration::from_micros(1_500);
        }
        assert!(now - start < Duration::from_millis(47));
        assert_eq!(pacer.capacity, 20_000);
        assert_eq!(pacer.delay(false, rtt, 1_000, mtu, window, now), None);
        assert_eq!(pacer.tokens, 20_000);
    }

    #[test]
    fn precise_wakes_erase_lead_and_long_idle_does_not_inflate_it() {
        let now = Instant::now();
        let rtt = Duration::from_millis(88);
        let mut pacer = Pacer::new(rtt, 4 * 1024 * 1024, 1_000, now);
        pacer.timer_late_ewma_us = 850;
        pacer.waiting_until = Some(now);
        pacer.observe_refill(now + Duration::from_millis(40), 20_000, 20_000);
        assert_eq!(pacer.timer_late_ewma_us, 850);
        for _ in 0..24 {
            pacer.waiting_until = Some(now);
            pacer.observe_refill(now, 20_000, 20_000);
        }
        assert!(pacer.timer_late_ewma_us < 40);
    }

    #[test]
    fn does_not_panic_on_bad_instant() {
        let old_instant = Instant::now();
        let new_instant = old_instant + Duration::from_micros(15);
        let rtt = Duration::from_micros(400);

        assert!(
            Pacer::new(rtt, 30000, 1500, new_instant)
                .delay(false, Duration::from_micros(0), 0, 1500, 1, old_instant)
                .is_none()
        );
        assert!(
            Pacer::new(rtt, 30000, 1500, new_instant)
                .delay(false, Duration::from_micros(0), 1600, 1500, 1, old_instant)
                .is_none()
        );
        assert!(
            Pacer::new(rtt, 30000, 1500, new_instant)
                .delay(
                    false,
                    Duration::from_micros(0),
                    1500,
                    1500,
                    3000,
                    old_instant
                )
                .is_none()
        );
    }

    #[test]
    fn derives_initial_capacity() {
        let window = 2_000_000;
        let mtu = 1500;
        let rtt = Duration::from_millis(50);
        let now = Instant::now();

        let pacer = Pacer::new(rtt, window, mtu, now);
        assert_eq!(
            pacer.capacity,
            (window as u128 * BURST_INTERVAL_NANOS / rtt.as_nanos()) as u64
        );
        assert_eq!(pacer.tokens, pacer.capacity);

        let pacer = Pacer::new(Duration::from_millis(0), window, mtu, now);
        assert_eq!(pacer.capacity, MAX_BURST_SIZE * mtu as u64);
        assert_eq!(pacer.tokens, pacer.capacity);

        let pacer = Pacer::new(rtt, 1, mtu, now);
        assert_eq!(pacer.capacity, MIN_BURST_SIZE * mtu as u64);
        assert_eq!(pacer.tokens, pacer.capacity);
    }

    #[test]
    fn adjusts_capacity() {
        let window = 2_000_000;
        let mtu = 1500;
        let rtt = Duration::from_millis(50);
        let now = Instant::now();

        let mut pacer = Pacer::new(rtt, window, mtu, now);
        assert_eq!(
            pacer.capacity,
            (window as u128 * BURST_INTERVAL_NANOS / rtt.as_nanos()) as u64
        );
        assert_eq!(pacer.tokens, pacer.capacity);
        let initial_tokens = pacer.tokens;

        pacer.delay(false, rtt, mtu as u64, mtu, window * 2, now);
        assert_eq!(
            pacer.capacity,
            (2 * window as u128 * BURST_INTERVAL_NANOS / rtt.as_nanos()) as u64
        );
        assert_eq!(pacer.tokens, initial_tokens);

        pacer.delay(false, rtt, mtu as u64, mtu, window / 2, now);
        assert_eq!(
            pacer.capacity,
            (window as u128 / 2 * BURST_INTERVAL_NANOS / rtt.as_nanos()) as u64
        );
        assert_eq!(pacer.tokens, initial_tokens / 2);

        pacer.delay(false, rtt, mtu as u64, mtu * 2, window, now);
        assert_eq!(
            pacer.capacity,
            (window as u128 * BURST_INTERVAL_NANOS / rtt.as_nanos()) as u64
        );

        pacer.delay(false, rtt, mtu as u64, 20_000, window, now);
        assert_eq!(pacer.capacity, 20_000_u64 * MIN_BURST_SIZE);
    }

    #[test]
    fn computes_pause_correctly() {
        let window = 2_000_000u64;
        let mtu = 1000;
        let rtt = Duration::from_millis(50);
        let old_instant = Instant::now();

        let mut pacer = Pacer::new(rtt, window, mtu, old_instant);
        let packet_capacity = pacer.capacity / mtu as u64;

        for _ in 0..packet_capacity {
            assert_eq!(
                pacer.delay(false, rtt, mtu as u64, mtu, window, old_instant),
                None,
                "When capacity is available packets should be sent immediately"
            );

            pacer.on_transmit(mtu);
        }

        let pace_duration = Duration::from_nanos((BURST_INTERVAL_NANOS * 4 / 5) as u64);

        assert_eq!(
            pacer
                .delay(false, rtt, mtu as u64, mtu, window, old_instant)
                .expect("Send must be delayed")
                .duration_since(old_instant),
            pace_duration
        );

        // Refill half of the tokens
        assert_eq!(
            pacer.delay(
                false,
                rtt,
                mtu as u64,
                mtu,
                window,
                old_instant + pace_duration / 2
            ),
            None
        );
        assert_eq!(pacer.tokens, pacer.capacity / 2);

        for _ in 0..packet_capacity / 2 {
            assert_eq!(
                pacer.delay(false, rtt, mtu as u64, mtu, window, old_instant),
                None,
                "When capacity is available packets should be sent immediately"
            );

            pacer.on_transmit(mtu);
        }

        // Refill all capacity by waiting more than the expected duration
        assert_eq!(
            pacer.delay(
                false,
                rtt,
                mtu as u64,
                mtu,
                window,
                old_instant + pace_duration * 3 / 2
            ),
            None
        );
        assert_eq!(pacer.tokens, pacer.capacity);
    }
}
