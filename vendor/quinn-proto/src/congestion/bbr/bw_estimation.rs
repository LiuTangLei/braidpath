//! Flight delivery sampling using the state saved with each transmitted packet.
//! See draft-cheng-iccrg-delivery-rate-estimation-02. This implements the sampling
//! model, not a BBR version upgrade. Recovery owns the snapshots; no packet map
//! or payload allocation is maintained by the controller.
use std::fmt::{Debug, Display, Formatter};

use super::min_max::MinMax;
use crate::congestion::PacketState;
use crate::{Duration, Instant};

#[derive(Clone, Copy, Debug)]
struct Sample {
    sent: Instant,
    delivered: u64,
    elapsed_ns: u64,
    app_limited: bool,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct BandwidthEstimation {
    total_acked: u64,
    acked_at_last_window: u64,
    clock_origin: Option<Instant>,
    // Keep the flight reference in the same units as PacketState. Packets
    // sent between ACKs can reuse both timestamps without converting them.
    delivered_at_ns: u64,
    first_sent_at_ns: u64,
    app_limited_until: Option<u64>,
    pending: Option<Sample>,
    sample_app_limited: Option<bool>,
    max_filter: MinMax,
}

impl BandwidthEstimation {
    pub(crate) fn on_sent(&mut self, now: Instant, in_flight: u64) -> PacketState {
        if in_flight == 0 || self.clock_origin.is_none() {
            self.clock_origin.get_or_insert(now);
            self.delivered_at_ns = self.clock(now);
            self.first_sent_at_ns = self.delivered_at_ns;
        }
        PacketState {
            delivered: self.total_acked,
            delivered_at_ns: self.delivered_at_ns,
            first_sent_at_ns: self.first_sent_at_ns,
            app_limited: self.app_limited_until.is_some(),
        }
    }

    pub(crate) fn on_app_limited(&mut self, in_flight: u64) {
        let until = self.total_acked.saturating_add(in_flight);
        self.app_limited_until = Some(self.app_limited_until.map_or(until, |old| old.max(until)));
    }

    pub(crate) fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        state: Option<PacketState>,
    ) {
        self.total_acked = self.total_acked.saturating_add(bytes);
        self.delivered_at_ns = self.clock(now);
        if let Some(state) = state {
            let sent_ns = self.clock(sent);
            // Select the most recent send-time reference within an ACK batch.
            // Reordered ACKs cannot move the next flight's send clock backwards.
            if state.delivered <= self.total_acked
                && sent <= now
                && state.first_sent_at_ns <= sent_ns
                && state.delivered_at_ns <= self.delivered_at_ns
                && self
                    .pending
                    .is_none_or(|old| (state.delivered, sent) >= (old.delivered, old.sent))
            {
                self.pending = Some(Sample {
                    sent,
                    delivered: state.delivered,
                    elapsed_ns: (sent_ns - state.first_sent_at_ns)
                        .max(self.delivered_at_ns - state.delivered_at_ns),
                    app_limited: state.app_limited,
                });
                self.first_sent_at_ns = self.first_sent_at_ns.max(sent_ns);
            }
        }
        if self
            .app_limited_until
            .is_some_and(|until| self.total_acked > until)
        {
            self.app_limited_until = None;
        }
    }

    // Relative nanoseconds keep the inline recovery snapshot at 32 bytes,
    // including its optional marker, without a per-packet heap allocation.
    fn clock(&self, at: Instant) -> u64 {
        at.saturating_duration_since(self.clock_origin.unwrap_or(at))
            .as_nanos()
            .min(u64::MAX as u128) as u64
    }

    /// Recovery passes only current-generation delivery to this sampler.
    pub(super) fn delivered_bytes(&self) -> u64 {
        self.total_acked
    }

    pub(crate) fn bytes_acked_this_window(&self) -> u64 {
        self.total_acked - self.acked_at_last_window
    }

    pub(crate) fn end_acks(&mut self, round: u64) {
        self.sample_app_limited = None;
        if let Some(sample) = self.pending.take() {
            let elapsed = Duration::from_nanos(sample.elapsed_ns);
            let delivered = self.total_acked - sample.delivered;
            if delivered > 0 {
                if let Some(rate) = Self::bw_from_delta(delivered, elapsed) {
                    self.sample_app_limited = Some(sample.app_limited);
                    // Lower busy samples age the filter; an application-limited
                    // sample may reveal more capacity but cannot lower the model.
                    if !sample.app_limited || rate > self.max_filter.get() {
                        self.max_filter.update_max(round, rate);
                    }
                }
            }
        }
        self.acked_at_last_window = self.total_acked;
    }

    pub(crate) fn sample_app_limited(&self) -> Option<bool> {
        self.sample_app_limited
    }

    pub(crate) fn get_estimate(&self) -> u64 {
        self.max_filter.get()
    }

    pub(crate) const fn bw_from_delta(bytes: u64, delta: Duration) -> Option<u64> {
        let nanos = delta.as_nanos();
        if nanos == 0 {
            return None;
        }
        let rate = bytes as u128 * 1_000_000_000 / nanos;
        Some(if rate > u64::MAX as u128 {
            u64::MAX
        } else {
            rate as u64
        })
    }
}

impl Display for BandwidthEstimation {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:.3} MB/s",
            self.get_estimate() as f32 / (1024 * 1024) as f32
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(
        estimate: &mut BandwidthEstimation,
        at: &mut Instant,
        duration: Duration,
        round: u64,
        limited: bool,
    ) {
        if limited {
            estimate.on_app_limited(0);
        }
        let sent = *at;
        let state = estimate.on_sent(sent, 0);
        *at += duration;
        estimate.on_ack(*at, sent, 1000, Some(state));
        estimate.end_acks(round);
    }

    #[test]
    fn lower_delivery_samples_expire_an_old_bandwidth_peak() {
        let mut estimate = BandwidthEstimation::default();
        let mut now = Instant::now();
        sample(&mut estimate, &mut now, Duration::from_millis(1), 1, false);
        assert_eq!(estimate.get_estimate(), 1_000_000);
        for round in 2..=12 {
            sample(
                &mut estimate,
                &mut now,
                Duration::from_millis(10),
                round,
                false,
            );
        }
        assert_eq!(estimate.get_estimate(), 100_000);
    }

    #[test]
    fn application_limited_samples_can_raise_but_not_lower_the_model() {
        let mut estimate = BandwidthEstimation::default();
        let mut now = Instant::now();
        sample(&mut estimate, &mut now, Duration::from_millis(10), 1, false);
        assert_eq!(estimate.get_estimate(), 100_000);
        sample(&mut estimate, &mut now, Duration::from_millis(1), 2, true);
        assert_eq!(estimate.get_estimate(), 1_000_000);
        for round in 3..=20 {
            sample(
                &mut estimate,
                &mut now,
                Duration::from_millis(100),
                round,
                true,
            );
        }
        assert_eq!(estimate.get_estimate(), 1_000_000);
    }

    #[test]
    fn a_stretched_ack_counts_the_entire_delivered_flight() {
        let mut estimate = BandwidthEstimation::default();
        let start = Instant::now();
        let mut flight = Vec::new();
        for index in 0..100 {
            let sent = start + Duration::from_millis(index);
            flight.push((sent, estimate.on_sent(sent, index * 1200)));
        }
        let ack = start + Duration::from_millis(200);
        for (sent, state) in flight {
            estimate.on_ack(ack, sent, 1200, Some(state));
        }
        assert_eq!(estimate.bytes_acked_this_window(), 120_000);
        estimate.end_acks(1);
        assert_eq!(estimate.get_estimate(), 600_000);
        assert_eq!(estimate.bytes_acked_this_window(), 0);
        assert!(estimate.pending.is_none());
    }

    #[test]
    fn reordered_batch_keeps_the_selected_interval_and_counts_every_byte() {
        let mut estimate = BandwidthEstimation::default();
        let start = Instant::now();
        let earlier = estimate.on_sent(start, 0);
        let sent = start + Duration::from_millis(10);
        let later = estimate.on_sent(sent, 1200);
        let ack = start + Duration::from_millis(20);
        estimate.on_ack(ack, sent, 1200, Some(later));
        let end = start + Duration::from_millis(30);
        estimate.on_ack(end, start, 1200, Some(earlier));
        estimate.end_acks(1);
        // Both packets contribute bytes, but the later send won selection.
        assert_eq!(estimate.get_estimate(), 120_000);
        let next = estimate.on_sent(end, 1200);
        assert_eq!(next.delivered, 2400);
        assert_eq!(next.delivered_at_ns, 30_000_000);
        assert_eq!(next.first_sent_at_ns, 10_000_000);
    }

    #[test]
    fn reordered_acks_and_idle_restart_keep_the_send_reference_valid() {
        let mut estimate = BandwidthEstimation::default();
        let start = Instant::now();
        let first = estimate.on_sent(start, 0);
        let later = start + Duration::from_millis(100);
        let second = estimate.on_sent(later, 1200);
        estimate.on_ack(
            later + Duration::from_millis(100),
            later,
            1200,
            Some(second),
        );
        estimate.end_acks(1);
        estimate.on_ack(later + Duration::from_millis(101), start, 1200, Some(first));
        estimate.end_acks(1);
        assert_eq!(estimate.first_sent_at_ns, estimate.clock(later));
        let restart = start + Duration::from_secs(60);
        let state = estimate.on_sent(restart, 0);
        assert_eq!(state.delivered_at_ns, estimate.clock(restart));
        assert_eq!(state.first_sent_at_ns, estimate.clock(restart));
        estimate.on_ack(
            restart + Duration::from_millis(100),
            restart,
            1200,
            Some(state),
        );
        estimate.end_acks(20);
        assert_eq!(estimate.get_estimate(), 12_000);
    }

    #[test]
    fn rate_conversion_handles_long_intervals_and_zero_clock_delta() {
        assert_eq!(
            BandwidthEstimation::bw_from_delta(u64::MAX, Duration::from_secs(u64::MAX)),
            Some(1)
        );
        assert_eq!(
            BandwidthEstimation::bw_from_delta(u64::MAX, Duration::from_nanos(1)),
            Some(u64::MAX)
        );
        assert_eq!(
            BandwidthEstimation::bw_from_delta(1200, Duration::ZERO),
            None
        );
    }
}
