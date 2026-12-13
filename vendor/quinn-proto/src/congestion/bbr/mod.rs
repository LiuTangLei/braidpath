use std::any::Any;
use std::fmt::Debug;
use std::sync::Arc;

use rand::{RngExt, SeedableRng};
use rand_pcg::Pcg32;

use crate::congestion::ControllerMetrics;
use crate::congestion::bbr::bw_estimation::BandwidthEstimation;
use crate::congestion::bbr::min_max::MinMax;
use crate::connection::RttEstimator;
use crate::{Duration, Instant};

use super::{BASE_DATAGRAM_SIZE, Controller, ControllerFactory};

mod bw_estimation;
mod min_max;

/// Experimental! Use at your own risk.
///
/// Aims for reduced buffer bloat and improved performance over high bandwidth-delay product networks.
/// Based on google's quiche implementation <https://source.chromium.org/chromium/chromium/src/+/master:net/third_party/quiche/src/quic/core/congestion_control/bbr_sender.cc>
/// of BBR <https://datatracker.ietf.org/doc/html/draft-cardwell-iccrg-bbr-congestion-control>.
/// More discussion and links at <https://groups.google.com/g/bbr-dev>.
#[derive(Debug, Clone)]
pub struct Bbr {
    config: Arc<BbrConfig>,
    current_mtu: u64,
    max_bandwidth: BandwidthEstimation,
    acked_bytes: u64,
    mode: Mode,
    loss_state: LossState,
    recovery_state: RecoveryState,
    recovery_window: u64,
    is_at_full_bandwidth: bool,
    pacing_gain: f32,
    high_gain: f32,
    drain_gain: f32,
    last_cycle_start: Option<Instant>,
    current_cycle_offset: u8,
    small_probe: bool,
    low_latency_startup: bool,
    init_cwnd: u64,
    min_cwnd: u64,
    exit_probe_rtt_at: Option<Instant>,
    probe_rtt_last_started_at: Option<Instant>,
    min_rtt: Duration,
    smoothed_rtt: Duration,
    startup_queued: bool,
    queued_flight_peak: u64,
    /// An empty, app-limited flight awaiting a fresh RTT after resuming.
    idle_restart: Option<Instant>,
    pacing_rate: u64,
    max_acked_packet_number: u64,
    max_sent_packet_number: u64,
    end_recovery_at_packet_number: u64,
    cwnd: u64,
    current_round_trip_end_packet_number: u64,
    round_count: u64,
    bw_at_last_round: u64,
    round_wo_bw_gain: u64,
    ack_aggregation: AckAggregationState,
    random_number_generator: Pcg32,
}

impl Bbr {
    /// Construct a state using the given `config` and current time `now`
    pub fn new(config: Arc<BbrConfig>, current_mtu: u16) -> Self {
        let initial_window = config.initial_window;
        Self {
            config,
            current_mtu: current_mtu as u64,
            max_bandwidth: BandwidthEstimation::default(),
            acked_bytes: 0,
            mode: Mode::Startup,
            loss_state: Default::default(),
            recovery_state: RecoveryState::NotInRecovery,
            recovery_window: 0,
            is_at_full_bandwidth: false,
            pacing_gain: K_DEFAULT_HIGH_GAIN,
            high_gain: K_DEFAULT_HIGH_GAIN,
            drain_gain: 1.0 / K_DEFAULT_HIGH_GAIN,
            last_cycle_start: None,
            current_cycle_offset: 0,
            small_probe: false,
            low_latency_startup: false,
            init_cwnd: initial_window,
            min_cwnd: calculate_min_window(current_mtu as u64),
            exit_probe_rtt_at: None,
            probe_rtt_last_started_at: None,
            min_rtt: Default::default(),
            smoothed_rtt: Duration::ZERO,
            startup_queued: false,
            queued_flight_peak: 0,
            idle_restart: None,
            pacing_rate: 0,
            max_acked_packet_number: 0,
            max_sent_packet_number: 0,
            end_recovery_at_packet_number: 0,
            cwnd: initial_window,
            current_round_trip_end_packet_number: 0,
            round_count: 0,
            bw_at_last_round: 0,
            round_wo_bw_gain: 0,
            ack_aggregation: AckAggregationState::default(),
            random_number_generator: Pcg32::from_rng(&mut rand::rng()),
        }
    }

    fn enter_startup_mode(&mut self) {
        self.mode = Mode::Startup;
        self.pacing_gain = self.high_gain;
    }

    fn enter_probe_bandwidth_mode(&mut self, now: Instant) {
        self.mode = Mode::ProbeBw;
        self.last_cycle_start = Some(now);
        // Pick a random offset for the gain cycle out of {0, 2..7} range. 1 is
        // excluded because in that case increased gain and decreased gain would not
        // follow each other.
        let mut rand_index = self
            .random_number_generator
            .random_range(0..K_PACING_GAIN.len() as u8 - 1);
        if rand_index >= 1 {
            rand_index += 1;
        }
        self.current_cycle_offset = rand_index;
        self.pacing_gain = self.cycle_gain();
    }

    fn cycle_gain(&self) -> f32 {
        let gain = K_PACING_GAIN[self.current_cycle_offset as usize];
        // A short queue may overflow on every high-gain round. Halve both
        // excursions until the path or its minimum RTT is probed again.
        if self.small_probe {
            (1.0 + gain) * 0.5
        } else {
            gain
        }
    }

    fn update_recovery_state(&mut self, is_round_start: bool) {
        // Exit recovery when there are no losses for a round.
        if self.loss_state.has_losses() {
            self.end_recovery_at_packet_number = self.max_sent_packet_number;
        }
        match self.recovery_state {
            // Enter conservation on the first loss.
            RecoveryState::NotInRecovery if self.loss_state.has_losses() => {
                self.recovery_state = RecoveryState::Conservation;
                // This will cause the |recovery_window| to be set to the
                // correct value in CalculateRecoveryWindow().
                self.recovery_window = 0;
                // Since the conservation phase is meant to be lasting for a whole
                // round, extend the current round as if it were started right now.
                self.current_round_trip_end_packet_number = self.max_sent_packet_number;
            }
            RecoveryState::Growth | RecoveryState::Conservation => {
                if self.recovery_state == RecoveryState::Conservation && is_round_start {
                    self.recovery_state = RecoveryState::Growth;
                }
                // Exit recovery if appropriate.
                if !self.loss_state.has_losses()
                    && self.max_acked_packet_number > self.end_recovery_at_packet_number
                {
                    self.recovery_state = RecoveryState::NotInRecovery;
                }
            }
            _ => {}
        }
    }

    fn update_gain_cycle_phase(&mut self, now: Instant, in_flight: u64, bytes_acked: u64) {
        // After a delay increase a reduced rate can still leave more than
        // the old BDP in flight, even on an empty link. Give a small flight
        // one current RTT to probe and one to drain before using the amount
        // the low rate itself sustains as the drain threshold.
        let delayed = self.cwnd <= self.init_cwnd
            && self.smoothed_rtt > self.min_rtt * 2
            && !self.small_probe
            && !self.recovery_state.in_recovery();
        let cycle_rtt = if delayed {
            self.smoothed_rtt
        } else {
            self.min_rtt
        };
        let elapsed = self
            .last_cycle_start
            .map_or(Duration::ZERO, |last| now.duration_since(last));
        let mut should_advance_gain_cycling = elapsed > cycle_rtt;
        // If the pacing gain is above 1.0, the connection is trying to probe the
        // bandwidth by increasing the number of bytes in flight to at least
        // pacing_gain * BDP.  Make sure that it actually reaches the target, as
        // long as there are no losses suggesting that the buffers are not able to
        // hold that much. Recovery has already removed this ACK batch from
        // the flight. Include the delivered bytes when checking the probe
        // target, but use only the remaining flight to judge draining.
        if self.pacing_gain > 1.0
            && !self.loss_state.has_losses()
            && in_flight.saturating_add(bytes_acked) < self.get_target_cwnd(self.pacing_gain)
        {
            should_advance_gain_cycling = false;
        }

        if self.pacing_gain < 1.0 {
            let target = self.get_target_cwnd(1.0);
            if in_flight <= target {
                should_advance_gain_cycling = true;
            } else if should_advance_gain_cycling {
                // A busy reverse link can keep ACKs in transit even after
                // the forward queue drains. After four current RTTs at low
                // gain, tolerate one packet of rounding in the estimated
                // flight, only when this ACK delivered at least that excess.
                let limit = if delayed {
                    self.init_cwnd
                } else if !self.small_probe
                    && !self.recovery_state.in_recovery()
                    && !self.loss_state.has_losses()
                    && elapsed >= self.smoothed_rtt * 4
                {
                    target.saturating_add(bytes_acked.min(self.current_mtu))
                } else {
                    return;
                };
                let low_flight = (self.max_bandwidth.get_estimate() as f64
                    * self.smoothed_rtt.as_secs_f64()
                    * f64::from(self.pacing_gain)) as u64;
                if in_flight > low_flight.min(limit) {
                    return;
                }
            }
        }

        if should_advance_gain_cycling {
            let next_offset = (self.current_cycle_offset + 1) % K_PACING_GAIN.len() as u8;
            self.current_cycle_offset = next_offset;
            self.last_cycle_start = Some(now);
            self.pacing_gain = self.cycle_gain();
        }
    }

    fn maybe_exit_startup_or_drain(&mut self, now: Instant, in_flight: u64) {
        if self.mode == Mode::Startup && self.is_at_full_bandwidth {
            self.mode = Mode::Drain;
            self.pacing_gain = self.drain_gain;
        }
        if self.mode == Mode::Drain && in_flight <= self.get_target_cwnd(1.0) {
            self.enter_probe_bandwidth_mode(now);
        }
    }

    fn is_min_rtt_expired(&self, now: Instant, app_limited: bool) -> bool {
        !app_limited
            && self
                .probe_rtt_last_started_at
                .map(|last| now.saturating_duration_since(last) > Duration::from_secs(10))
                .unwrap_or(true)
    }

    fn maybe_enter_or_exit_probe_rtt(
        &mut self,
        now: Instant,
        is_round_start: bool,
        bytes_in_flight: u64,
        app_limited: bool,
    ) {
        let min_rtt_expired = self.is_min_rtt_expired(now, app_limited);
        if min_rtt_expired && self.mode != Mode::ProbeRtt {
            self.mode = Mode::ProbeRtt;
            self.small_probe = false;
            self.startup_queued = false;
            self.queued_flight_peak = 0;
            self.pacing_gain = 1.0;
            // Do not decide on the time to exit ProbeRtt until the
            // |bytes_in_flight| is at the target small value.
            self.exit_probe_rtt_at = None;
            self.probe_rtt_last_started_at = Some(now);
        }

        if self.mode == Mode::ProbeRtt {
            match self.exit_probe_rtt_at {
                None => {
                    // If the window has reached the appropriate size, schedule exiting
                    // ProbeRtt.  The CWND during ProbeRtt is
                    // kMinimumCongestionWindow, but we allow an extra packet since QUIC
                    // checks CWND before sending a packet.
                    if bytes_in_flight < self.get_probe_rtt_cwnd() + self.current_mtu {
                        const K_PROBE_RTT_TIME: Duration = Duration::from_millis(200);
                        self.exit_probe_rtt_at = Some(now + K_PROBE_RTT_TIME);
                    }
                }
                Some(exit_time) if is_round_start && now >= exit_time => {
                    if !self.is_at_full_bandwidth {
                        self.enter_startup_mode();
                    } else {
                        self.enter_probe_bandwidth_mode(now);
                    }
                }
                Some(_) => {}
            }
        }
    }

    fn startup_window(&self) -> u64 {
        if self.low_latency_startup {
            self.config
                .initial_window
                .clamp(self.min_cwnd, 10 * self.current_mtu)
        } else {
            self.init_cwnd
        }
    }

    fn get_target_cwnd(&self, gain: f32) -> u64 {
        let bw = self.max_bandwidth.get_estimate();
        let bdp = self.min_rtt.as_micros() as u64 * bw;
        let bdpf = bdp as f64;
        let cwnd = ((gain as f64 * bdpf) / 1_000_000f64) as u64;
        // BDP estimate will be zero if no bandwidth samples are available yet.
        if cwnd == 0 {
            return if self.mode == Mode::Startup {
                self.startup_window()
            } else {
                self.init_cwnd
            };
        }
        cwnd.max(self.min_cwnd)
    }

    fn get_probe_rtt_cwnd(&self) -> u64 {
        const K_MODERATE_PROBE_RTT_MULTIPLIER: f32 = 0.75;
        if PROBE_RTT_BASED_ON_BDP {
            return self.get_target_cwnd(K_MODERATE_PROBE_RTT_MULTIPLIER);
        }
        self.min_cwnd
    }

    fn calculate_pacing_rate(&mut self) {
        let bw = self.max_bandwidth.get_estimate();
        if bw == 0 {
            return;
        }
        let target_rate = (bw as f64 * self.pacing_gain as f64) as u64;
        if self.is_at_full_bandwidth {
            self.pacing_rate = target_rate;
            return;
        }
        // Keep probing while the round is still growing, but avoid driving
        // an already queued flight at the full startup gain.
        if self.startup_queued {
            self.pacing_rate = (bw as f64 * K_PACING_GAIN[0] as f64) as u64;
            return;
        }

        // Without queue pressure, preserve startup pacing across sample noise.
        if self.pacing_rate < target_rate {
            self.pacing_rate = target_rate;
        }
    }

    fn calculate_cwnd(&mut self, bytes_acked: u64, excess_acked: u64) {
        if self.mode == Mode::ProbeRtt {
            return;
        }
        let target_window = if self.is_at_full_bandwidth {
            // Add the max recently measured ack aggregation to CWND.
            let mut target =
                self.get_target_cwnd(K_CWND_GAIN) + self.ack_aggregation.max_ack_height.get();
            // A minimum RTT measured before a delay increase can leave
            // less than one ACK interval in flight. That limits delivery
            // and shrinks the next bandwidth estimate even without loss.
            // Allow one probe over the smoothed RTT, capped at the initial
            // window. On loss or during drain keep only the timer floor.
            if target < self.init_cwnd {
                let mut interval = crate::TIMER_GRANULARITY.as_secs_f64();
                if self.mode == Mode::ProbeBw
                    && !self.small_probe
                    && !self.recovery_state.in_recovery()
                {
                    interval =
                        interval.max(self.smoothed_rtt.as_secs_f64() * f64::from(K_PACING_GAIN[0]));
                }
                let flight = (self.max_bandwidth.get_estimate() as f64 * interval) as u64;
                target = target.max(flight.min(self.init_cwnd));
            }
            target
        } else {
            // Acknowledgements lag acceleration by a flight. Leave room for
            // one bandwidth probe plus the observed ACK burst without
            // growing a second probe's worth of unmeasured queue.
            self.get_target_cwnd(K_PACING_GAIN[0]) + excess_acked
        };
        // Instead of immediately setting the target CWND as the new one, BBR grows
        // the CWND towards |target_window| by only increasing it |bytes_acked| at a
        // time.
        if self.is_at_full_bandwidth {
            self.cwnd = target_window.min(self.cwnd + bytes_acked);
        } else if self.acked_bytes < self.init_cwnd {
            // A bounded first flight retains the configured ACK growth budget.
            self.cwnd += bytes_acked;
        } else {
            // A compressed ACK must neither overshoot the target nor shrink
            // a window already earned during startup.
            self.cwnd = self.cwnd.max(target_window.min(self.cwnd + bytes_acked));
        }

        // Enforce the limits on the congestion window.
        if self.cwnd < self.min_cwnd {
            self.cwnd = self.min_cwnd;
        }
    }

    fn calculate_recovery_window(&mut self, bytes_acked: u64, bytes_lost: u64, in_flight: u64) {
        if !self.recovery_state.in_recovery() {
            return;
        }
        // Set up the initial recovery window.
        if self.recovery_window == 0 {
            self.recovery_window = self.min_cwnd.max(in_flight + bytes_acked);
            return;
        }

        // Remove losses from the recovery window, while accounting for a potential
        // integer underflow.
        if self.recovery_window >= bytes_lost {
            self.recovery_window -= bytes_lost;
        } else {
            // k_max_segment_size = current_mtu
            self.recovery_window = self.current_mtu;
        }
        // In CONSERVATION mode, just subtracting losses is sufficient.  In GROWTH,
        // release additional |bytes_acked| to achieve a slow-start-like behavior.
        if self.recovery_state == RecoveryState::Growth {
            self.recovery_window += bytes_acked;
        }

        // Sanity checks.  Ensure that we always allow to send at least an MSS or
        // |bytes_acked| in response, whichever is larger.
        self.recovery_window = self
            .recovery_window
            .max(in_flight + bytes_acked)
            .max(self.min_cwnd);
    }

    /// <https://datatracker.ietf.org/doc/html/draft-cardwell-iccrg-bbr-congestion-control#section-4.3.2.2>
    fn check_if_full_bw_reached(&mut self, app_limited: bool) {
        // A striped writer can run out of local records between bursts even
        // with more than a full pipe still in flight. Do not let that marker
        // mask a delivery plateau while the path is building a queue.
        let bw = self.max_bandwidth.get_estimate();
        let peak = std::mem::take(&mut self.queued_flight_peak);
        let queued_flight = bw > 0 && peak >= self.get_target_cwnd(K_PACING_GAIN[0]);
        if app_limited && !queued_flight {
            return;
        }
        let target = (self.bw_at_last_round as f64 * K_STARTUP_GROWTH_TARGET as f64) as u64;
        if bw >= target {
            self.bw_at_last_round = bw;
            self.round_wo_bw_gain = 0;
            self.ack_aggregation.max_ack_height.reset();
            return;
        }

        self.round_wo_bw_gain += 1;
        if queued_flight
            || self.round_wo_bw_gain >= K_ROUND_TRIPS_WITHOUT_GROWTH_BEFORE_EXITING_STARTUP as u64
            || (self.recovery_state.in_recovery())
        {
            self.is_at_full_bandwidth = true;
        }
    }
}

impl Controller for Bbr {
    fn on_sent(&mut self, _now: Instant, _bytes: u64, last_packet_number: u64) {
        self.max_sent_packet_number = last_packet_number;
    }

    fn on_packet_sent(&mut self, now: Instant, in_flight: u64) -> Option<super::PacketState> {
        let state = self.max_bandwidth.on_sent(now, in_flight);
        if in_flight == 0 && state.app_limited {
            self.idle_restart = Some(now);
        }
        Some(state)
    }

    fn on_packet_acked(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        state: Option<super::PacketState>,
    ) {
        self.max_bandwidth.on_ack(now, sent, bytes, state);
    }

    fn on_app_limited(&mut self, in_flight: u64) {
        self.max_bandwidth.on_app_limited(in_flight);
    }

    fn on_rtt_sample(&mut self, now: Instant, sent: Instant, sample: Duration) {
        if sample.is_zero() || sent >= now {
            return;
        }
        // The connection updates its RTT estimator *after* on_end_acks.
        // Seed startup with the first measured flight instead of the
        // estimator's initial guess, at most one initial window per tick.
        if self.mode == Mode::Startup && self.pacing_rate == 0 {
            self.pacing_rate = BandwidthEstimation::bw_from_delta(
                self.startup_window(),
                sample.max(crate::TIMER_GRANULARITY),
            )
            .unwrap();
        }
        if self.idle_restart.is_some_and(|resumed| sent >= resumed) {
            // Consume this opportunity even before expiry or during ProbeRtt.
            // A later busy flight must not inherit an old idle exemption.
            self.idle_restart = None;
            if self.mode != Mode::ProbeRtt {
                // Natural draining already provided a fresh observation. Only
                // refresh the probe clock, preserving the RTT filter and cwnd.
                self.probe_rtt_last_started_at = Some(now);
            }
        }
    }

    fn on_path_change(&mut self) {
        self.loss_state.reset();
        self.small_probe = false;
        self.idle_restart = None;
        self.startup_queued = false;
        self.queued_flight_peak = 0;
    }

    fn on_low_latency_mode(&mut self) {
        if self.low_latency_startup {
            return;
        }
        self.low_latency_startup = true;
        if self.mode == Mode::Startup {
            // Authentication can finish before any application data was sent.
            // Bound that first flight without resetting measured delivery or
            // inferring a rate from the initial RTT guess. ACKs may grow it.
            self.cwnd = self.cwnd.clamp(self.min_cwnd, self.startup_window());
        }
    }

    fn on_ack(
        &mut self,
        now: Instant,
        _sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.acked_bytes += bytes;
        self.smoothed_rtt = rtt.get();
        if self.mode == Mode::Startup {
            self.startup_queued = self.acked_bytes >= self.startup_window()
                && self.smoothed_rtt.saturating_sub(rtt.min())
                    >= (rtt.min() / 4).max(Duration::from_millis(10));
        }
        if self.min_rtt.is_zero() {
            self.min_rtt = rtt.min();
            self.probe_rtt_last_started_at = Some(now);
        } else if self.min_rtt != rtt.min()
            && (self.min_rtt > rtt.min() || self.is_min_rtt_expired(now, app_limited))
        {
            self.min_rtt = rtt.min();
        }
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        let bytes_acked = self.max_bandwidth.bytes_acked_this_window();
        self.max_bandwidth.end_acks(self.round_count);
        let sample_app_limited = self
            .max_bandwidth
            .sample_app_limited()
            .unwrap_or(app_limited);
        let excess_acked = self.ack_aggregation.update_ack_aggregation_bytes(
            bytes_acked,
            now,
            self.round_count,
            self.max_bandwidth.get_estimate(),
        );
        if let Some(largest_acked_packet) = largest_packet_num_acked {
            self.max_acked_packet_number = largest_acked_packet;
        }

        let mut is_round_start = false;
        if bytes_acked > 0 {
            is_round_start =
                self.max_acked_packet_number > self.current_round_trip_end_packet_number;
            if is_round_start {
                self.current_round_trip_end_packet_number = self.max_sent_packet_number;
                self.round_count += 1;
            }
        }

        self.update_recovery_state(is_round_start);

        // Require measured delivery plus at least 2% of the window and four
        // full packets' worth of loss between ACK batches. A short queue can
        // overflow before the initial window has all been acknowledged.
        let burst_loss = self.loss_state.lost_bytes >= self.min_cwnd
            && self.loss_state.lost_bytes >= self.cwnd.div_ceil(50)
            && self.max_bandwidth.get_estimate() > 0;
        if burst_loss && self.mode != Mode::ProbeRtt {
            self.small_probe = true;
        }

        if self.mode == Mode::ProbeBw {
            self.update_gain_cycle_phase(now, in_flight, bytes_acked);
        }

        if self.mode == Mode::Startup {
            // Round boundaries can coincide with a drained writer. Compare
            // this round's queued flight with the latest BDP at its end.
            if self.startup_queued && bytes_acked > 0 {
                self.queued_flight_peak = self.queued_flight_peak.max(in_flight);
            }
            // A burst can fall between round boundaries while a striped
            // sender is app-limited. Drain without waiting for a new round.
            if burst_loss {
                self.is_at_full_bandwidth = true;
            } else if is_round_start {
                self.check_if_full_bw_reached(sample_app_limited);
            }
        }

        self.maybe_exit_startup_or_drain(now, in_flight);

        self.maybe_enter_or_exit_probe_rtt(now, is_round_start, in_flight, app_limited);

        // After the model is updated, recalculate the pacing rate and congestion window.
        self.calculate_pacing_rate();
        self.calculate_cwnd(bytes_acked, excess_acked);
        self.calculate_recovery_window(bytes_acked, self.loss_state.lost_bytes, in_flight);

        self.loss_state.reset();
    }

    fn on_congestion_event(
        &mut self,
        _now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.loss_state.lost_bytes += lost_bytes;
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.current_mtu = new_mtu as u64;
        self.min_cwnd = calculate_min_window(self.current_mtu);
        self.init_cwnd = self.config.initial_window.max(self.min_cwnd);
        self.cwnd = self.cwnd.max(self.min_cwnd);
    }

    fn window(&self) -> u64 {
        if self.mode == Mode::ProbeRtt {
            return self.get_probe_rtt_cwnd();
        } else if self.recovery_state.in_recovery() && self.mode != Mode::Startup {
            return self.cwnd.min(self.recovery_window);
        }
        self.cwnd
    }

    fn pacing_rate(&self) -> Option<u64> {
        (self.pacing_rate > 0).then_some(self.pacing_rate)
    }

    fn is_probing_rtt(&self) -> bool {
        self.mode == Mode::ProbeRtt
    }

    fn metrics(&self) -> ControllerMetrics {
        ControllerMetrics {
            congestion_window: self.window(),
            ssthresh: None,
            pacing_rate: Some(self.pacing_rate * 8),
        }
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        if self.low_latency_startup {
            self.startup_window()
        } else {
            self.config.initial_window
        }
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

/// Configuration for the [`Bbr`] congestion controller
#[derive(Debug, Clone)]
pub struct BbrConfig {
    initial_window: u64,
}

impl BbrConfig {
    /// Default limit on the amount of outstanding data in bytes.
    ///
    /// Recommended value: `min(10 * max_datagram_size, max(2 * max_datagram_size, 14720))`
    pub fn initial_window(&mut self, value: u64) -> &mut Self {
        self.initial_window = value;
        self
    }
}

impl Default for BbrConfig {
    fn default() -> Self {
        Self {
            initial_window: K_MAX_INITIAL_CONGESTION_WINDOW * BASE_DATAGRAM_SIZE,
        }
    }
}

impl ControllerFactory for BbrConfig {
    fn build(self: Arc<Self>, _now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(Bbr::new(self, current_mtu))
    }
}

#[derive(Debug, Default, Copy, Clone)]
struct AckAggregationState {
    max_ack_height: MinMax,
    aggregation_epoch_start_time: Option<Instant>,
    aggregation_epoch_bytes: u64,
}

impl AckAggregationState {
    fn update_ack_aggregation_bytes(
        &mut self,
        newly_acked_bytes: u64,
        now: Instant,
        round: u64,
        max_bandwidth: u64,
    ) -> u64 {
        // Compute how many bytes are expected to be delivered, assuming max
        // bandwidth is correct.
        let expected_bytes_acked = (u128::from(max_bandwidth)
            * now
                .saturating_duration_since(self.aggregation_epoch_start_time.unwrap_or(now))
                .as_micros()
            / 1_000_000)
            .min(u128::from(u64::MAX)) as u64;

        // Reset the current aggregation epoch as soon as the ack arrival rate is
        // less than or equal to the max bandwidth.
        if self.aggregation_epoch_bytes <= expected_bytes_acked {
            // Reset to start measuring a new aggregation epoch.
            self.aggregation_epoch_bytes = newly_acked_bytes;
            self.aggregation_epoch_start_time = Some(now);
            self.max_ack_height.update_max(round, 0);
            return 0;
        }

        // Compute how many extra bytes were delivered vs max bandwidth.
        // Include the bytes most recently acknowledged to account for stretch acks.
        self.aggregation_epoch_bytes += newly_acked_bytes;
        let diff = self.aggregation_epoch_bytes - expected_bytes_acked;
        self.max_ack_height.update_max(round, diff);
        diff
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum Mode {
    // Startup phase of the connection.
    Startup,
    // After achieving the highest possible bandwidth during the startup, lower
    // the pacing rate in order to drain the queue.
    Drain,
    // Cruising mode.
    ProbeBw,
    // Temporarily slow down sending in order to empty the buffer and measure
    // the real minimum RTT.
    ProbeRtt,
}

// Indicates how the congestion control limits the amount of bytes in flight.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum RecoveryState {
    // Do not limit.
    NotInRecovery,
    // Allow an extra outstanding byte for each byte acknowledged.
    Conservation,
    // Allow two extra outstanding bytes for each byte acknowledged (slow
    // start).
    Growth,
}

impl RecoveryState {
    pub(super) fn in_recovery(&self) -> bool {
        !matches!(self, Self::NotInRecovery)
    }
}

#[derive(Debug, Clone, Default)]
struct LossState {
    lost_bytes: u64,
}

impl LossState {
    pub(super) fn reset(&mut self) {
        self.lost_bytes = 0;
    }

    pub(super) fn has_losses(&self) -> bool {
        self.lost_bytes != 0
    }
}

fn calculate_min_window(current_mtu: u64) -> u64 {
    4 * current_mtu
}

// STARTUP pacing gain, equal to 2/ln(2).
const K_DEFAULT_HIGH_GAIN: f32 = 2.885;
const K_CWND_GAIN: f32 = 2.0;
// The cycle of gains used during the ProbeBw stage.
const K_PACING_GAIN: [f32; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];

const K_STARTUP_GROWTH_TARGET: f32 = 1.25;
const K_ROUND_TRIPS_WITHOUT_GROWTH_BEFORE_EXITING_STARTUP: u8 = 3;

// Do not allow initial congestion window to be greater than 200 packets.
const K_MAX_INITIAL_CONGESTION_WINDOW: u64 = 200;

const PROBE_RTT_BASED_ON_BDP: bool = true;

#[cfg(test)]
mod regression_tests {
    use super::*;

    #[test]
    fn delayed_ack_batches_do_not_collapse_a_busy_path() {
        delayed_ack_batches(100, 1, 5, 240_000);
        delayed_ack_batches(1500, 3, 11, 12_500);
    }

    fn delayed_ack_batches(min_us: u64, first_ms: u64, delayed_ms: u64, bytes_per_ms: u64) {
        let mut bbr = Bbr::new(Arc::new(BbrConfig::default()), 1452);
        let mut now = Instant::now();
        let mut rtt = RttEstimator::new(Duration::from_micros(min_us));
        rtt.update(Duration::ZERO, Duration::from_micros(min_us));
        bbr.mode = Mode::ProbeBw;
        bbr.is_at_full_bandwidth = true;
        bbr.current_cycle_offset = 2;
        bbr.pacing_gain = 1.0;
        bbr.last_cycle_start = Some(now);

        // A busy sender drains a window per ACK batch. Scheduling delays
        // grow after eight rounds without any congestion signal.
        for n in 1..=128 {
            let sent = now;
            let bytes = bbr.window();
            let delay = Duration::from_millis(if n <= 8 { first_ms } else { delayed_ms })
                .max(Duration::from_micros((bytes * 1000).div_ceil(bytes_per_ms)));
            let state = bbr.on_packet_sent(sent, 0);
            bbr.on_sent(sent, bytes, n);
            now += delay;
            bbr.on_packet_acked(now, sent, bytes, state);
            bbr.on_ack(now, sent, bytes, false, &rtt);
            bbr.on_end_acks(now, 0, false, Some(n));
            rtt.update(Duration::ZERO, delay);
        }
        assert_eq!(rtt.min(), Duration::from_micros(min_us));
        let required = (bytes_per_ms * delayed_ms).min(bbr.init_cwnd);
        assert!(
            bbr.window() >= required,
            "window {} below {required}",
            bbr.window()
        );
    }

    #[test]
    fn delayed_ack_allowance_respects_drain_loss_and_recovery() {
        let mut bbr = Bbr::new(Arc::new(BbrConfig::default()), 1200);
        let sent = Instant::now();
        let state = bbr.on_packet_sent(sent, 0);
        bbr.on_packet_acked(sent + Duration::from_millis(10), sent, 100_000, state);
        bbr.max_bandwidth.end_acks(1);
        bbr.is_at_full_bandwidth = true;
        bbr.min_rtt = Duration::from_millis(2);
        bbr.smoothed_rtt = Duration::from_millis(12);
        for (mode, burst, recovery) in [
            (Mode::Drain, false, RecoveryState::NotInRecovery),
            (Mode::ProbeBw, true, RecoveryState::NotInRecovery),
            (Mode::ProbeBw, false, RecoveryState::Growth),
        ] {
            bbr.mode = mode;
            bbr.small_probe = burst;
            bbr.recovery_state = recovery;
            bbr.calculate_cwnd(100_000, 0);
            assert_eq!(bbr.cwnd, 40_000);
        }
        bbr.recovery_state = RecoveryState::NotInRecovery;
        bbr.calculate_cwnd(10_000, 0);
        assert_eq!(bbr.window(), 50_000);
        bbr.calculate_cwnd(100_000, 0);
        assert_eq!(bbr.window(), 150_000);
    }

    #[test]
    fn sub_tick_rtt_retains_one_tick_of_delivery_without_enlarging_probes() {
        let mut bbr = Bbr::new(Arc::new(BbrConfig::default()), 1200);
        let sent = Instant::now();
        let state = bbr.on_packet_sent(sent, 0);
        bbr.on_packet_acked(sent + Duration::from_millis(1), sent, 64_000, state);
        bbr.max_bandwidth.end_acks(1);
        bbr.is_at_full_bandwidth = true;
        bbr.mode = Mode::ProbeBw;
        bbr.min_rtt = Duration::from_micros(5);
        bbr.calculate_cwnd(1200, 0);
        assert_eq!(bbr.window(), 64_000);
        bbr.mode = Mode::ProbeRtt;
        assert_eq!(bbr.window(), bbr.min_cwnd);
        bbr.mode = Mode::ProbeBw;
        bbr.min_rtt = Duration::from_millis(20);
        bbr.calculate_cwnd(1200, 0);
        assert_eq!(bbr.window(), 65_200, "growth remains ACK-clocked");
    }

    #[test]
    fn native_rtt_probe_hint_tracks_the_actual_controller_phase() {
        let mut controller = Bbr::new(Arc::new(BbrConfig::default()), 1200);
        assert!(!controller.is_probing_rtt());
        controller.mode = Mode::ProbeRtt;
        assert!(controller.is_probing_rtt());
        controller.mode = Mode::ProbeBw;
        assert!(!controller.is_probing_rtt());
    }

    #[test]
    fn queued_full_flights_exit_startup_even_between_writer_bursts() {
        let mut controller = Bbr::new(Arc::new(BbrConfig::default()), 1200);
        let mut rtt = RttEstimator::new(Duration::from_millis(80));
        rtt.update(Duration::ZERO, Duration::from_millis(80));
        let start = Instant::now();
        let bytes = controller.init_cwnd;
        let mut round = |number, flight, rtt: &RttEstimator| {
            let sent = start + Duration::from_millis(number * 200);
            controller.on_app_limited(0);
            let state = controller.on_packet_sent(sent, 0);
            controller.on_sent(sent, bytes, number);
            let now = sent + rtt.get();
            controller.on_packet_acked(now, sent, bytes, state);
            controller.on_ack(now, sent, bytes, true, rtt);
            controller.on_end_acks(now, flight, true, Some(number));
            if number == 2 {
                assert_eq!(controller.pacing_rate(), Some(3_750_000));
            }
            controller.mode
        };
        // An unqueued burst, or RTT growth with a nearly empty flight, is
        // insufficient to conclude that the link is full.
        assert_eq!(round(1, 2 * bytes, &rtt), Mode::Startup);
        rtt.update(Duration::ZERO, Duration::from_millis(320));
        assert_eq!(round(2, 1200, &rtt), Mode::Startup);
        assert_eq!(round(3, 2 * bytes, &rtt), Mode::Startup);
        assert_eq!(round(4, 2 * bytes, &rtt), Mode::Drain);
    }

    #[test]
    fn low_latency_startup_keeps_ack_growth_and_repeated_hints_are_idempotent() {
        let mut bbr = Bbr::new(Arc::new(BbrConfig::default()), 1200);
        assert_eq!(bbr.window(), 240_000);
        bbr.on_low_latency_mode();
        assert_eq!(bbr.window(), 12_000);
        assert_eq!(bbr.initial_window(), 12_000);
        assert_eq!(bbr.pacing_rate(), None, "no guessed startup rate");

        let sent = Instant::now();
        let delay = Duration::from_millis(27);
        let now = sent + delay;
        let rtt = RttEstimator::new(Duration::from_millis(333));
        let mut packets = Vec::new();
        for number in 0..6 {
            let state = bbr.on_packet_sent(sent, number * 1200);
            bbr.on_sent(sent, 1200, number);
            packets.push(state);
        }
        for state in packets {
            bbr.on_packet_acked(now, sent, 1200, state);
            bbr.on_ack(now, sent, 1200, false, &rtt);
        }
        bbr.on_rtt_sample(now, sent, delay);
        bbr.on_end_acks(now, 0, false, Some(5));
        let grown = bbr.window();
        let pace = bbr.pacing_rate();
        assert!(grown > 12_000);
        assert!(pace.is_some());
        bbr.on_low_latency_mode();
        assert_eq!(bbr.window(), grown);
        assert_eq!(bbr.pacing_rate(), pace);

        bbr.on_mtu_update(1452);
        assert_eq!(bbr.initial_window(), 14_520);
        assert_eq!(bbr.init_cwnd, 240_000, "retain the mature model bound");
        assert_eq!(bbr.window(), grown);
        let mut inherited = bbr.clone();
        inherited.on_path_change();
        inherited.on_low_latency_mode();
        assert_eq!(inherited.window(), grown);
        assert_eq!(inherited.initial_window(), 14_520);
    }

    #[test]
    fn low_latency_startup_respects_config_minimum_and_mature_windows() {
        for (configured, expected) in [(9000, 9000), (240_000, 12_000), (1200, 4800)] {
            let mut config = BbrConfig::default();
            config.initial_window(configured);
            let mut bbr = Bbr::new(Arc::new(config), 1200);
            bbr.on_low_latency_mode();
            assert_eq!(bbr.initial_window(), expected);
            assert_eq!(bbr.window(), expected);
            bbr.on_mtu_update(9000);
            assert_eq!(bbr.initial_window(), configured.clamp(36_000, 90_000));
            assert!(bbr.window() >= 36_000);
        }

        let mut mature = Bbr::new(Arc::new(BbrConfig::default()), 1200);
        let sent = Instant::now();
        let state = mature.on_packet_sent(sent, 0);
        mature.on_packet_acked(sent + Duration::from_millis(10), sent, 100_000, state);
        mature.max_bandwidth.end_acks(1);
        mature.mode = Mode::ProbeBw;
        mature.is_at_full_bandwidth = true;
        mature.min_rtt = Duration::from_millis(2);
        mature.smoothed_rtt = Duration::from_millis(12);
        let mut hinted = mature.clone();
        hinted.on_low_latency_mode();
        assert_eq!(hinted.window(), mature.window(), "keep a mature path");
        for controller in [&mut mature, &mut hinted] {
            controller.calculate_cwnd(1200, 0);
            assert_eq!(
                controller.window(),
                150_000,
                "keep the RTT flight allowance"
            );
        }

        let mut ordinary = Bbr::new(Arc::new(BbrConfig::default()), 1200);
        ordinary.on_mtu_update(1452);
        assert_eq!(ordinary.initial_window(), 240_000);
        assert_eq!(ordinary.window(), 240_000);
    }

    #[test]
    fn low_latency_first_flight_retains_configured_ack_growth_budget() {
        for low_latency in [false, true] {
            let mut bbr = Bbr::new(Arc::new(BbrConfig::default()), 1200);
            if low_latency {
                bbr.on_low_latency_mode();
            }
            let initial = bbr.window();
            assert_eq!(initial, if low_latency { 12_000 } else { 240_000 });
            let delay = Duration::from_millis(42);
            let mut rtt = RttEstimator::new(delay);
            rtt.update(Duration::ZERO, delay);
            let mut now = Instant::now();
            let mut number = 0;
            let mut acknowledged = 0;

            // Short completed flights reveal less than the path's capacity.
            // Passing the ten-MTU quota must not end ACK-clocked growth while
            // the configured startup budget still has room.
            for packets in [10, 20, 40] {
                assert!(packets * 1200 <= bbr.window());
                bbr.on_app_limited(0);
                let sent = now;
                let mut flight = Vec::new();
                for index in 0..packets {
                    let state = bbr.on_packet_sent(sent, index * 1200);
                    bbr.on_sent(sent, 1200, number);
                    number += 1;
                    flight.push(state);
                }
                now += delay;
                for state in flight {
                    bbr.on_packet_acked(now, sent, 1200, state);
                    bbr.on_ack(now, sent, 1200, true, &rtt);
                }
                bbr.on_rtt_sample(now, sent, delay);
                bbr.on_end_acks(now, 0, true, Some(number - 1));
                rtt.update(Duration::ZERO, delay);
                acknowledged += packets * 1200;
                assert!(acknowledged < bbr.init_cwnd);
                assert_eq!(bbr.mode, Mode::Startup);
                assert_eq!(bbr.window(), initial + acknowledged);
                if low_latency {
                    bbr.on_low_latency_mode();
                    assert_eq!(bbr.window(), initial + acknowledged);
                }
                now += Duration::from_millis(1);
            }
        }
    }

    #[test]
    fn measured_first_flight_loss_drains_before_an_initial_window_is_acked() {
        let sent = Instant::now();
        let delay = Duration::from_millis(27);
        let now = sent + delay;
        let mut rtt = RttEstimator::new(delay);
        rtt.update(Duration::ZERO, delay);
        let first_ack = |initial_window, acked_packets| {
            let mut config = BbrConfig::default();
            config.initial_window(initial_window);
            let mut bbr = Bbr::new(Arc::new(config), 1200);
            let mut packets = Vec::new();
            for number in 0..40 {
                let state = bbr.on_packet_sent(sent, number * 1200);
                bbr.on_sent(sent, 1200, number);
                packets.push(state);
            }
            for state in packets.into_iter().take(acked_packets) {
                bbr.on_packet_acked(now, sent, 1200, state);
                bbr.on_ack(now, sent, 1200, false, &rtt);
            }
            let flight = (40 - acked_packets as u64) * 1200;
            if acked_packets > 0 {
                bbr.on_rtt_sample(now, sent, delay);
                bbr.on_end_acks(now, flight, false, Some(acked_packets as u64 - 1));
            }
            assert_eq!(bbr.mode, Mode::Startup);
            assert!(bbr.acked_bytes < bbr.init_cwnd);
            (bbr, flight)
        };
        let after_loss = |mut bbr: Bbr, flight: u64, lost| {
            bbr.on_congestion_event(now, sent, false, lost);
            bbr.on_end_acks(now + Duration::from_millis(1), flight - lost, true, None);
            bbr
        };

        // Only eight packets of the first flight were confirmed. Actual loss
        // must still end startup instead of waiting for 240 kB of delivery.
        let initial_window = BbrConfig::default().initial_window;
        let (measured, flight) = first_ack(initial_window, 8);
        assert!(measured.max_bandwidth.get_estimate() > 0);
        let below_fraction = measured.cwnd.div_ceil(50) - 1;
        assert!(below_fraction >= measured.min_cwnd);
        let rejected = after_loss(measured.clone(), flight, below_fraction);
        assert_eq!(rejected.mode, Mode::Startup);
        assert!(!rejected.small_probe);
        let drained = after_loss(measured.clone(), flight, 7200);
        assert_eq!(drained.mode, Mode::Drain);
        assert!(drained.small_probe);
        assert!(drained.pacing_rate() < measured.pacing_rate());

        // Isolate the four-MTU threshold from the percentage threshold.
        let (small, flight) = first_ack(120_000, 8);
        let below_packets = small.min_cwnd - 1;
        assert!(below_packets >= small.cwnd.div_ceil(50));
        let rejected = after_loss(small, flight, below_packets);
        assert_eq!(rejected.mode, Mode::Startup);
        assert!(!rejected.small_probe);

        let (cold, flight) = first_ack(initial_window, 0);
        assert_eq!(cold.max_bandwidth.get_estimate(), 0);
        let rejected = after_loss(cold, flight, 7200);
        assert_eq!(rejected.mode, Mode::Startup);
        assert!(!rejected.small_probe);
    }

    #[test]
    fn a_large_loss_batch_drains_startup_between_writer_bursts() {
        let mut controller = Bbr::new(Arc::new(BbrConfig::default()), 1200);
        let start = Instant::now();
        let mut rtt = RttEstimator::new(Duration::from_millis(80));
        rtt.update(Duration::ZERO, Duration::from_millis(80));
        let bytes = controller.init_cwnd;
        let state = controller.on_packet_sent(start, 0);
        controller.on_sent(start, bytes, 1);
        let now = start + rtt.get();
        controller.on_packet_acked(now, start, bytes, state);
        controller.on_ack(now, start, bytes, false, &rtt);
        controller.on_end_acks(now, bytes, false, Some(1));
        assert_eq!(controller.mode, Mode::Startup);

        // Loss detection runs after ACK processing. The following ACK can
        // be app-limited and need not mark the beginning of another round.
        controller.cwnd = 1_200_000;
        let after_loss = |mut bbr: Bbr, lost| {
            bbr.on_congestion_event(now, start, false, lost);
            bbr.on_end_acks(now, bytes * 2, true, None);
            bbr
        };
        assert_eq!(after_loss(controller.clone(), 1200).mode, Mode::Startup);
        assert_eq!(after_loss(controller.clone(), 23_999).mode, Mode::Startup);
        let mut drained = after_loss(controller.clone(), 24_000);
        assert_eq!(drained.mode, Mode::Drain);
        assert!(drained.pacing_rate() < controller.pacing_rate());
        drained.enter_probe_bandwidth_mode(now);
        drained.current_cycle_offset = 7;
        drained.pacing_gain = 1.0;
        drained.update_gain_cycle_phase(now + rtt.get() * 2, bytes * 2, 0);
        assert_eq!(drained.pacing_gain, 1.125);
        drained.update_gain_cycle_phase(now + rtt.get() * 4, bytes * 2, 0);
        assert_eq!(drained.pacing_gain, 0.875);
        drained.on_path_change();
        assert_eq!(drained.cycle_gain(), 0.75);

        let mut moved = controller.clone();
        moved.on_congestion_event(now, start, false, 24_000);
        moved.on_path_change();
        moved.on_end_acks(now, bytes * 2, true, None);
        assert_eq!(moved.mode, Mode::Startup);

        controller.cwnd = 48_000;
        assert_eq!(after_loss(controller.clone(), 1200).mode, Mode::Startup);
        assert_eq!(after_loss(controller, 4800).mode, Mode::Drain);
        let cold = Bbr::new(Arc::new(BbrConfig::default()), 1200);
        assert_eq!(after_loss(cold, 24_000).mode, Mode::Startup);
    }

    #[test]
    fn startup_queue_evidence_does_not_cross_a_probe_or_path_change() {
        let mut controller = Bbr::new(Arc::new(BbrConfig::default()), 1200);
        let start = Instant::now();
        controller.probe_rtt_last_started_at = Some(start);
        controller.startup_queued = true;
        controller.small_probe = true;
        controller.queued_flight_peak = controller.init_cwnd;
        let mut moved = controller.clone();
        moved.on_path_change();
        assert!(!moved.startup_queued);
        assert_eq!(moved.queued_flight_peak, 0);
        controller.maybe_enter_or_exit_probe_rtt(start + Duration::from_secs(11), false, 0, false);
        assert_eq!(controller.mode, Mode::ProbeRtt);
        assert!(!controller.startup_queued);
        assert!(!controller.small_probe);
        assert_eq!(controller.queued_flight_peak, 0);
    }

    #[test]
    fn startup_stops_growing_an_already_satisfied_window() {
        let mut controller = Bbr::new(Arc::new(BbrConfig::default()), 1200);
        let sent = Instant::now();
        let rtt = Duration::from_millis(80);
        let state = controller.on_packet_sent(sent, 0);
        controller.on_packet_acked(sent + rtt, sent, 500_000, state);
        controller.max_bandwidth.end_acks(1);
        controller.min_rtt = rtt;
        controller.acked_bytes = 500_000;
        // A compressed ACK must stop at the startup target, even with more
        // credit available. Include an actual burst allowance on the next ACK.
        controller.cwnd = 621_000;
        controller.calculate_cwnd(32_000, 0);
        assert_eq!(controller.cwnd, 625_000);
        controller.calculate_cwnd(32_000, 12_000);
        assert_eq!(controller.cwnd, 637_000);
        let window = controller.cwnd;
        for _ in 0..100 {
            controller.calculate_cwnd(1200, 0);
        }
        assert_eq!(controller.cwnd, window);
    }

    #[test]
    fn a_long_idle_period_expires_ack_aggregation_without_overflow() {
        let mut aggregation = AckAggregationState::default();
        let start = Instant::now();
        aggregation.update_ack_aggregation_bytes(1200, start, 1, 1_250_000_000);
        assert_eq!(
            aggregation.update_ack_aggregation_bytes(
                1200,
                start + Duration::from_secs(24 * 3600),
                20,
                1_250_000_000
            ),
            0
        );
        assert_eq!(aggregation.max_ack_height.get(), 0);
    }

    #[test]
    fn compressed_acks_do_not_use_a_later_unrelated_send_burst() {
        let mut controller = Bbr::new(Arc::new(BbrConfig::default()), 1200);
        let start = Instant::now();
        let rtt = RttEstimator::new(Duration::from_millis(100));
        let mut flight = Vec::new();
        for number in 0..100 {
            let sent = start + Duration::from_millis(number);
            let state = controller.on_packet_sent(sent, number * 1200);
            controller.on_sent(sent, 1200, number);
            flight.push((sent, state));
        }
        // A later send burst must not describe the earlier flight now being ACKed.
        for number in 100..102 {
            let sent = start + Duration::from_millis(150) + Duration::from_micros(number - 100);
            controller.on_packet_sent(sent, number * 1200);
            controller.on_sent(sent, 1200, number);
        }
        for (number, (sent, state)) in flight.into_iter().enumerate() {
            let now = start + Duration::from_millis(200) + Duration::from_micros(number as u64);
            controller.on_packet_acked(now, sent, 1200, state);
            controller.on_ack(now, sent, 1200, false, &rtt);
            controller.on_end_acks(
                now,
                (101 - number as u64) * 1200,
                false,
                Some(number as u64),
            );
        }
        let measured = controller.max_bandwidth.get_estimate();
        assert!(
            (400_000..=1_500_000).contains(&measured),
            "compressed ACK estimate: {measured}"
        );
    }

    #[test]
    fn first_rtt_sample_does_not_interrupt_startup_with_a_probe() {
        let mut controller = Bbr::new(Arc::new(BbrConfig::default()), 1200);
        let sent = Instant::now();
        let state = controller.on_packet_sent(sent, 0);
        controller.on_sent(sent, 1200, 1);
        let now = sent + Duration::from_millis(100);
        controller.on_packet_acked(now, sent, 1200, state);
        controller.on_ack(
            now,
            sent,
            1200,
            false,
            &RttEstimator::new(Duration::from_millis(333)),
        );
        controller.on_rtt_sample(now, sent, now - sent);
        controller.on_end_acks(now, 0, false, Some(1));
        assert_eq!(controller.pacing_rate(), Some(controller.init_cwnd * 10));
        assert_eq!(controller.mode, Mode::Startup);
        assert!(!controller.is_min_rtt_expired(now + Duration::from_secs(9), false));
        assert!(controller.is_min_rtt_expired(now + Duration::from_secs(11), false));
    }

    fn delivered_idle_controller() -> (Bbr, RttEstimator, Instant) {
        let mut controller = Bbr::new(Arc::new(BbrConfig::default()), 1200);
        let start = Instant::now();
        let mut rtt = RttEstimator::new(Duration::from_millis(100));

        // A real delivery drains the first flight. The application then has no
        // more data; do not manufacture a probe clock or an app-limited state.
        let first = controller.on_packet_sent(start, 0);
        controller.on_sent(start, 1200, 1);
        controller.on_app_limited(1200);
        let delivered = start + Duration::from_millis(100);
        controller.on_packet_acked(delivered, start, 1200, first);
        controller.on_ack(delivered, start, 1200, true, &rtt);
        controller.on_rtt_sample(delivered, start, delivered - start);
        controller.on_end_acks(delivered, 0, true, Some(1));
        // Connection::on_ack_received updates this estimator after end_acks.
        rtt.update(Duration::ZERO, delivered - start);
        controller.on_app_limited(0);
        assert!(!controller.is_probing_rtt());
        (controller, rtt, delivered)
    }

    #[test]
    fn idle_restart_fresh_rtt_avoids_probe_for_two_ack_batches() {
        let (mut controller, mut rtt, delivered) = delivered_idle_controller();

        let resumed = delivered + Duration::from_secs(11);
        assert!(controller.is_min_rtt_expired(resumed, false));
        let mut flight = Vec::new();
        for offset in 0..3 {
            let sent = resumed + Duration::from_millis(offset);
            let state = controller.on_packet_sent(sent, offset * 1200);
            controller.on_sent(sent, 1200, offset + 2);
            if offset == 0 {
                assert!(state.expect("BBR send snapshot").app_limited);
            }
            flight.push((sent, state));
        }

        // Resume with a busy flight, and independently ACK its first two
        // packets. A one-batch idle exemption alone would fail the second ACK.
        let mut probing = Vec::new();
        for (offset, (sent, state)) in flight.into_iter().take(2).enumerate() {
            let now = sent + Duration::from_millis(100);
            controller.on_packet_acked(now, sent, 1200, state);
            controller.on_ack(now, sent, 1200, false, &rtt);
            controller.on_rtt_sample(now, sent, now - sent);
            controller.on_end_acks(
                now,
                (2 - offset as u64) * 1200,
                false,
                Some(offset as u64 + 2),
            );
            rtt.update(Duration::ZERO, now - sent);
            probing.push(controller.is_probing_rtt());
        }
        assert_eq!(probing, [false, false], "idle restart ACK batches");
    }

    #[test]
    fn idle_restart_consumes_early_sample_but_busy_flow_still_probes() {
        let (mut controller, mut rtt, delivered) = delivered_idle_controller();
        let mut now = delivered + Duration::from_secs(1);
        let resumed = now;
        let mut entered = None;
        for number in 2..=104 {
            let sent = now;
            let state = controller.on_packet_sent(sent, 0);
            assert_eq!(state.unwrap().app_limited, number == 2);
            controller.on_sent(sent, 1200, number);
            now += Duration::from_millis(100);
            controller.on_packet_acked(now, sent, 1200, state);
            controller.on_ack(now, sent, 1200, false, &rtt);
            controller.on_rtt_sample(now, sent, now - sent);
            controller.on_end_acks(now, 0, false, Some(number));
            rtt.update(Duration::ZERO, now - sent);
            assert!(controller.idle_restart.is_none());
            if controller.is_probing_rtt() {
                entered = Some(now);
                break;
            }
        }
        let refreshed = resumed + Duration::from_millis(100);
        let entered = entered.expect("busy flow must still probe after ten seconds");
        assert!(entered > refreshed + Duration::from_secs(10));
        assert!(entered <= refreshed + Duration::from_millis(10_100));
    }

    #[test]
    fn idle_restart_requires_a_matching_positive_fresh_sample() {
        for case in ["none", "old", "zero", "future", "inferred", "loss"] {
            let (mut controller, rtt, delivered) = delivered_idle_controller();
            let sent = delivered + Duration::from_secs(11);
            let state = controller.on_packet_sent(sent, 0);
            controller.on_sent(sent, 1200, 2);
            let now = sent + Duration::from_millis(100);
            let clock = controller.probe_rtt_last_started_at;
            match case {
                "none" => {}
                "old" => controller.on_rtt_sample(
                    now,
                    sent - Duration::from_millis(1),
                    Duration::from_millis(101),
                ),
                "zero" => controller.on_rtt_sample(now, sent, Duration::ZERO),
                "future" => controller.on_rtt_sample(now, now, Duration::from_nanos(1)),
                "inferred" => {
                    // Retry's inferred ACK path has delivery callbacks but no RTT sample.
                    controller.on_packet_acked(now, sent, 1200, state);
                    controller.on_ack(now, sent, 1200, false, &rtt);
                }
                "loss" => controller.on_congestion_event(now, sent, false, 1200),
                _ => unreachable!(),
            }
            assert_eq!(controller.probe_rtt_last_started_at, clock, "{case}");
            assert_eq!(controller.idle_restart, Some(sent), "{case}");
            controller.on_end_acks(now, 0, false, Some(2));
            assert!(controller.is_probing_rtt(), "{case}");
        }
    }

    #[test]
    fn idle_restart_does_not_shorten_an_active_probe() {
        let (mut controller, rtt, delivered) = delivered_idle_controller();
        let sent = delivered + Duration::from_secs(11);
        let state = controller.on_packet_sent(sent, 0);
        controller.on_sent(sent, 1200, 2);
        let started = sent + Duration::from_millis(100);
        controller.on_packet_acked(started, sent, 1200, state);
        controller.on_ack(started, sent, 1200, false, &rtt);
        controller.on_end_acks(started, 0, false, Some(2));
        assert!(controller.is_probing_rtt());
        let exit = controller.exit_probe_rtt_at.unwrap();
        assert_eq!(exit, started + Duration::from_millis(200));
        let unchanged = (
            controller.min_rtt,
            controller.window(),
            controller.pacing_rate,
            controller.probe_rtt_last_started_at,
        );

        controller.on_app_limited(0);
        let sent = started + Duration::from_millis(1);
        let state = controller.on_packet_sent(sent, 0);
        controller.on_sent(sent, 1200, 3);
        let acked = sent + Duration::from_millis(50);
        controller.on_packet_acked(acked, sent, 1200, state);
        controller.on_ack(acked, sent, 1200, false, &rtt);
        controller.on_rtt_sample(acked, sent, acked - sent);
        assert!(controller.idle_restart.is_none());
        assert_eq!(
            (
                controller.min_rtt,
                controller.window(),
                controller.pacing_rate,
                controller.probe_rtt_last_started_at
            ),
            unchanged
        );
        controller.on_end_acks(acked, 0, false, Some(3));
        assert!(
            controller.is_probing_rtt(),
            "a new round before 200ms is insufficient"
        );
        assert_eq!(controller.exit_probe_rtt_at, Some(exit));

        let sent = exit + Duration::from_millis(1);
        controller.on_end_acks(sent, 0, false, Some(3));
        assert!(
            controller.is_probing_rtt(),
            "elapsed time without a new round is insufficient"
        );
        let state = controller.on_packet_sent(sent, 0);
        controller.on_sent(sent, 1200, 4);
        let acked = sent + Duration::from_millis(100);
        controller.on_packet_acked(acked, sent, 1200, state);
        controller.on_ack(acked, sent, 1200, false, &rtt);
        controller.on_rtt_sample(acked, sent, acked - sent);
        controller.on_end_acks(acked, 0, false, Some(4));
        assert!(!controller.is_probing_rtt());
        assert_eq!(controller.probe_rtt_last_started_at, Some(started));
    }

    #[test]
    fn idle_restart_is_cloned_for_inspection_but_cleared_on_path_change() {
        let (mut controller, _, delivered) = delivered_idle_controller();
        let sent = delivered + Duration::from_secs(11);
        controller.on_packet_sent(sent, 0);
        controller.on_sent(sent, 1200, 2);
        let mut copied = controller.clone_box().into_any().downcast::<Bbr>().unwrap();
        assert_eq!(copied.idle_restart, Some(sent));
        let clock = copied.probe_rtt_last_started_at;
        copied.on_path_change();
        assert!(copied.idle_restart.is_none());
        assert_eq!(copied.probe_rtt_last_started_at, clock);
        assert_eq!(copied.window(), controller.window());
        let now = sent + Duration::from_millis(100);
        copied.on_rtt_sample(now, sent, now - sent);
        assert_eq!(copied.probe_rtt_last_started_at, clock);
        controller.on_rtt_sample(now, sent, now - sent);
        assert_eq!(controller.probe_rtt_last_started_at, Some(now));
    }

    #[test]
    fn probe_checks_the_flight_before_the_current_ack_batch() {
        let start = Instant::now();
        let rtt = Duration::from_millis(40);
        let mut controller = Bbr::new(Arc::new(BbrConfig::default()), 1200);
        let state = controller.on_packet_sent(start, 0);
        controller.on_packet_acked(start + rtt, start, 120_000, state);
        controller.max_bandwidth.end_acks(1);
        controller.is_at_full_bandwidth = true;
        controller.min_rtt = rtt;
        controller.probe_rtt_last_started_at = Some(start);
        controller.mode = Mode::ProbeBw;
        controller.current_cycle_offset = 0;
        controller.pacing_gain = K_PACING_GAIN[0];
        controller.last_cycle_start = Some(start + rtt);
        assert_eq!(controller.get_target_cwnd(K_PACING_GAIN[0]), 150_000);

        // The first batch acknowledges a flight just below the probe target.
        // After replenishment the next batch reaches it, even though both
        // post-ACK samples stay below the target.
        for (n, flight) in [(1, 149_999), (2, 150_000)] {
            let now = start + rtt * (n + 2);
            for _ in 0..10 {
                controller.on_packet_acked(now, now - rtt, 1200, None);
            }
            controller.on_end_acks(now, flight - 12_000, false, Some(n.into()));
            assert_eq!(controller.current_cycle_offset, (n - 1) as u8);
        }
        assert_eq!(controller.pacing_gain, K_PACING_GAIN[1]);
    }

    #[test]
    fn delay_increase_does_not_trap_a_busy_path_in_low_gain() {
        let mut bbr = Bbr::new(Arc::new(BbrConfig::default()), 1452);
        let sent = Instant::now();
        let state = bbr.on_packet_sent(sent, 0);
        let start = sent + Duration::from_millis(10);
        bbr.on_packet_acked(start, sent, 100_000, state);
        bbr.max_bandwidth.end_acks(1);
        bbr.mode = Mode::ProbeBw;
        bbr.min_rtt = Duration::from_millis(2);
        bbr.smoothed_rtt = Duration::from_millis(12);
        bbr.last_cycle_start = Some(start);
        bbr.current_cycle_offset = 0;
        bbr.pacing_gain = K_PACING_GAIN[0];

        // The old BDP is 20 kB. The lower gain still leaves 90 kB in
        // flight even with no queue at the current RTT.
        for (ms, flight, phase) in [
            (3, 100_000, 0),
            (13, 100_000, 1),
            (17, 90_000, 1),
            (27, 110_000, 1),
            (28, 90_000, 2),
        ] {
            bbr.update_gain_cycle_phase(start + Duration::from_millis(ms), flight, 1452);
            assert_eq!(bbr.current_cycle_offset, phase, "at {ms} ms");
        }
    }

    #[test]
    fn sustained_low_gain_allows_at_most_one_packet_of_slack() {
        let mut bbr = Bbr::new(Arc::new(BbrConfig::default()), 1452);
        let sent = Instant::now();
        let state = bbr.on_packet_sent(sent, 0);
        let start = sent + Duration::from_millis(10);
        bbr.on_packet_acked(start, sent, 100_000, state);
        bbr.max_bandwidth.end_acks(1);
        bbr.mode = Mode::ProbeBw;
        bbr.min_rtt = Duration::from_millis(20);
        bbr.smoothed_rtt = Duration::from_millis(32);
        bbr.cwnd = 400_000;
        bbr.last_cycle_start = Some(start);
        bbr.current_cycle_offset = 1;
        bbr.pacing_gain = K_PACING_GAIN[1];

        // At 10 MB/s the old BDP is 200 kB. After four current RTTs,
        // the reduced rate sustains 240 kB. Even a large ACK must
        // leave no more than one extra packet in flight.
        let mut queued = bbr.clone();
        queued.update_gain_cycle_phase(start + Duration::from_millis(150), 201_453, 50_000);
        assert_eq!(queued.current_cycle_offset, 1);
        let mut lossy = bbr.clone();
        lossy.small_probe = true;
        lossy.update_gain_cycle_phase(start + Duration::from_millis(150), 201_452, 10_000);
        assert_eq!(lossy.current_cycle_offset, 1);

        let mut recovery = bbr.clone();
        recovery.loss_state.lost_bytes = 1452;
        recovery.update_gain_cycle_phase(start + Duration::from_millis(150), 201_452, 10_000);
        assert_eq!(recovery.current_cycle_offset, 1);

        for (ms, acked, phase) in [(127, 1452, 1), (128, 1451, 1), (129, 1452, 2)] {
            bbr.update_gain_cycle_phase(start + Duration::from_millis(ms), 201_452, acked);
            assert_eq!(bbr.current_cycle_offset, phase, "at {ms} ms");
        }
    }

    #[test]
    fn a_busy_drain_phase_does_not_skip_neutral_probe_phases() {
        let mut controller = Bbr::new(Arc::new(BbrConfig::default()), 1200);
        let start = Instant::now();
        controller.mode = Mode::ProbeBw;
        controller.current_cycle_offset = 1;
        controller.pacing_gain = K_PACING_GAIN[1];
        controller.min_rtt = Duration::from_millis(100);
        controller.last_cycle_start = Some(start);
        let target = controller.get_target_cwnd(1.0);
        for round in 2..5 {
            controller.update_gain_cycle_phase(
                start + Duration::from_millis(round * 100),
                target * 2,
                0,
            );
            assert_eq!(controller.current_cycle_offset, 1);
            assert_eq!(controller.pacing_gain, 0.75);
        }
        controller.update_gain_cycle_phase(start + Duration::from_millis(500), target / 2, target);
        assert_eq!(controller.current_cycle_offset, 2);
        assert_eq!(controller.pacing_gain, 1.0);
    }

    #[test]
    fn an_ack_burst_does_not_keep_extra_window_after_normal_delivery() {
        let mut aggregation = AckAggregationState::default();
        let start = Instant::now();
        aggregation.update_ack_aggregation_bytes(1_000_000, start, 1, 1_000_000);
        aggregation.update_ack_aggregation_bytes(
            1_000_000,
            start + Duration::from_millis(1),
            1,
            1_000_000,
        );
        assert!(aggregation.max_ack_height.get() > 1_000_000);
        for round in 2..=15 {
            aggregation.update_ack_aggregation_bytes(
                1000,
                start + Duration::from_secs(round),
                round,
                1_000_000,
            );
        }
        assert_eq!(aggregation.max_ack_height.get(), 0);
    }
}
