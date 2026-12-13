//! Reliable carriers on authenticated HTTP/3 request and response bodies.
//!
//! Bulk stream DATA (including FIN) can use these lanes in both directions.
//! Acknowledgments and resets travel as datagrams. Offsets and stream credit
//! remain authoritative, including recovery after a path disappears.
use super::{OutPath, QueuedRecord, outbound, stream, wire::NATIVE_HEADER as HEADER_BYTES};
use anyhow::{Context, Result, ensure};
use bytes::{Buf, Bytes};
use std::{
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Instant,
};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc};

/// Addressed UDP is latency traffic even when its message needs fragments.
/// This affects only the native download return session's path ordering.
/// It does not enable game coding, copies, or bypass admission gates.
pub(super) fn latency_datagram(native_returning: bool, game_mode: bool, flow: Option<u32>) -> bool {
    native_returning
        && !game_mode
        && flow.is_some_and(|flow| super::associate::is_flow(flow & !super::messages::FLAG))
}

#[derive(Clone, Copy, Default)]
struct UdpRoute {
    index: usize,
    delay_ms: f64,
    loss: Option<f64>,
}
fn rank_udp(routes: &mut [UdpRoute], slack_ms: f64) {
    let healthy_fastest = routes
        .iter()
        .filter(|p| !p.loss.is_some_and(|loss| loss >= 0.20))
        .map(|p| p.delay_ms)
        .fold(f64::INFINITY, f64::min);
    let fastest = if healthy_fastest.is_finite() {
        healthy_fastest
    } else {
        routes
            .iter()
            .map(|p| p.delay_ms)
            .fold(f64::INFINITY, f64::min)
    };
    let timely = fastest + slack_ms;
    let has_unmeasured_timely = routes
        .iter()
        .any(|p| p.delay_ms <= timely && p.loss.is_none());
    let best_loss = routes
        .iter()
        .filter(|p| p.delay_ms <= timely)
        .filter_map(|p| p.loss)
        .fold(1.0f64, f64::min);
    let best_overall_loss = routes
        .iter()
        .map(|p| p.loss.unwrap_or(0.0))
        .fold(1.0f64, f64::min);
    let tier = |p: &UdpRoute| {
        if p.loss
            .is_some_and(|loss| loss >= 0.20 && loss > best_overall_loss + 0.10)
        {
            3
        } else if p.delay_ms > timely {
            2
        } else if p
            .loss
            .is_some_and(|loss| loss > best_loss + 0.001 || (has_unmeasured_timely && loss >= 0.05))
        {
            1
        } else {
            0
        }
    };
    routes.sort_by(|a, b| {
        tier(a)
            .cmp(&tier(b))
            .then_with(|| a.delay_ms.total_cmp(&b.delay_ms))
    });
}
fn udp_route(index: usize, path: &OutPath, interactive: bool) -> UdpRoute {
    let (sent, lost, flight) = path.conn.path_delivery_hint();
    let quic_loss =
        (sent >= 64 || (sent >= 16 && lost >= 4)).then(|| (lost as f64 / sent as f64).min(1.0));
    let (delay_ms, feedback_loss) =
        super::small_delivery::route_estimate(path, flight, interactive);
    let writer_loss = path
        .native_return
        .as_ref()
        .map(Writer::loss_permille)
        .filter(|&p| p > 0)
        .map(|p| (p as f64 / 1_000.0).clamp(0.0, 1.0));
    let loss = [quic_loss, feedback_loss, writer_loss]
        .into_iter()
        .flatten()
        .reduce(f64::max);
    UdpRoute {
        index,
        delay_ms,
        loss,
    }
}

/// A near-equal, demonstrably healthier route is worth a few milliseconds for
/// an unreliable fragment or interactive segment. QUIC loss and fresh receiver
/// feedback are transport/session evidence; this is only ordering and never
/// removes a fallback.
pub(super) fn udp_order(order: &mut [usize], paths: &[OutPath], target_ms: u64) {
    order_datagrams(order, paths, target_ms, false);
}

pub(super) fn order_datagrams(
    order: &mut [usize],
    paths: &[OutPath],
    target_ms: u64,
    interactive: bool,
) {
    if order.len() < 2 {
        return;
    }
    let mut routes = [UdpRoute::default(); super::MAX_PATHS];
    let routes = &mut routes[..order.len()];
    for (route, &index) in routes.iter_mut().zip(order.iter()) {
        *route = udp_route(index, &paths[index], interactive);
    }
    rank_udp(routes, target_ms.min(20) as f64);
    for (index, route) in order.iter_mut().zip(routes) {
        *index = route.index;
    }
}

pub(super) const PAYLOAD: usize = stream::RELIABLE_PAYLOAD;
// A native record spans multiple QUIC packets. Pay the same conservative
// per-packet allowance as datagrams, including when operator caps are low.
const PACKET_ALLOWANCE: usize = 80;
const PACKET_PAYLOAD: usize = super::MAX_PAYLOAD;
pub(super) const BURST: usize = wire_cost(PAYLOAD + HEADER_BYTES);
const fn wire_cost(bytes: usize) -> usize {
    bytes + bytes.div_ceil(PACKET_PAYLOAD) * PACKET_ALLOWANCE
}
/// Start each native stream with a bounded send window so low-bandwidth or
/// freshly-joined paths cannot accumulate multi-second QUIC stream backlogs,
/// while idle or newly-warmed high-BDP paths retain enough initial flight for
/// immediate multi-path BBR Startup.
pub(super) const INITIAL_SEND_WINDOW: u64 = 1024 * 1024;
/// Client-to-server access uplinks are frequently asymmetric (sub-megabit to
/// tens of Mbit/s). Start upload streams at 128 KiB so a 0.4 Mbps straggler
/// drains within ~3 s rather than absorbing 1 MiB (~19 s), while healthy
/// multi-megabit uplinks already start at full BDP and double to `MAX_SEND_WINDOW`
/// via Quinn's native flow-control waker.
pub(super) const INITIAL_UPLOAD_SEND_WINDOW: u64 = MIN_SEND_WINDOW;
const MIN_SEND_WINDOW: u64 = 128 * 1024;
const SLOW_PATH_MIN_WINDOW: u64 = 96 * 1024;
pub(super) const RECEIVE_WINDOW: u32 = 4 * 1024 * 1024;
const MAX_SEND_WINDOW: u64 = RECEIVE_WINDOW as u64;
const SEND_WINDOW_GROWTH: u64 = 64 * 1024;
const SEND_WINDOW_MAX_GROWTH: u64 = 1024 * 1024;
const SEND_WINDOW_BRAKE: u64 = 128 * 1024;
const LOSS_HOLD_US: u64 = 1_000_000;
const LOSS_CAUTIOUS_US: u64 = 3_000_000;
const BRAKE_COOLDOWN_MIN_US: u64 = 200_000;
const SLOW_PATH_BACKLOG_THRESHOLD: u64 = 128 * 1024;
const SLOW_PATH_WRITER_MARGIN: u64 = 2 * PAYLOAD as u64;
const COLD_BULK_MIN_BYTES: u64 = 256 * 1024;
const ACK_CEILING_IDLE_MIN_US: u64 = 250_000;
const ACK_CEILING_IDLE_MAX_US: u64 = 2_500_000;
const PATH_QUEUE: usize = 4;

const fn ack_ceiling_idle_reset_us(rtt_us: u64) -> u64 {
    let scaled = rtt_us.saturating_mul(8);
    if scaled < ACK_CEILING_IDLE_MIN_US {
        ACK_CEILING_IDLE_MIN_US
    } else if scaled > ACK_CEILING_IDLE_MAX_US {
        ACK_CEILING_IDLE_MAX_US
    } else {
        scaled
    }
}

/// Measure delivered STREAM payload while the path has at least one record
/// outstanding. Brief inter-batch drains during an active transfer preserve an
/// observed ACK-drought ceiling until genuine multi-RTT application idle time
/// has elapsed, while small app-limited bursts that promptly acknowledge do not
/// manufacture an artificial ceiling below `cwnd`.
#[derive(Default)]
struct AckService {
    start: Option<(u64, u64, u64)>,
    peak_buffered: u64,
    ceiling_bytes_per_ms: Option<u64>,
    idle_since_us: Option<u64>,
    last_drought_us: u64,
    last_drought_acked: u64,
}

impl AckService {
    fn record_drought(&mut self, now_us: u64, acked: u64, ceiling: u64) {
        self.ceiling_bytes_per_ms = Some(ceiling.max(1));
        self.last_drought_us = now_us;
        self.last_drought_acked = acked;
    }

    fn observe_flush(
        &mut self,
        now_us: u64,
        rtt_us: u64,
        cwnd: u64,
        loss_permille: u64,
        acked: u64,
    ) {
        let Some(prev) = self.ceiling_bytes_per_ms else {
            return;
        };
        let flushed = acked.saturating_sub(self.last_drought_acked);
        if flushed < 2 * PAYLOAD as u64 {
            return;
        }
        let elapsed = now_us
            .saturating_sub(self.last_drought_us)
            .max(rtt_us)
            .max(1);
        let delivered_rate = (flushed.saturating_mul(1_000) / elapsed).max(1);
        if delivered_rate <= prev {
            return;
        }
        let cwnd_service = (cwnd.min(MAX_SEND_WINDOW).saturating_mul(1_000) / rtt_us.max(1)).max(1);
        let lifted = delivered_rate.min(cwnd_service);
        self.ceiling_bytes_per_ms =
            (loss_permille >= 80 || lifted < cwnd_service).then_some(lifted);
        self.last_drought_us = now_us;
        self.last_drought_acked = acked;
    }

    #[allow(clippy::too_many_arguments)]
    fn observe(
        &mut self,
        now_us: u64,
        rtt_us: u64,
        cwnd: u64,
        retained: u64,
        unsent: u64,
        loss_permille: u64,
        acked: u64,
    ) {
        let idle_reset_us = ack_ceiling_idle_reset_us(rtt_us);
        if retained < PAYLOAD as u64 {
            if retained == 0 && unsent == 0 {
                self.observe_flush(now_us, rtt_us, cwnd, loss_permille, acked);
            }
            self.start = None;
            self.peak_buffered = 0;
            let idle_since = *self.idle_since_us.get_or_insert(now_us);
            if now_us.saturating_sub(idle_since) >= idle_reset_us {
                self.ceiling_bytes_per_ms = None;
            }
            return;
        }
        if let Some(idle_since) = self.idle_since_us.take()
            && now_us.saturating_sub(idle_since) >= idle_reset_us
        {
            self.ceiling_bytes_per_ms = None;
        }
        // Quinn's retained total already includes unsent stream bytes.
        self.peak_buffered = self.peak_buffered.max(retained);
        let window_us = rtt_us.saturating_mul(2).max(200_000);
        let effective_cwnd = cwnd.min(MAX_SEND_WINDOW);
        let (start_us, start_acked, start_cwnd) =
            *self.start.get_or_insert((now_us, acked, effective_cwnd));
        let elapsed = now_us.saturating_sub(start_us);
        if elapsed >= window_us {
            let acked_delta = acked.saturating_sub(start_acked);
            // Leave room to probe faster service without treating a historical
            // congestion window as delivered bandwidth during an ACK drought.
            let rate = (acked_delta.saturating_mul(2_000) / elapsed).max(1);
            let cwnd_service = (effective_cwnd.saturating_mul(1_000) / rtt_us.max(1)).max(1);
            // During clean BBR Startup / ProbeBW cwnd expansion from a small
            // initial window, delivered bytes over 2*RTT are bounded by
            // `start_cwnd` rather than an ACK drought; clamping `ceiling` here
            // would starve secondary WAN relays behind a pre-filled 1 MiB window.
            let ramping_cwnd =
                loss_permille < 120 && effective_cwnd > start_cwnd && acked_delta >= start_cwnd;
            let network_limited = !ramping_cwnd
                && (acked_delta == 0
                    || self.peak_buffered >= effective_cwnd / 2
                    || unsent > PAYLOAD as u64
                    || acked_delta.saturating_mul(2) < self.peak_buffered);
            if network_limited {
                let next = if let Some(prev) = self.ceiling_bytes_per_ms
                    && rate > prev
                    && loss_permille >= 120
                {
                    // Under heavy ACK/packet loss, a single surviving cumulative
                    // QUIC ACK can free multi-second RACK history at once; step
                    // recovery gradually until packet loss actually subsides.
                    prev.saturating_mul(2)
                        .max(prev.saturating_add(64))
                        .min(rate)
                } else {
                    rate
                };
                if loss_permille < 80 && next >= cwnd_service {
                    self.ceiling_bytes_per_ms = None;
                } else {
                    self.record_drought(now_us, acked, next);
                }
            } else if let Some(prev) = self.ceiling_bytes_per_ms {
                if loss_permille < 80 {
                    let lifted = prev.saturating_mul(2).max(rate);
                    if lifted < cwnd_service {
                        self.record_drought(now_us, acked, lifted);
                    } else {
                        self.ceiling_bytes_per_ms = None;
                    }
                } else if rate > prev {
                    let next = prev
                        .saturating_mul(2)
                        .max(prev.saturating_add(64))
                        .min(rate);
                    self.record_drought(now_us, acked, next);
                }
            }
            self.start = Some((now_us, acked, effective_cwnd));
            self.peak_buffered = retained;
        }
    }
}

#[derive(Clone, Copy, Default)]
struct PaceSample {
    udp_only: bool,
    capped_delays: u64,
    at: u64,
    acked: u64,
    udp_acked: u64,
    sent: u64,
    lost: u64,
    recovering_udp: bool,
    udp_retained: u64,
    min_rtt_us: u64,
    queued_us: u64,
}

#[derive(Default)]
struct DownloadPace {
    path_epoch: u64,
    last_busy_at: u64,
    start: Option<PaceSample>,
    recovery_start: Option<PaceSample>,
    limit: Option<u64>,
    idle_since: Option<u64>,
    last_udp_delivery: Option<(u64, u64)>,
    delivery_limited_recovery: bool,
    upstream_udp_standing: bool,
    udp_exclusive_limit: bool,
}

impl DownloadPace {
    fn brake_udp_ack_drought(
        &mut self,
        now_us: u64,
        udp_acked: u64,
        udp_retransmit: u64,
        min_rtt_us: u64,
    ) -> Option<Option<u64>> {
        let (last_acked, delivery_us) = self.last_udp_delivery.unwrap_or((0, now_us));
        if udp_acked != last_acked {
            self.last_udp_delivery = Some((udp_acked, now_us));
            return None;
        }
        let min_rtt_us = min_rtt_us.max(20_000);
        let age_us = now_us.saturating_sub(delivery_us);
        if udp_acked == 0
            || udp_retransmit < 2 * PAYLOAD as u64
            || age_us < min_rtt_us.saturating_mul(2).max(120_000)
        {
            return None;
        }

        // Allow roughly one initial QUIC flight per baseline round trip
        // until fresh delivery gives the regular recovery controller a sample.
        let limit = 12_000 * 1_000_000 / min_rtt_us;
        if self.limit.is_some_and(|current| current <= limit) {
            return None;
        }
        let limit = limit.max(1);
        self.udp_exclusive_limit |= self.limit.is_none();
        self.limit = Some(limit);
        self.start = None;
        self.recovery_start = None;
        self.delivery_limited_recovery = true;
        tracing::debug!(target: "braidpath::udp_recovery",
            cap_bps = limit * 8, ack_age_us = age_us, udp_retransmit,
            "paced down ordinary UDP retransmits during ACK drought");
        Some(Some(limit))
    }

    /// Only sustained STREAM traffic qualifies. Measure unique payload ACKs over
    /// several RTTs so ACK compression and brief producer gaps cannot set a cap.
    fn observe(
        &mut self,
        sample: PaceSample,
        rtt_us: u64,
        retained: u64,
        written: u64,
    ) -> Option<Option<u64>> {
        if !sample.udp_only
            && self.udp_exclusive_limit
            && sample.udp_retained == 0
            && retained >= 2 * PAYLOAD as u64
            && let Some(limit) = self.limit.take()
        {
            // Only TCP has substantial retained data once the UDP body drains.
            // A prior connection-wide loss cap must still apply to that TCP.
            self.udp_exclusive_limit = false;
            self.delivery_limited_recovery = false;
            self.start = None;
            self.recovery_start = None;
            tracing::debug!(target: "braidpath::udp_recovery", previous_bps = limit * 8,
                tcp_retained = retained, "released ordinary UDP cap after download handoff");
            return Some(None);
        }
        if self.delivery_limited_recovery {
            if sample.udp_retained != 0 && self.limit.is_some() {
                return self.observe_braked_udp(sample).map(Some);
            }
            self.delivery_limited_recovery = false;
            self.recovery_start = None;
            self.start = None;
        }
        // Ordinary UDP uses its own native writer. Its acknowledged bytes
        // establish a bulk transfer even when the TCP writer is unused.
        let udp_bulk =
            sample.udp_retained >= 2 * PAYLOAD as u64 && sample.udp_acked >= COLD_BULK_MIN_BYTES;
        let udp_queue_budget = (sample.min_rtt_us / 2).max(75_000);
        if sample.queued_us < udp_queue_budget / 2 {
            self.upstream_udp_standing = false;
        }
        if retained < 2 * PAYLOAD as u64 || (!udp_bulk && written < INITIAL_SEND_WINDOW) {
            self.start = None;
            self.recovery_start = None;
            let idle = *self.idle_since.get_or_insert(sample.at);
            if sample.at.saturating_sub(idle) >= ack_ceiling_idle_reset_us(rtt_us)
                && self.limit.take().is_some()
            {
                self.udp_exclusive_limit = false;
                return Some(None);
            }
            return None;
        }
        self.idle_since = None;
        let sampling_rtt = if udp_bulk { sample.min_rtt_us } else { rtt_us };
        let window = sampling_rtt.saturating_mul(2).max(250_000);
        if sample.at.saturating_sub(self.last_busy_at) > window.saturating_mul(4) {
            self.start = None;
            self.recovery_start = None;
        }
        self.last_busy_at = sample.at;
        if let Some(next) = self.probe_udp_recovery(sample, window) {
            self.start = Some(sample);
            self.limit = Some(next);
            return Some(Some(next));
        }
        let start = *self.start.get_or_insert(sample);
        let elapsed = sample.at.saturating_sub(start.at);
        if elapsed < window {
            return None;
        }
        let sent = sample.sent.saturating_sub(start.sent);
        let lost = sample.lost.saturating_sub(start.lost);
        let delivered = sample.acked.saturating_sub(start.acked);
        let udp_delivered = sample.udp_acked.saturating_sub(start.udp_acked);
        let qualified_udp =
            udp_bulk && udp_delivered >= 16 * 1024 && udp_delivered.saturating_mul(2) >= delivered;
        if sample.udp_only && !qualified_udp {
            // Upstream TCP continues to use Quinn's own controller. A
            // connection-wide UDP cap must not follow a switch to TCP bulk.
            if delivered >= 2 * PAYLOAD as u64 {
                self.upstream_udp_standing = false;
                self.udp_exclusive_limit = false;
                self.start = Some(sample);
                return self.limit.take().map(|_| None);
            }
            return None;
        }
        if !qualified_udp && (sent < 128 || delivered < 2 * PAYLOAD as u64) {
            // Accumulate evidence on slow paths while observations remain fresh.
            return None;
        }
        self.start = Some(sample);
        let service = delivered.saturating_mul(1_000_000) / elapsed;
        // Allow packet headers and occasional retransmissions. After the path
        // settles, probe for capacity using the same qualified delivery sample.
        let next = if qualified_udp
            && start.queued_us >= udp_queue_budget
            && sample.queued_us >= udp_queue_budget
        {
            // Healthy ACK progress can coexist with a deep queue. Use the
            // demonstrated service until the accumulated flight drains.
            self.upstream_udp_standing = sample.udp_only;
            self.udp_exclusive_limit |= self.limit.is_none();
            let ceiling = (service.saturating_mul(7) / 8).max(1);
            let capped_delays = sample.capped_delays.saturating_sub(start.capped_delays);
            let queue_grew =
                sample.queued_us > start.queued_us.saturating_add(sample.min_rtt_us / 8);
            let limit = self.limit.map_or(ceiling, |limit| {
                // Once the cap is pacing traffic, its reduced delivery rate is
                // unsuitable for another cut while the standing queue drains.
                if capped_delays >= 4 && !queue_grew {
                    limit
                } else {
                    limit.min(ceiling)
                }
            });
            if self.limit != Some(limit) {
                tracing::debug!(target: "braidpath::udp_recovery", cap_bps=limit * 8,
                    queued_us=sample.queued_us, "braked standing ordinary UDP queue");
            }
            Some(limit)
        } else if !sample.udp_only
            && sent >= 128
            && lost.saturating_mul(100) >= sent.saturating_mul(12)
        {
            self.udp_exclusive_limit = false;
            let ceiling = service.saturating_mul(5) / 4;
            Some(self.limit.map_or(ceiling, |limit| limit.min(ceiling)))
        } else if let Some(limit) = self.limit
            && ((sample.capped_delays.saturating_sub(start.capped_delays) >= 4
                && service.saturating_mul(2) >= limit)
                || service.saturating_mul(5) >= limit.saturating_mul(4))
        {
            // This cap was learned while the ordinary UDP queue was deep.
            // Once the queue has drained, a loss-free, cap-limited UDP sample
            // shows that recovery can probe faster than the generic STREAM ramp.
            let udp_service = udp_delivered.saturating_mul(1_000_000) / elapsed;
            let drained_udp = !sample.udp_only
                && self.udp_exclusive_limit
                && qualified_udp
                && lost == 0
                && start.queued_us.max(sample.queued_us) <= sample.min_rtt_us / 8
                && sample.capped_delays.saturating_sub(start.capped_delays) >= 4
                && udp_delivered.saturating_mul(5) >= delivered.saturating_mul(4)
                && udp_service.saturating_mul(5) >= limit.saturating_mul(4);
            // An ordinary TCP path can also be constrained by an obsolete
            // loss cap after its capacity returns. Require a full qualified
            // delivery window, actual cap waits, little loss and a drained
            // queue at both ends of the observation. Do not accelerate UDP,
            // mixed carrier recovery or the initial loss brake.
            let drained_tcp = !sample.udp_only
                && !self.udp_exclusive_limit
                && start.udp_retained == 0
                && sample.udp_retained == 0
                && udp_delivered == 0
                && sample.min_rtt_us > 0
                && start.queued_us.max(sample.queued_us) <= sample.min_rtt_us / 8
                && lost.saturating_mul(100) <= sent
                && sample.capped_delays.saturating_sub(start.capped_delays) >= 4
                && service.saturating_mul(5) >= limit.saturating_mul(4);
            let step = if drained_udp {
                tracing::debug!(target: "braidpath::udp_recovery",
                    cap_bps = limit * 8, queued_us = sample.queued_us,
                    "accelerated ordinary UDP pacing after the queue drained");
                limit / 2
            } else if drained_tcp {
                tracing::debug!(target: "braidpath::native_credit",
                    cap_bps = limit * 8, queued_us = sample.queued_us,
                    "accelerated ordinary TCP pacing after the queue drained");
                limit / 2
            } else if lost.saturating_mul(100) <= sent.saturating_mul(3) {
                limit / 4
            } else {
                limit / 10
            };
            Some(
                limit
                    .saturating_add(step)
                    .min(crate::runtime::MAX_RATE_BPS / 8),
            )
        } else {
            self.limit
        };
        if self.limit == next {
            return None;
        }
        self.recovery_start = None;
        self.limit = next;
        Some(next)
    }

    fn observe_braked_udp(&mut self, sample: PaceSample) -> Option<u64> {
        let limit = self.limit?;
        let start = *self.recovery_start.get_or_insert(sample);
        let elapsed = sample.at.saturating_sub(start.at);
        let delivered = sample.udp_acked.saturating_sub(start.udp_acked);
        if elapsed < sample.min_rtt_us.saturating_mul(2).max(250_000) || delivered < 16 * 1024 {
            return None;
        }
        self.recovery_start = Some(sample);
        let delivered_rate = delivered.saturating_mul(1_000_000) / elapsed;
        let queue_budget_us = (sample.min_rtt_us / 2).clamp(20_000, 60_000);
        let next = if sample.queued_us > queue_budget_us {
            // Drain a standing queue before allowing another probe.
            limit.min(delivered_rate.saturating_mul(7) / 8)
        } else if sample.lost == start.lost
            && sample.capped_delays.saturating_sub(start.capped_delays) >= 4
        {
            let demonstrated_rate = delivered_rate.saturating_mul(5) / 4;
            limit.max(
                demonstrated_rate
                    .min(limit.saturating_add(limit / 2))
                    .min(crate::runtime::MAX_RATE_BPS / 8),
            )
        } else {
            limit
        }
        .max(1);
        if next == limit {
            return None;
        }
        self.limit = Some(next);
        tracing::debug!(target: "braidpath::udp_recovery",
            previous_bps = limit * 8, next_bps = next * 8,
            delivery_bps = delivered_rate * 8, queued_us = sample.queued_us,
            "updated paced UDP cap from delivery");
        Some(next)
    }

    fn probe_udp_recovery(&mut self, sample: PaceSample, window: u64) -> Option<u64> {
        // A deeply capped path cannot provide the normal 128-packet sample
        // quickly enough to drain older UDP records after delivery resumes.
        const DEEP_CAP: u64 = 500_000;
        const MAX_PROBE_RATE: u64 = 1_500_000;
        let Some(limit) = self.limit.filter(|&rate| rate < MAX_PROBE_RATE) else {
            self.recovery_start = None;
            return None;
        };
        if !sample.recovering_udp {
            self.recovery_start = None;
            return None;
        }
        let start = *self.recovery_start.get_or_insert(sample);
        if sample.lost != start.lost {
            self.recovery_start = Some(sample);
            return None;
        }
        let elapsed = sample.at.saturating_sub(start.at);
        let delivered = sample.udp_acked.saturating_sub(start.udp_acked);
        let minimum_delivery = limit.saturating_mul(elapsed) / 2_000_000;
        if elapsed < window
            || delivered < minimum_delivery.max(16 * 1024)
            || sample.capped_delays.saturating_sub(start.capped_delays) < 4
        {
            return None;
        }
        self.recovery_start = Some(sample);
        let next = if limit < DEEP_CAP {
            limit.saturating_mul(2).min(DEEP_CAP)
        } else {
            limit.saturating_add(limit / 2).min(MAX_PROBE_RATE)
        };
        tracing::debug!(
            target: "braidpath::udp_recovery",
            previous_bps = limit * 8,
            next_bps = next * 8,
            delivered,
            elapsed_us = elapsed,
            "probing ordinary UDP recovery"
        );
        Some(next)
    }
}

/// Keep startup/backpressure bounded by measured native `cwnd` and severe loss.
/// Idle intervals (zero buffered stream bytes) must never crush earned or
/// initial `send_window` on keepalive loss or opposite-direction RTT inflation;
/// once unsent backlog persists for an RTT, clamp to `cwnd_cap`, and step down
/// below inflated BBRv1 `cwnd` on sustained policers.
#[derive(Default)]
pub(super) struct Credit {
    connection: Option<usize>,
    sampled_us: u64,
    sent: u64,
    lost: u64,
    loss_window_sent: u64,
    loss_window_lost: u64,
    acked: u64,
    delivery: AckService,
    download_pace: DownloadPace,
    current: u64,
    max_cwnd: u64,
    last_cwnd_growth_us: u64,
    loss_ceiling: Option<u64>,
    loss_hold_until_us: u64,
    loss_cautious_until_us: u64,
    last_brake_us: u64,
    first_backlog_us: Option<u64>,
    lossy_streak: u8,
    loss_permille: u64,
}
#[derive(Clone, Copy)]
struct CreditSample {
    cwnd: u64,
    rtt_us: u64,
    sent: u64,
    lost: u64,
    queued: bool,
    deeply_queued: bool,
    probing: bool,
    storage_limited: bool,
    ack_progress: bool,
    retained: u64,
    unsent: u64,
    bulk_written: u64,
    initial_window: u64,
    faster_route: bool,
}

// A cwnd/RTT bound is sufficient to distinguish a much slower path. Actual
// unsent bytes must also show that its current window is building a queue.
// By Little's Law, a stream bounded by `window_cap` cannot sustain more than
// `window_cap` bytes per RTT even when BBR Startup overshoots `cwnd`.
#[cfg(test)]
pub(super) fn service_bound(conn: &quinn::Connection) -> u64 {
    service_bound_capped(conn, MAX_SEND_WINDOW)
}

fn service_bound_capped(conn: &quinn::Connection, window_cap: u64) -> u64 {
    let cap = window_cap.clamp(SLOW_PATH_MIN_WINDOW, MAX_SEND_WINDOW);
    let cwnd_service =
        conn.cwnd_hint().min(cap).saturating_mul(1_000) / conn.rtt_hint().as_micros().max(1) as u64;
    // When a slow bufferbloated link drains back to `min_rtt`, BBR can briefly
    // retain a large historical `cwnd` while `pacing_rate` already reflects the
    // true sub-megabit bottleneck. `pacing_bps / 3_000` equals `2.0 * bw` even
    // during ProbeBW's 0.75x drain phase (`8/3 * 0.75 = 2.0`), so healthy paths
    // are untouched while a 0.4 Mbps straggler cannot masquerade as 36 Mbps and
    // poison `best_service` / `faster_route` against real multi-megabit paths.
    if let Some(pacing_bps) = conn.pacing_rate_bps_hint() {
        cwnd_service.min((pacing_bps / 3_000).max(1))
    } else {
        cwnd_service
    }
}

fn download_arrival_delay_us(
    rtt_us: u64,
    min_rtt_us: u64,
    in_flight: u64,
    service_per_ms: u64,
    ack_gap_span: u64,
) -> u64 {
    let base = min_rtt_us.min(rtt_us);
    let service = service_per_ms.max(1);
    // Allow normal BBR ProbeBW 1.25x flight without charging phantom queue;
    // price excess flight above 1.25x BDP before RTT samples catch up.
    let bdp = service.saturating_mul(base) / 800;
    let excess_us = in_flight.saturating_sub(bdp).saturating_mul(1_000) / service;
    let gap_wait = if ack_gap_span > PAYLOAD as u64 {
        base / 2
    } else {
        0
    };
    (base / 2)
        .saturating_add((rtt_us - base).max(excess_us))
        .saturating_add(gap_wait)
}

fn udp_arrival_delay_us(rtt_us: u64, min_rtt_us: u64, receiver_delay_us: u64) -> u64 {
    let base = min_rtt_us.min(rtt_us);
    // The remote receive timestamps measure variation from this path's own
    // minimum. The stat does not establish any absolute clock offset.
    (base / 2).saturating_add((rtt_us - base).max(receiver_delay_us))
}

fn download_runway(service_per_ms: u64) -> u64 {
    let record = (PAYLOAD + HEADER_BYTES) as u64;
    service_per_ms
        .saturating_mul(45)
        .clamp(2 * record, 24 * record)
}

fn path_completion_rank(
    probing: bool,
    delay_us: u64,
    queued_bytes: u64,
    next_bytes: u64,
    service_bytes_per_ms: u64,
    cold_unmeasured: bool,
    best_service_bytes_per_ms: u64,
) -> (bool, u64) {
    // A freshly joined path starts at initial cwnd and would otherwise look
    // artificially tiny until its sibling completely fills its 2-4 MiB buffer.
    // Give a cold idle path one bounded probe-level service floor while it has
    // zero queued backlog so BBR can measure its actual bandwidth.
    let service = if cold_unmeasured && queued_bytes == 0 {
        service_bytes_per_ms
            .max(best_service_bytes_per_ms / 2)
            .max(1)
    } else {
        service_bytes_per_ms.max(1)
    };
    (
        probing,
        delay_us.saturating_add(
            queued_bytes
                .saturating_add(next_bytes)
                .saturating_mul(1_000)
                / service,
        ),
    )
}

// The registry admits at most MAX_PATHS. Preserve the old stable sort's
// rotated tie order, but do not allocate a Vec or cached-key buffer per record.
fn rotated_path_order(len: usize, cursor: usize) -> [usize; super::MAX_PATHS] {
    let mut order = [0; super::MAX_PATHS];
    for (offset, slot) in order[..len].iter_mut().enumerate() {
        *slot = (cursor + offset) % len;
    }
    order
}

fn rank_path_order<K: Ord + Copy + Default>(order: &mut [usize], mut key: impl FnMut(usize) -> K) {
    let mut ranked = [(K::default(), 0usize, 0usize); super::MAX_PATHS];
    let ranked = &mut ranked[..order.len()];
    for (tie, (&index, slot)) in order.iter().zip(ranked.iter_mut()).enumerate() {
        *slot = (key(index), tie, index);
    }
    ranked.sort_unstable();
    for (slot, &(_, _, index)) in order.iter_mut().zip(ranked.iter()) {
        *slot = index;
    }
}

impl Credit {
    pub(super) fn sample_due(&self, now_us: u64) -> bool {
        now_us.saturating_sub(self.sampled_us) >= 100_000
    }

    pub(super) fn udp_recovery_rate(&self) -> Option<u64> {
        (self.download_pace.delivery_limited_recovery || self.download_pace.upstream_udp_standing)
            .then_some(self.download_pace.limit)
            .flatten()
    }

    pub(super) fn observe(
        &mut self,
        conn: &quinn::Connection,
        writer: &Writer,
        now_us: u64,
        target_ms: u64,
        best_service: u64,
        initial_window: u64,
    ) -> Option<u64> {
        let identity = conn.stable_id();
        if self.connection != Some(identity) {
            let stats = conn.stats();
            *self = Self {
                connection: Some(identity),
                sampled_us: now_us,
                sent: stats.path.sent_packets,
                lost: stats.path.lost_packets,
                loss_window_sent: stats.path.sent_packets,
                loss_window_lost: stats.path.lost_packets,
                acked: stats.stream_payload_bytes_acked,
                delivery: AckService::default(),
                download_pace: DownloadPace::default(),
                current: initial_window,
                max_cwnd: stats.path.cwnd,
                last_cwnd_growth_us: 0,
                loss_ceiling: None,
                loss_hold_until_us: 0,
                loss_cautious_until_us: 0,
                last_brake_us: 0,
                first_backlog_us: None,
                lossy_streak: 0,
                loss_permille: 0,
            };
            return None;
        }
        if !self.sample_due(now_us) {
            if self.delivery.ceiling_bytes_per_ms.is_some() {
                self.delivery.observe_flush(
                    now_us,
                    conn.rtt_hint().as_micros() as u64,
                    conn.cwnd_hint(),
                    self.loss_permille(),
                    conn.drained_stream_ack_hint(),
                );
            }
            return None;
        }
        let stats = conn.stats();
        let rtt = conn.rtt_hint();
        let rtt_us = rtt.as_micros().min(u128::from(u64::MAX)) as u64;
        let min_rtt = conn.min_rtt_hint();
        let min_rtt_us = min_rtt.as_micros().min(u128::from(u64::MAX)) as u64;
        let queued = rtt.saturating_sub(min_rtt);
        let queued_ms = queued.as_secs_f64() * 1000.0;
        let (retained, unsent, udp_retained, udp_retransmit) = conn.stream_send_buffer_snapshot();
        let acked = stats.stream_payload_bytes_acked;
        let acked_delta = acked.saturating_sub(self.acked);
        let ack_progress = acked_delta >= PAYLOAD as u64;
        self.acked = acked;
        let written = writer.written_bytes();
        if self.download_pace.path_epoch != stats.path.pacing_epoch {
            self.download_pace = DownloadPace {
                path_epoch: stats.path.pacing_epoch,
                ..Default::default()
            };
        }
        let download = initial_window == INITIAL_SEND_WINDOW;
        if (download || udp_retained != 0 || self.download_pace.limit.is_some())
            && let Some(limit) = download
                .then(|| {
                    self.download_pace.brake_udp_ack_drought(
                        now_us,
                        stats.reserved_stream_payload_bytes_acked,
                        udp_retransmit,
                        min_rtt_us,
                    )
                })
                .flatten()
                .or_else(|| {
                    self.download_pace.observe(
                        PaceSample {
                            udp_only: !download,
                            capped_delays: stats.path.capped_pacing_delays,
                            at: now_us,
                            acked,
                            udp_acked: stats.reserved_stream_payload_bytes_acked,
                            sent: stats.path.sent_packets,
                            lost: stats.path.lost_packets,
                            recovering_udp: udp_retransmit >= 2 * PAYLOAD as u64
                                && queued_ms <= target_ms as f64,
                            udp_retained,
                            min_rtt_us,
                            queued_us: queued.as_micros().min(u128::from(u64::MAX)) as u64,
                        },
                        rtt_us,
                        retained,
                        if download { written } else { 0 },
                    )
                })
        {
            conn.set_max_pacing_rate(stats.path.pacing_epoch, limit);
        }
        self.delivery.observe(
            now_us,
            rtt_us,
            stats.path.cwnd,
            retained,
            unsent,
            self.loss_permille(),
            acked,
        );
        // Liveness can recover on a PING ACK. Keep the delivery estimate and
        // loss history on the same connection while Quinn probes its backlog.
        if !writer.reachable.load(Ordering::Acquire)
            && retained >= PAYLOAD as u64
            && acked_delta == 0
        {
            self.delivery.record_drought(now_us, acked, 1);
        }
        let mut own_service = service_bound_capped(conn, self.window_bound(conn));
        if let Some(ceiling) = self.delivery.ceiling_bytes_per_ms
            && ceiling.saturating_mul(4) < own_service
        {
            own_service = ceiling;
        }
        self.update(
            now_us,
            CreditSample {
                cwnd: stats.path.cwnd,
                rtt_us,
                sent: stats.path.sent_packets,
                lost: stats.path.lost_packets,
                queued: queued_ms > target_ms as f64 * 0.5,
                deeply_queued: queued_ms > target_ms.max(20) as f64,
                probing: conn.probing_rtt_hint(),
                // Retained data can already be in the network. Expand once
                // storage is well utilized and QUIC has packetized most of it.
                storage_limited: retained + 2 * PAYLOAD as u64 >= self.current
                    && unsent <= 3 * PAYLOAD as u64,
                ack_progress,
                retained,
                unsent,
                bulk_written: written,
                initial_window,
                faster_route: own_service.saturating_mul(3) < best_service,
            },
        )
    }

    pub(super) fn window_bound(&self, conn: &quinn::Connection) -> u64 {
        if self.connection == Some(conn.stable_id()) && self.current > 0 {
            self.current
        } else {
            MAX_SEND_WINDOW
        }
    }

    pub(super) fn effective_service(&self, conn: &quinn::Connection) -> u64 {
        let mut service = service_bound_capped(conn, self.window_bound(conn));
        if self.connection != Some(conn.stable_id()) {
            return service.max(1);
        }
        let loss_permille = self.loss_permille().min(1_000);
        if loss_permille >= 150 {
            let surviving = 1_000u64.saturating_sub(loss_permille);
            service =
                (service.saturating_mul(surviving).saturating_mul(surviving) / 1_000_000).max(1);
        }
        if let Some(ceiling) = self.delivery.ceiling_bytes_per_ms {
            service = service.min(ceiling);
        }
        service.max(1)
    }

    pub(super) fn loss_permille(&self) -> u64 {
        if self.lossy_streak >= 3 {
            self.loss_permille
        } else {
            0
        }
    }

    fn update(&mut self, now_us: u64, sample: CreditSample) -> Option<u64> {
        let packets = sample.sent.saturating_sub(self.sent);
        let losses = sample.lost.saturating_sub(self.lost);
        self.sampled_us = now_us;
        self.sent = sample.sent;
        self.lost = sample.lost;
        let loss_packets = sample.sent.saturating_sub(self.loss_window_sent);
        let loss_count = sample.lost.saturating_sub(self.loss_window_lost);
        if loss_packets >= 16 {
            self.loss_window_sent = sample.sent;
            self.loss_window_lost = sample.lost;
            let sample_permille = (loss_count.saturating_mul(1_000) / loss_packets).min(1_000);
            self.loss_permille = if self.loss_permille == 0 {
                sample_permille
            } else {
                (self.loss_permille * 3 + sample_permille * 5) / 8
            };
            if loss_packets >= 64 && sample_permille >= 350 {
                // Require a second consecutive loss window (>=3) before penalizing
                // path service, so a single 1-RTT BBR Startup full-pipe probe
                // tail-drop burst on a shallow queue never masquerades as a
                // sustained lossy link while genuine blackholes engage in ~200 ms.
                self.lossy_streak = self.lossy_streak.saturating_add(2);
                self.loss_permille = self.loss_permille.max(sample_permille);
            } else if sample_permille >= 120 {
                self.lossy_streak = self.lossy_streak.saturating_add(1);
            } else if sample_permille < 80 {
                self.lossy_streak = 0;
                self.loss_permille /= 2;
            }
        } else if sample.retained == 0
            && sample.unsent == 0
            && self.delivery.idle_since_us.is_some_and(|since| {
                now_us.saturating_sub(since) >= ack_ceiling_idle_reset_us(sample.rtt_us)
            })
        {
            self.loss_window_sent = sample.sent;
            self.loss_window_lost = sample.lost;
            self.loss_permille = (self.loss_permille * 3) / 4;
            self.lossy_streak = 0;
        }
        if sample.unsent > SLOW_PATH_BACKLOG_THRESHOLD {
            self.first_backlog_us.get_or_insert(now_us);
        } else {
            self.first_backlog_us = None;
        }
        if sample.retained == 0 && sample.unsent == 0 {
            if self.current < MIN_SEND_WINDOW && !sample.faster_route {
                self.current = MIN_SEND_WINDOW;
                return Some(MIN_SEND_WINDOW);
            }
            return None;
        }
        if sample.probing {
            return None;
        }
        if self.max_cwnd == 0 {
            self.max_cwnd = sample.cwnd;
        } else if !sample.deeply_queued
            && sample.cwnd >= PAYLOAD as u64
            && sample.cwnd > self.max_cwnd.saturating_add(8 * 1024)
        {
            self.max_cwnd = sample.cwnd;
            self.last_cwnd_growth_us = now_us;
        }
        let ramp_grace_us = sample.rtt_us.saturating_mul(2).max(250_000);
        let startup_ramping = self.acked < sample.initial_window
            && self.last_cwnd_growth_us > 0
            && !sample.deeply_queued
            && (packets < 24 || losses.saturating_mul(100) < packets.saturating_mul(25))
            && now_us.saturating_sub(self.last_cwnd_growth_us) <= ramp_grace_us;
        if startup_ramping && sample.unsent > SLOW_PATH_BACKLOG_THRESHOLD {
            self.first_backlog_us = Some(now_us);
        }
        let backlog_persisted = !startup_ramping
            && self.first_backlog_us.is_some_and(|since| {
                now_us.saturating_sub(since) >= sample.rtt_us.max(BRAKE_COOLDOWN_MIN_US)
            });
        let min_bulk = if sample.faster_route {
            COLD_BULK_MIN_BYTES
        } else {
            INITIAL_SEND_WINDOW
        };
        let exercised = (sample.bulk_written >= min_bulk && !startup_ramping) || backlog_persisted;
        let exercised_slow = exercised && sample.faster_route;
        // When Quinn has already packetized and sent nearly all local stream data
        // (`unsent <= 64 KiB`) without deep RTT queueing, `retained` represents
        // in-network RACK packet-retransmission history (which can span 2-4 RTTs
        // under WAN packet loss even while `RecoveryState` dips `cwnd`). Keep at
        // least `4 * PAYLOAD` (128 KiB) of write headroom above `retained` so
        // unacknowledged RACK history never starves new packet transmission.
        let actually_pinned = sample.storage_limited
            && sample.retained.saturating_add(2 * PAYLOAD as u64) >= self.current
            && sample.unsent <= SLOW_PATH_WRITER_MARGIN;
        let retained_floor = if !exercised_slow
            && !sample.deeply_queued
            && actually_pinned
            && (sample.ack_progress || sample.bulk_written >= INITIAL_SEND_WINDOW)
        {
            let max_retained = if sample.queued {
                2 * INITIAL_SEND_WINDOW
            } else {
                MAX_SEND_WINDOW * 3 / 4
            };
            let cap = if sample.ack_progress {
                max_retained
            } else {
                self.current.min(max_retained)
            };
            sample.retained.saturating_add(4 * PAYLOAD as u64).min(cap)
        } else {
            0
        };
        // Bound QUIC stream send storage proportionally to actual `cwnd` once
        // bulk traffic has exercised the path, so a 25-95 KiB cwnd link never
        // buffers 2 MiB of stale stream bytes. Do not pull an earned window
        // down solely on a 1-RTT BBR `RecoveryState` cwnd dip unless unsent
        // stream bytes have actually persisted for an RTT.
        let raw_cwnd_cap = sample
            .cwnd
            .saturating_mul(2)
            .max(sample.cwnd.saturating_add(SLOW_PATH_WRITER_MARGIN))
            .max(retained_floor)
            .clamp(MIN_SEND_WINDOW, MAX_SEND_WINDOW);
        let slow_cap = sample
            .cwnd
            .saturating_mul(3)
            .div_ceil(2)
            .max(sample.cwnd.saturating_add(SLOW_PATH_WRITER_MARGIN))
            .clamp(SLOW_PATH_MIN_WINDOW, MAX_SEND_WINDOW);
        let cwnd_cap = if exercised_slow {
            slow_cap
        } else if exercised {
            raw_cwnd_cap
        } else {
            raw_cwnd_cap.max(INITIAL_SEND_WINDOW)
        };
        let effective_cap = if backlog_persisted {
            cwnd_cap
        } else {
            cwnd_cap.max(self.current).min(MAX_SEND_WINDOW)
        };
        // Queue-only braking trims excess buffer above `bdp_floor` (`<= 2 MiB`,
        // matching 0.7.2's `WINDOW` floor) so multi-path sessions never pin
        // 3-4 MiB per path of standing queue when an overshot BBR Startup `cwnd`
        // gets trapped in `app_limited`, while keeping Quinn out of `app_limited`
        // on moderate-BDP WAN paths.
        let effective_bdp_cwnd =
            if !exercised_slow && !sample.deeply_queued && sample.unsent <= SLOW_PATH_WRITER_MARGIN
            {
                sample.cwnd.max(self.max_cwnd / 2)
            } else {
                sample.cwnd
            };
        let bdp_cap = if sample.deeply_queued || (sample.queued && sample.cwnd > MAX_SEND_WINDOW) {
            2 * INITIAL_SEND_WINDOW
        } else {
            MAX_SEND_WINDOW * 3 / 4
        };
        let bdp_floor = effective_bdp_cwnd
            .saturating_add(2 * SLOW_PATH_WRITER_MARGIN)
            .max(retained_floor)
            .clamp(
                MIN_SEND_WINDOW,
                bdp_cap
                    .max(retained_floor)
                    .min(effective_cap.max(MIN_SEND_WINDOW)),
            );
        let slow_window = slow_cap.min(effective_cap);
        // Never crush a primary or peer-speed path below `bdp_floor` (`cwnd + 128 KiB`)
        // under heavy WAN packet loss: QUIC stream `retained` bytes must span 2-3 RTTs
        // of RACK packet retransmission without stalling new packet transmission. Only
        // an already-outpaced slow sibling (`exercised_slow`) steps down to
        // `SLOW_PATH_MIN_WINDOW` under >=25% loss.
        let policer_loss = exercised_slow
            && packets >= 24
            && losses.saturating_mul(100) >= packets.saturating_mul(25);
        // Only severe loss (>= 5%, or >= 3% while also queued) indicates buffer
        // overflow / policer overshoot; 1-2% random WAN loss must not collapse
        // a healthy BBR path's stream window.
        let severe_loss = policer_loss
            || (packets >= 24
                && (losses.saturating_mul(100) >= packets.saturating_mul(5)
                    || (sample.queued && losses.saturating_mul(100) >= packets.saturating_mul(3))));
        let brake_ready = self.last_brake_us == 0
            || now_us.saturating_sub(self.last_brake_us)
                >= sample.rtt_us.max(BRAKE_COOLDOWN_MIN_US);
        let must_shrink = self.current > effective_cap
            || (exercised_slow
                && slow_window < self.current
                && sample.unsent > SLOW_PATH_BACKLOG_THRESHOLD);
        let restore_floor = (self.current < MIN_SEND_WINDOW && !sample.faster_route)
            || self.current < retained_floor;
        let can_grow =
            sample.storage_limited && sample.ack_progress && packets >= 12 && !sample.deeply_queued;
        let is_return_bulk = sample.initial_window >= INITIAL_SEND_WINDOW;
        let bdp_catchup = is_return_bulk
            && !policer_loss
            && (!exercised_slow || !sample.deeply_queued)
            && sample.storage_limited
            && sample.unsent <= SLOW_PATH_WRITER_MARGIN
            && sample.ack_progress
            && packets >= 12
            && self.current < bdp_floor.min(cwnd_cap)
            && (!can_grow || severe_loss || now_us < self.loss_hold_until_us);
        if !must_shrink
            && !restore_floor
            && !bdp_catchup
            && !can_grow
            && packets < 32
            && !sample.queued
            && !severe_loss
        {
            return None;
        }
        let next = if bdp_catchup {
            if severe_loss {
                self.loss_cautious_until_us = now_us.saturating_add(LOSS_CAUTIOUS_US);
            }
            let cap = if exercised_slow {
                bdp_floor.min(slow_window)
            } else {
                bdp_floor
            };
            let step = (self.current / 2).clamp(SEND_WINDOW_GROWTH, SEND_WINDOW_MAX_GROWTH / 2);
            (self.current + step)
                .min(cap)
                .max(retained_floor)
                .min(cwnd_cap)
        } else if self.current < retained_floor && !can_grow {
            retained_floor
        } else if severe_loss {
            // Shrink excess buffering above `bdp_floor` at most once per RTT on
            // moderate loss. Under >=20% policer loss (where BBRv1 ignores loss
            // on shallow/zero-queue policers and inflates `cwnd`), allow the
            // window to step down to `MIN_SEND_WINDOW` / `SLOW_PATH_MIN_WINDOW`.
            self.loss_hold_until_us = now_us.saturating_add(LOSS_HOLD_US);
            self.loss_cautious_until_us = now_us.saturating_add(LOSS_CAUTIOUS_US);
            if brake_ready {
                let target = if policer_loss {
                    let floor = if exercised_slow {
                        SLOW_PATH_MIN_WINDOW
                    } else {
                        MIN_SEND_WINDOW
                    };
                    (self.current / 2)
                        .max(floor)
                        .min(self.current)
                        .min(effective_cap)
                } else {
                    (self.current.saturating_mul(3) / 4)
                        .max(bdp_floor)
                        .min(self.current)
                        .min(effective_cap)
                };
                self.loss_ceiling = Some(target);
                self.last_brake_us = now_us;
                target
            } else {
                self.current.min(effective_cap)
            }
        } else if exercised_slow
            && slow_window < self.current
            && sample.unsent > SLOW_PATH_BACKLOG_THRESHOLD
        {
            slow_window.min(self.current)
        } else if sample.deeply_queued && self.current > bdp_floor && brake_ready {
            self.last_brake_us = now_us;
            (self.current.saturating_mul(3) / 4)
                .max(bdp_floor)
                .min(self.current)
                .min(effective_cap)
        } else if sample.queued
            && sample.unsent > SLOW_PATH_WRITER_MARGIN
            && self.current > bdp_floor
            && brake_ready
        {
            // A short RTT excursion need not discard an entire flight of
            // earned storage. Only trim when unsent stream backlog exists
            // above the path's BDP floor.
            self.last_brake_us = now_us;
            self.current
                .saturating_sub(SEND_WINDOW_BRAKE)
                .max(bdp_floor)
                .min(self.current)
                .min(effective_cap)
        } else if self.current < MIN_SEND_WINDOW && !sample.faster_route {
            MIN_SEND_WINDOW.min(cwnd_cap)
        } else if can_grow {
            let sample_has_loss = packets >= 16 && losses.saturating_mul(100) >= packets;
            if now_us < self.loss_hold_until_us {
                self.loss_ceiling
                    .map_or(self.current, |ceiling| self.current.min(ceiling))
                    .max(retained_floor)
                    .min(cwnd_cap)
            } else if sample_has_loss || sample.queued {
                (self.current + SEND_WINDOW_GROWTH)
                    .min(bdp_floor.max(self.current))
                    .max(retained_floor)
                    .min(cwnd_cap)
            } else if now_us < self.loss_cautious_until_us {
                (self.current + SEND_WINDOW_GROWTH)
                    .max(retained_floor)
                    .min(cwnd_cap)
            } else {
                self.loss_ceiling = None;
                let step = self
                    .current
                    .clamp(SEND_WINDOW_GROWTH, SEND_WINDOW_MAX_GROWTH);
                (self.current + step).max(retained_floor).min(cwnd_cap)
            }
        } else {
            self.current.min(effective_cap)
        };
        if next == self.current {
            return None;
        }
        self.current = next;
        Some(next)
    }
}

#[derive(Clone)]
pub(super) struct Writer {
    pub(super) tx: mpsc::Sender<WritePart>,
    reachable: Arc<AtomicBool>,
    written_bytes: Arc<AtomicU64>,
    loss_permille: Arc<AtomicU64>,
}
impl Writer {
    /// Keep transport credit and loss observations per connection, with an
    /// independent writer queue and recovery ownership for each body.
    pub(super) fn companion(&self, ready: Option<Arc<Notify>>) -> (Self, Reader) {
        let (mut writer, reader) = writer_channel(PATH_QUEUE, ready);
        writer.written_bytes = self.written_bytes.clone();
        writer.loss_permille = self.loss_permille.clone();
        (writer, reader)
    }

    pub(super) fn set_reachable(&self, reachable: bool) {
        self.reachable
            .store(reachable && !self.tx.is_closed(), Ordering::Release);
    }
    pub(super) fn written_bytes(&self) -> u64 {
        self.written_bytes.load(Ordering::Relaxed)
    }
    pub(super) fn set_loss_permille(&self, loss_permille: u64) {
        self.loss_permille
            .store(loss_permille.min(1_000), Ordering::Relaxed);
    }
    pub(super) fn loss_permille(&self) -> u64 {
        self.loss_permille.load(Ordering::Relaxed)
    }

    pub(super) fn recovery_owner(&self) -> &Arc<AtomicBool> {
        &self.reachable
    }
}
pub(super) struct Reader {
    pub(super) rx: mpsc::Receiver<WritePart>,
    reachable: Arc<AtomicBool>,
    ready: Option<Arc<Notify>>,
}
impl Drop for Reader {
    fn drop(&mut self) {
        self.rx.close();
        self.reachable.store(false, Ordering::Release);
        if let Some(ready) = &self.ready {
            ready.notify_one();
        }
    }
}

/// Retains the stream's failure callback while the bounded native writer owns
/// the payload, without retaining its producer-queue reservation.
pub(super) struct Flight {
    hold: Option<Arc<outbound::Hold>>,
    written: bool,
}
impl Flight {
    #[cfg(test)]
    fn new(
        pending: outbound::Pending,
        path: u8,
        rtt: std::time::Duration,
        reachable: Arc<AtomicBool>,
    ) -> Self {
        Self::new_with_ect(
            pending.hold,
            path,
            rtt,
            std::time::Duration::ZERO,
            reachable,
        )
    }

    fn new_with_ect(
        hold: Option<Arc<outbound::Hold>>,
        path: u8,
        rtt: std::time::Duration,
        expected_rtt: std::time::Duration,
        reachable: Arc<AtomicBool>,
    ) -> Self {
        if let Some(hold) = &hold {
            hold.reliable_handoff_with_ect(path, rtt, expected_rtt, Instant::now(), reachable);
        }
        Self {
            hold,
            written: false,
        }
    }
}
impl Drop for Flight {
    fn drop(&mut self) {
        if !self.written
            && let Some(hold) = &self.hold
        {
            hold.reliable_cancel();
        }
    }
}
pub(super) struct WritePart {
    data: Bytes,
    start: Option<Flight>,
    last: bool,
    reservation: Option<Reservation>,
}

type Refunds = [AtomicUsize; super::MAX_PATHS];

/// One mixed part stays counted both in its channel and while its writer owns it.
/// The token is never cloned; dropping its sole owner returns exactly its charge.
struct QueuedPart {
    counter: Arc<AtomicUsize>,
    bytes: usize,
}
impl QueuedPart {
    fn new(counter: Arc<AtomicUsize>, bytes: usize) -> Self {
        counter.fetch_add(bytes, Ordering::AcqRel);
        Self { counter, bytes }
    }
}
impl Drop for QueuedPart {
    fn drop(&mut self) {
        self.counter.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

struct Reservation {
    refunds: Arc<Refunds>,
    ready: Arc<Notify>,
    group: usize,
    cost: usize,
    queued: Option<QueuedPart>,
}
impl Drop for Reservation {
    fn drop(&mut self) {
        // Release held bytes before waking a sender that may immediately retry.
        drop(self.queued.take());
        if self.cost != 0 {
            self.refunds[self.group].fetch_add(self.cost, Ordering::Relaxed);
        }
        self.ready.notify_one();
    }
}

#[cfg(test)]
pub(super) fn channel() -> (Writer, Reader) {
    writer_channel(PATH_QUEUE, None)
}

pub(super) fn channel_with_notify(ready: Option<Arc<Notify>>) -> (Writer, Reader) {
    writer_channel(PATH_QUEUE, ready)
}

pub(super) fn mixed_channel() -> (Writer, Reader) {
    writer_channel(1, None)
}

fn writer_channel(queue: usize, ready: Option<Arc<Notify>>) -> (Writer, Reader) {
    let (tx, rx) = mpsc::channel(queue);
    let reachable = Arc::new(AtomicBool::new(true));
    (
        Writer {
            tx,
            reachable: reachable.clone(),
            written_bytes: Arc::new(AtomicU64::new(0)),
            loss_permille: Arc::new(AtomicU64::new(0)),
        },
        Reader {
            rx,
            reachable,
            ready,
        },
    )
}

pub(super) fn reserve_udp_carrier(conn: &quinn::Connection, stream: u64) {
    let id = quinn::VarInt::from_u64(stream).expect("valid HTTP/3 stream ID");
    // One full native record and its length/HTTP3 framing.
    conn.reserve_stream_send_window(id.into(), (PAYLOAD + HEADER_BYTES + 16) as u64);
}

pub(super) fn data(flow: u32, payload: &[u8]) -> bool {
    stream::stream_id(flow).is_some() && !stream::is_ack_flow(flow) && payload.first() == Some(&0)
}
pub(super) fn bulk_data(flow: u32, payload: &[u8]) -> bool {
    // An ACK request must bypass a full native response body. It retains no
    // payload and uses the same short DATAGRAM lane as other stream control.
    data(flow, payload) && !stream::is_ack_request(payload)
}
pub(super) fn enqueue(item: QueuedRecord, queue: &mut outbound::Queue) {
    let QueuedRecord {
        record,
        created,
        hold,
    } = item;
    let flow = record.flow;
    let id = record.id;
    // Queue rejection drops the unadmitted hold; the stream retains its bytes
    // and retries through the normal bounded producer backpressure.
    let _ = queue.push(outbound::Pending {
        game_datagram: false,
        data: record.into_native(),
        created,
        flow: Some(flow),
        record_id: Some(id),
        block: None,
        small: false,
        hold,
    });
}

/// Uses the same aggregate/group credit as datagrams. Each successful pop
/// rotates logical flows, and a full path never blocks an available sibling.
#[allow(clippy::too_many_arguments)]
pub(super) fn drain(
    queue: &mut outbound::Queue,
    paths: &[OutPath],
    credits: &[Credit; super::MAX_PATHS],
    download: bool,
    silent: u8,
    cursor: &mut usize,
    pacer: &mut outbound::Pacer,
    groups: &mut [outbound::Pacer; super::MAX_PATHS],
) {
    if queue.front(false).is_none() {
        return;
    }
    #[derive(Clone, Copy, Default)]
    struct PathSnapshot {
        active: bool,
        probing: bool,
        rtt_us: u64,
        queued_us: u64,
        arrival_us: u64,
        rank_cap: u64,
        ext_cap: u64,
        cwnd: u64,
        retained: u64,
        staged: u64,
        unsent: u64,
        service: u64,
        idle_probe_service: u64,
        written: u64,
        loss_permille: u64,
    }
    let mut snapshots = [PathSnapshot::default(); super::MAX_PATHS];
    let mut active_native = 0usize;
    let mut best_service = 0u64;
    let mut has_udp_carrier = false;
    for path in paths.iter() {
        if !path.open() || silent & (1 << path.id) != 0 {
            continue;
        }
        let Some(writer) = &path.native_return else {
            continue;
        };
        if !writer.reachable.load(Ordering::Acquire) {
            continue;
        }
        has_udp_carrier |= path.native_udp.is_some();
        let id = usize::from(path.id);
        let rank_download = download && paths.len() >= 2;
        let backlog = rank_download.then(|| path.conn.stream_send_backlog_hint());
        let (retained, unsent) = backlog.map_or_else(
            || path.conn.stream_send_buffer_bytes(),
            |s| (s.retained, s.unsent),
        );
        let cwnd = path.conn.cwnd_hint();
        let staged = (std::iter::once(writer)
            .chain(path.native_udp.iter())
            .map(|writer| writer.tx.max_capacity() - writer.tx.capacity())
            .sum::<usize>()
            * PAYLOAD) as u64;
        let probing = path.conn.probing_rtt_hint();
        let raw_rtt_us = path.conn.rtt_hint().as_micros() as u64;
        let min_rtt_us = path.conn.min_rtt_hint().as_micros() as u64;
        let queued_us = raw_rtt_us.saturating_sub(min_rtt_us);
        // Use only sustained sliding-window loss (`Credit::loss_permille`), not
        // cumulative `lost_packets / sent_packets` which retains BBR Startup
        // full-pipe probe drops long after the path has stabilized in ProbeBW.
        let loss_permille = writer
            .loss_permille()
            .max(credits[id].loss_permille())
            .min(1_000);
        let mut service = service_bound_capped(&path.conn, credits[id].window_bound(&path.conn));
        if unsent > 0
            && cwnd <= PAYLOAD as u64
            && let Some(pacing_bps) = path.conn.pacing_rate_bps_hint()
        {
            // Near BBR's `min_cwnd` floor, `cwnd / RTT` stops shrinking even on a
            // sub-megabit uplink; bound service by the actual pacing rate.
            service = service.min((pacing_bps / 8_000).max(1));
        }
        let mut idle_probe_service = service;
        if retained == 0
            && unsent == 0
            && staged == 0
            && queued_us <= 30_000
            && loss_permille < 120
            && credits[id].delivery.ceiling_bytes_per_ms.is_none()
            && let Some(pacing_bps) = path.conn.pacing_rate_bps_hint()
        {
            // Exiting idle after a clean keepalive loss can leave BBR `window()`
            // at `min_cwnd` for one RTT. Allow at most one wakeup record (`queued == 0`)
            // to use `pacing_rate` without piling multiple 32 KiB chunks onto a
            // queue-inflated or loss-crushed sub-PAYLOAD `cwnd`.
            idle_probe_service = service.max(pacing_bps / 8_000);
        }
        let rtt_us = if loss_permille >= 150 {
            let surviving = 1_000u64.saturating_sub(loss_permille);
            service =
                (service.saturating_mul(surviving).saturating_mul(surviving) / 1_000_000).max(1);
            idle_probe_service = (idle_probe_service
                .saturating_mul(surviving)
                .saturating_mul(surviving)
                / 1_000_000)
                .max(1);
            raw_rtt_us.saturating_mul(2)
        } else {
            raw_rtt_us
        };
        if let Some(ceiling) = credits[id].delivery.ceiling_bytes_per_ms {
            service = service.min(ceiling);
            idle_probe_service = idle_probe_service.min(ceiling);
        }
        let (arrival_us, rank_cap, ext_cap) = if let Some(backlog) = backlog {
            let native_rate = path.conn.pacing_rate_bps_hint().unwrap_or(u64::MAX) / 8_000;
            let ext_cap = backlog.pacing_cap.unwrap_or(u64::MAX) / 1_000;
            let rank_cap = native_rate.min(ext_cap).max(1);
            (
                download_arrival_delay_us(
                    raw_rtt_us,
                    min_rtt_us,
                    backlog.in_flight,
                    idle_probe_service.min(rank_cap),
                    backlog.ack_gap_span,
                ),
                rank_cap,
                ext_cap.max(1),
            )
        } else {
            (rtt_us / 2, u64::MAX, u64::MAX)
        };
        snapshots[id] = PathSnapshot {
            active: true,
            probing,
            rtt_us,
            queued_us,
            arrival_us,
            rank_cap,
            ext_cap,
            cwnd,
            retained,
            staged,
            unsent,
            service,
            idle_probe_service,
            written: writer.written_bytes(),
            loss_permille,
        };
        active_native += 1;
        if !probing {
            best_service = best_service.max(idle_probe_service.min(rank_cap));
        }
    }
    let mut local_dispatched = [0u64; super::MAX_PATHS];
    let mut udp_uplink_arrival = [None; super::MAX_PATHS];
    let mut deferred_flows = 0;
    for _ in 0..16 {
        let Some(front) = queue.front(false) else {
            break;
        };
        let ordered_udp = front.flow.is_some_and(super::tcp::is_ordered_udp_data);
        let avoid_path = front.hold.as_ref().and_then(|hold| hold.avoid_path());
        if let Some(avoid) = avoid_path {
            let healthy_rescue_sibling = paths.iter().any(|p| {
                let pid = usize::from(p.id);
                p.id != avoid && snapshots[pid].active && snapshots[pid].loss_permille < 120
            });
            if !healthy_rescue_sibling {
                // Every active sibling is missing or itself in >=12% sustained
                // loss: drop the speculative 32 KiB duplicate so QUIC packet-level
                // retransmission preserves scarce link capacity.
                let _ = queue.pop(false);
                continue;
            }
        }
        let cost = wire_cost(front.data.len());
        if !pacer.available(cost) {
            break;
        }
        let mut order = rotated_path_order(paths.len(), *cursor);
        let order = &mut order[..paths.len()];
        let mut path_ranks: [(bool, u64); super::MAX_PATHS] = [(true, u64::MAX); super::MAX_PATHS];
        let mut runway_capped = [false; super::MAX_PATHS];
        let mut runway_blocked = false;
        let mut best_ect_us = u64::MAX;
        let mut straggler_limit_us = u64::MAX;
        let has_non_avoid = avoid_path.is_some() && active_native >= 2;
        // A busy path refreshes its RTT on every ACK while an idle sibling
        // can still have its handshake RTT. Rotate sub-millisecond bulk
        // completions so every such path can collect fresh samples.
        // Keep the original estimates for admission and recovery.
        let tie_us = if !ordered_udp && avoid_path.is_none() && front.data.len() >= PAYLOAD / 2 {
            1_000
        } else {
            0
        };
        if active_native >= 2 {
            // In-order TCP delivery waits for the oldest record, and interactive
            // responses larger than the DATAGRAM bypass should avoid a deeply
            // queued or RTT-probing sibling path. Rank 2+ paths by estimated
            // completion time using the batch-start snapshot of queued bytes
            // plus `local_dispatched` so each record is counted once.
            for path in paths.iter() {
                let id = usize::from(path.id);
                let snap = snapshots[id];
                if !snap.active
                    || (ordered_udp
                        && path
                            .native_udp
                            .as_ref()
                            .is_none_or(|writer| !writer.reachable.load(Ordering::Acquire)))
                {
                    continue;
                }
                let transport_queue = if download { snap.unsent } else { snap.retained };
                let queued = transport_queue
                    .saturating_add(snap.staged)
                    .saturating_add(local_dispatched[id]);
                let total_written = snap.written.saturating_add(local_dispatched[id]);
                let cold = total_written < COLD_BULK_MIN_BYTES
                    && snap.unsent.saturating_add(local_dispatched[id])
                        <= SLOW_PATH_BACKLOG_THRESHOLD;
                let rank_service = if queued == 0 || snap.cwnd >= 2 * PAYLOAD as u64 {
                    snap.idle_probe_service
                } else {
                    snap.service
                }
                .min(snap.rank_cap);
                let arrival_us = if ordered_udp && !download {
                    *udp_uplink_arrival[id].get_or_insert_with(|| {
                        snap.arrival_us.max(udp_arrival_delay_us(
                            path.conn.rtt_hint().as_micros() as u64,
                            path.conn.min_rtt_hint().as_micros() as u64,
                            super::small_delivery::receiver_delay_us(path),
                        ))
                    })
                } else {
                    snap.arrival_us
                };
                let rank = path_completion_rank(
                    snap.probing,
                    arrival_us,
                    queued,
                    front.data.len() as u64,
                    rank_service,
                    cold,
                    best_service.min(snap.ext_cap),
                );
                path_ranks[id] = rank;
                if !rank.0 && (!has_non_avoid || Some(path.id) != avoid_path) {
                    best_ect_us = best_ect_us.min(rank.1);
                }
                // Leave the original bulk record unbound once an already-warmed path
                // has a full paced runway, while preserving `best_ect_us` so a full
                // fast path still prevents spilling onto a genuinely slow straggler.
                if download
                    && avoid_path.is_none()
                    && front.data.len() >= PAYLOAD / 2
                    && total_written >= INITIAL_SEND_WINDOW
                    && queued.saturating_add(front.data.len() as u64)
                        > download_runway(rank_service)
                {
                    runway_capped[id] = true;
                    runway_blocked = true;
                }
            }
            if best_ect_us < u64::MAX {
                straggler_limit_us = best_ect_us.saturating_mul(2).saturating_add(150_000);
            }
            rank_path_order(order, |i| {
                let path = &paths[i];
                let avoided = Some(path.id) == avoid_path;
                let Some(writer) = path.native_writer(ordered_udp) else {
                    return (true, true, true, true, u64::MAX);
                };
                let full = writer.tx.capacity() == 0;
                let id = usize::from(path.id);
                let (probing, ect) = path_ranks[id];
                (avoided, runway_capped[id], full, probing, ect.max(tie_us))
            });
        }
        let ready = order.iter().copied().find_map(|i| {
            let path = &paths[i];
            let id = usize::from(path.id);
            if !snapshots[id].active || !groups[usize::from(path.group)].available(cost) {
                return None;
            }
            if active_native >= 2 {
                if path_ranks[id].1 == u64::MAX || runway_capped[id] {
                    return None;
                }
                if has_non_avoid && Some(path.id) == avoid_path {
                    return None;
                }
                if straggler_limit_us < u64::MAX {
                    let (probing, ect) = path_ranks[id];
                    let service = snapshots[id].service.min(snapshots[id].rank_cap);
                    let max_queue_us = if download && service < 8_000 {
                        120_000
                    } else {
                        250_000
                    };
                    if service.saturating_mul(3) < best_service
                        && snapshots[id].queued_us > max_queue_us
                    {
                        return None;
                    }
                    let path_limit_us = if service.saturating_mul(2) < best_service {
                        if download && service < 8_000 {
                            let limit = best_ect_us
                                .saturating_mul(3)
                                .div_ceil(2)
                                .saturating_add(60_000);
                            if best_service >= 2_000 {
                                limit.min(260_000)
                            } else {
                                limit
                            }
                        } else if best_service >= 2_000 {
                            straggler_limit_us.min(420_000)
                        } else {
                            straggler_limit_us
                        }
                    } else {
                        straggler_limit_us
                    };
                    if probing || ect > path_limit_us {
                        return None;
                    }
                }
            }
            let writer = path.native_writer(ordered_udp)?;
            if !writer.reachable.load(Ordering::Acquire) {
                return None;
            }
            Some((i, writer.tx.try_reserve().ok()?, writer))
        });
        let Some((i, permit, writer)) = ready else {
            // A deferred bulk record or rescue must leave other flows eligible.
            deferred_flows += 1;
            if !(has_non_avoid || runway_blocked || has_udp_carrier)
                || deferred_flows >= queue.original_flows()
            {
                break;
            }
            queue.rotate_original();
            continue;
        };
        deferred_flows = 0;
        let pending = queue.pop(false).expect("native queue front");
        let id = usize::from(paths[i].id);
        let len = pending.data.len() as u64;
        pacer.spend(cost);
        groups[usize::from(paths[i].group)].spend(cost);
        local_dispatched[id] = local_dispatched[id].saturating_add(len);
        let before = writer.written_bytes.fetch_add(len, Ordering::Relaxed);
        let rtt = paths[i].conn.rtt_hint();
        let expected_rtt = if active_native >= 2 && path_ranks[id].1 < u64::MAX {
            let full_queued = snapshots[id]
                .retained
                .saturating_add(snapshots[id].staged)
                .saturating_add(local_dispatched[id]);
            let drain_us = full_queued.saturating_mul(1_000) / snapshots[id].service.max(1);
            std::time::Duration::from_micros(snapshots[id].rtt_us.saturating_add(drain_us))
        } else {
            std::time::Duration::ZERO
        };
        permit.send(WritePart {
            data: pending.data,
            start: Some(Flight::new_with_ect(
                pending.hold,
                paths[i].id,
                rtt,
                expected_rtt,
                writer.reachable.clone(),
            )),
            last: true,
            reservation: None,
        });
        // Keep consecutive writes together for at most one writer queue
        // worth of bytes. Recheck completion time and credit on every record.
        const QUANTUM: u64 = (PATH_QUEUE * PAYLOAD) as u64;
        let same_batch =
            tie_us != 0 && path_ranks[id].1 <= tie_us && before % QUANTUM + len < QUANTUM;
        *cursor = if same_batch { i } else { (i + 1) % paths.len() };
    }
}

// One H3 DATA fragment fits even the minimum sender bucket. H3 boundaries
// are independent of the application record decoded from the response body.
const PART_BYTES: usize = 2048;
const MIN_PART_BYTES: usize = 64;
const H3_PART_ALLOWANCE: usize = 16;
pub(super) const MIXED_SEND_WINDOW: u64 = 1024 * 1024;
const PART_WIRE_BYTES: usize = wire_cost(PART_BYTES + H3_PART_ALLOWANCE);

fn mixed_unsent_runway(service_bytes_per_ms: u64) -> u64 {
    // Leave most of the Game deadline outside native STREAM storage. The tiny
    // floor preserves low-rate progress; it is not a hard 2 ms latency promise.
    service_bytes_per_ms.saturating_mul(2).clamp(
        (MIN_PART_BYTES + H3_PART_ALLOWANCE) as u64,
        32 * PART_BYTES as u64,
    )
}

fn mixed_part_bytes(
    remaining: usize,
    service_bytes_per_ms: u64,
    queued: u64,
    unsent: u64,
    in_flight: u64,
    cwnd: u64,
    mtu: u16,
) -> usize {
    let pending = unsent.saturating_add(queued);
    let queue_room = mixed_unsent_runway(service_bytes_per_ms).saturating_sub(pending);
    // Reserve at most one quarter of current cwnd at native admission. This
    // soft headroom can reduce throughput and does not guarantee Game latency.
    // Convert packet-byte room using the shared wire-cost estimate. Actual
    // packet boundaries, retransmissions and concurrent Game traffic still
    // share Quinn's real congestion window.
    let reserve = (2 * u64::from(mtu) + 1).min(cwnd / 4);
    let wire_room = cwnd.saturating_sub(reserve).saturating_sub(in_flight);
    let packet = (PACKET_PAYLOAD + PACKET_ALLOWANCE) as u64;
    let payload_room = (wire_room / packet) * PACKET_PAYLOAD as u64
        + (wire_room % packet).saturating_sub(PACKET_ALLOWANCE as u64);
    let flight_room = payload_room.saturating_sub(pending);
    let count = remaining.min(
        queue_room
            .min(flight_room)
            .saturating_sub(H3_PART_ALLOWANCE as u64)
            .min(PART_BYTES as u64) as usize,
    );
    if count < remaining.min(MIN_PART_BYTES) {
        0
    } else {
        count
    }
}

#[derive(Clone, Copy)]
struct PathPaceSample {
    elapsed_us: u64,
    packets: u64,
    lost: u64,
    tx_bytes: u64,
    native_acked_delta: u64,
    rtt_excess: std::time::Duration,
}

const PACE_RECOVERY_MAX_US: u64 = 500_000;

#[derive(Default)]
struct PaceRecovery {
    after_us: u64,
    elapsed_us: u64,
    packets: u64,
    tx_bytes: u64,
}

impl PaceRecovery {
    fn reset(&mut self, now_us: u64) {
        *self = Self {
            after_us: now_us,
            ..Self::default()
        };
    }

    fn observe(
        &mut self,
        now_us: u64,
        sample: PathPaceSample,
        probing_rtt: impl Fn() -> bool,
    ) -> Option<u64> {
        if sample.packets == 0
            || sample.packets >= 48
            || sample.lost != 0
            || sample.tx_bytes == 0
            || sample.elapsed_us == 0
            || sample.elapsed_us > PACE_RECOVERY_MAX_US
            || sample.rtt_excess > std::time::Duration::from_millis(10)
            || probing_rtt()
        {
            self.reset(now_us);
            return None;
        }
        let sample_start = now_us.saturating_sub(sample.elapsed_us);
        if sample_start < self.after_us {
            // A window spanning idle or ProbeRTT must not reintroduce evidence
            // collected before that interruption.
            self.reset(now_us);
            return None;
        }
        if self.elapsed_us.saturating_add(sample.elapsed_us) > PACE_RECOVERY_MAX_US {
            self.reset(sample_start);
        }
        self.elapsed_us += sample.elapsed_us;
        self.packets = self.packets.saturating_add(sample.packets);
        self.tx_bytes = self.tx_bytes.saturating_add(sample.tx_bytes);
        if self.packets < 48 {
            return None;
        }
        let rate = (u128::from(self.tx_bytes) * 8_000_000 / u128::from(self.elapsed_us))
            .min(u128::from(u64::MAX)) as u64;
        self.reset(now_us);
        Some(rate)
    }
}

struct PathPace {
    connection: usize,
    path_epoch: u64,
    queued: Arc<AtomicUsize>,
    credit: outbound::Pacer,
    sampled_us: u64,
    packets: u64,
    lost: u64,
    tx_bytes: u64,
    native_acked: u64,
    startup_cap_limited: bool,
    clean_start: bool,
    send_window: u64,
    loss_permille: u64,
    queue_braked: bool,
    last_pressure_us: Option<u64>,
    recovery: PaceRecovery,
}
impl PathPace {
    #[cfg(test)]
    fn new(connection: usize, now_us: u64, ceiling: u64) -> Self {
        let mut credit =
            outbound::Pacer::for_sender(ceiling.min(super::GAME_RATE_BPS), 2 * PART_WIRE_BYTES);
        credit.set_rate(now_us, credit.rate());
        let clean_start = credit.rate() < ceiling.min(20_000_000);
        Self {
            connection,
            path_epoch: 0,
            queued: Arc::new(AtomicUsize::new(0)),
            credit,
            sampled_us: now_us,
            packets: 0,
            lost: 0,
            tx_bytes: 0,
            native_acked: 0,
            startup_cap_limited: false,
            clean_start,
            send_window: MIXED_SEND_WINDOW,
            loss_permille: 0,
            queue_braked: false,
            last_pressure_us: None,
            recovery: PaceRecovery {
                after_us: now_us,
                ..PaceRecovery::default()
            },
        }
    }

    fn for_connection(
        connection: usize,
        conn: &quinn::Connection,
        now_us: u64,
        ceiling: u64,
        multipath: bool,
    ) -> Self {
        let stats = conn.stats();
        let prior_lossy = stats.path.sent_packets >= 32
            && stats.path.lost_packets.saturating_mul(200) > stats.path.sent_packets;
        let initial_cap = if multipath && prior_lossy {
            8_000_000
        } else {
            super::GAME_RATE_BPS
        };
        let initial_rate = ceiling.min(initial_cap);
        let mut credit = outbound::Pacer::for_sender(initial_rate, 2 * PART_WIRE_BYTES);
        credit.set_rate(now_us, credit.rate());
        let loss_permille = if prior_lossy {
            (stats.path.lost_packets.saturating_mul(1_000) / stats.path.sent_packets.max(1))
                .min(1_000)
        } else {
            0
        };
        let send_window = if multipath && prior_lossy {
            let (retained, _) = conn.stream_send_buffer_bytes();
            let win = (384 * 1024)
                .max(retained.saturating_add(2 * PART_BYTES as u64))
                .min(MIXED_SEND_WINDOW);
            conn.set_send_window(win);
            win
        } else {
            MIXED_SEND_WINDOW
        };
        Self {
            connection,
            path_epoch: stats.path.pacing_epoch,
            queued: Arc::new(AtomicUsize::new(0)),
            credit,
            sampled_us: now_us,
            packets: stats.path.sent_packets,
            lost: stats.path.lost_packets,
            tx_bytes: stats.udp_tx.bytes,
            native_acked: stats
                .stream_payload_bytes_acked
                .saturating_sub(stats.reserved_stream_payload_bytes_acked),
            startup_cap_limited: false,
            clean_start: !prior_lossy && initial_rate < ceiling.min(20_000_000),
            send_window,
            loss_permille,
            queue_braked: false,
            last_pressure_us: None,
            recovery: PaceRecovery {
                after_us: now_us,
                ..PaceRecovery::default()
            },
        }
    }

    fn observe_work(&mut self, now_us: u64, active: bool, probing_rtt: bool) {
        if !active || probing_rtt {
            self.startup_cap_limited = false;
            self.recovery.reset(now_us);
        }
    }

    fn observe(&mut self, conn: &quinn::Connection, now_us: u64, ceiling: u64) {
        let elapsed_us = now_us.saturating_sub(self.sampled_us);
        if elapsed_us < 100_000 {
            self.credit.refill(now_us);
            return;
        }
        let stats = conn.stats();
        let path = stats.path;
        let packets = path.sent_packets.saturating_sub(self.packets);
        let lost = path.lost_packets.saturating_sub(self.lost);
        let tx_bytes = stats.udp_tx.bytes.saturating_sub(self.tx_bytes);
        let native_acked = stats
            .stream_payload_bytes_acked
            .saturating_sub(stats.reserved_stream_payload_bytes_acked);
        if self.path_epoch != path.pacing_epoch {
            // ACK totals span path epochs on the same connection. Old-path
            // deliveries must never reopen this one-time startup allowance.
            self.path_epoch = path.pacing_epoch;
            self.clean_start = false;
            self.startup_cap_limited = false;
            self.recovery.reset(now_us);
            self.native_acked = native_acked;
        }
        let native_acked_delta = native_acked.saturating_sub(self.native_acked);
        self.packets = path.sent_packets;
        self.lost = path.lost_packets;
        self.tx_bytes = stats.udp_tx.bytes;
        self.native_acked = native_acked;
        self.sampled_us = now_us;

        let applied = self.observe_rate(
            now_us,
            ceiling,
            PathPaceSample {
                elapsed_us,
                packets,
                lost,
                tx_bytes,
                native_acked_delta,
                rtt_excess: path.rtt.saturating_sub(path.min_rtt),
            },
            || conn.probing_rtt_hint(),
        );
        let queued = self.queue_braked;
        let rtt_us = path.rtt.as_micros().min(u128::from(u64::MAX)) as u64;
        if rtt_us > 0 && (self.loss_permille >= 10 || self.last_pressure_us.is_some()) {
            let (retained, _) = conn.stream_send_buffer_bytes();
            let bdp = (u128::from(applied) * u128::from(rtt_us) / 8_000_000) as u64;
            let target_win = (bdp.saturating_mul(2) + 128 * 1024)
                .max(retained.saturating_add(2 * PART_BYTES as u64))
                .clamp(256 * 1024, MIXED_SEND_WINDOW);
            self.set_window(conn, target_win);
        } else if self.send_window < MIXED_SEND_WINDOW && !queued && lost == 0 && packets >= 48 {
            // Clean traffic can outgrow the reduced window selected from handshake loss.
            self.set_window(conn, (self.send_window + 128 * 1024).min(MIXED_SEND_WINDOW));
        }
    }

    fn observe_rate(
        &mut self,
        now_us: u64,
        ceiling: u64,
        sample: PathPaceSample,
        probing_rtt: impl Fn() -> bool,
    ) -> u64 {
        let PathPaceSample {
            elapsed_us,
            packets,
            lost,
            tx_bytes,
            native_acked_delta,
            rtt_excess,
        } = sample;
        let startup_cap_limited = std::mem::take(&mut self.startup_cap_limited);
        // Capture continuity before sparse recovery consumes or resets its window.
        let uninterrupted = elapsed_us > 0
            && elapsed_us <= PACE_RECOVERY_MAX_US
            && now_us.saturating_sub(elapsed_us) >= self.recovery.after_us;
        if packets >= 16 {
            let sample_permille = (lost.saturating_mul(1_000) / packets).min(1_000);
            self.loss_permille = if sample_permille < 10 {
                self.loss_permille / 2
            } else {
                (self.loss_permille * 3 + sample_permille * 5) / 8
            };
        }

        let rate = self.credit.rate();
        let actual_bps = (u128::from(tx_bytes) * 8_000_000 / u128::from(elapsed_us.max(1)))
            .min(u128::from(ceiling)) as u64;
        let loss_base = if actual_bps >= 4_000_000 {
            rate.min(actual_bps.max(rate * 3 / 4))
        } else {
            rate
        };
        let queued = rtt_excess > std::time::Duration::from_millis(10);
        let deeply_queued = packets >= 64 && rtt_excess > std::time::Duration::from_millis(15);
        let heavy_loss = packets >= 32 && lost.saturating_mul(20) >= packets;
        let lossy = packets >= 48 && lost.saturating_mul(200) > packets;
        // Keep the original single-window confidence and loss thresholds.
        // Only sparse, continuously clean progress can borrow confidence from
        // adjacent windows, with the same measured-rate growth envelope.
        let recovery_bps = self
            .recovery
            .observe(now_us, sample, &probing_rtt)
            .map(|rate| rate.min(ceiling));
        // RTT includes both directions. Apply one gentle delay brake per
        // moderate episode without exiting initial ramp on a single upload RTT
        // bump; deep queueing or heavy loss records real bottleneck pressure so
        // the pacer cruises gently without repeatedly hitting tail drop on a
        // shared Game session.
        let next = if heavy_loss {
            self.last_pressure_us = Some(now_us);
            let cap_base = if actual_bps >= 2_000_000 {
                rate.min(actual_bps)
            } else {
                rate
            };
            (cap_base * 4 / 5).max(3_000_000)
        } else if lossy && queued {
            // Light loss needs queue evidence before native admission adds a
            // brake or extends pressure. Quinn still observes every lost packet.
            self.last_pressure_us = Some(now_us);
            (loss_base * 9 / 10).max(4_000_000)
        } else if deeply_queued && !probing_rtt() {
            self.last_pressure_us = Some(now_us);
            (rate * 19 / 20).max(4_000_000)
        } else if queued && !self.queue_braked && !probing_rtt() {
            if self.last_pressure_us.is_some() {
                self.last_pressure_us = Some(now_us);
            }
            (rate * 19 / 20).max(4_000_000)
        } else if !queued && !lossy && (packets >= 48 || recovery_bps.is_some()) && !probing_rtt() {
            // Unqueued light loss holds rate without renewing pressure; it is
            // not positive evidence for another increase.
            let (grown, headroom) = match self.last_pressure_us {
                None => (rate + rate / 10, 115),
                Some(at) if now_us.saturating_sub(at) >= 500_000 && self.loss_permille < 10 => {
                    (rate + (rate / 32).max(500_000), 110)
                }
                Some(at) if now_us.saturating_sub(at) >= 600_000 => {
                    (rate + (rate / 64).max(300_000), 105)
                }
                Some(_) => (rate, 105),
            };
            let min_envelope = if self.last_pressure_us.is_none() {
                20_000_000
            } else {
                4_000_000
            };
            let growth_bps = recovery_bps.unwrap_or(actual_bps);
            let envelope = (growth_bps.saturating_mul(headroom) / 100).max(min_envelope);
            // The conservative seed protects the period without delivery feedback.
            // Only real native ACKs and an otherwise-admissible, credit-blocked
            // part can restore the existing initial envelope. Sent packets or
            // small HTTP/3 control ACKs alone do not establish that service.
            let grown = if self.clean_start
                && startup_cap_limited
                && uninterrupted
                && (super::GAME_RATE_BPS..20_000_000).contains(&rate)
                && packets >= 48
                && lost == 0
                && self.loss_permille == 0
                && self.last_pressure_us.is_none()
                && native_acked_delta >= PART_BYTES as u64
            {
                let delivered_bps = (u128::from(native_acked_delta) * 8_000_000
                    / u128::from(elapsed_us))
                .min(u128::from(u64::MAX)) as u64;
                grown.max(rate.saturating_add(delivered_bps).min(20_000_000))
            } else {
                grown
            };
            grown.min(envelope.max(rate))
        } else {
            rate
        };
        self.queue_braked = queued;
        let applied = next.min(ceiling);
        if applied >= ceiling.min(20_000_000) {
            self.clean_start = false;
        }
        self.credit.set_rate(now_us, applied);
        applied
    }

    fn set_window(&mut self, conn: &quinn::Connection, target: u64) {
        if self.send_window != target {
            conn.set_send_window(target);
            self.send_window = target;
        }
    }
}

#[derive(Default)]
pub(super) struct MixedWrites {
    partial: [Option<(usize, Bytes)>; super::MAX_PATHS],
    refunds: Arc<Refunds>,
    pub ready: Arc<Notify>,
    path_pace: [Option<PathPace>; super::MAX_PATHS],
}

impl MixedWrites {
    fn queued_bytes(&self, path: &OutPath) -> u64 {
        self.path_pace[usize::from(path.id)]
            .as_ref()
            .filter(|pace| pace.connection == path.conn.stable_id())
            .map_or(0, |pace| pace.queued.load(Ordering::Acquire) as u64)
    }

    pub fn path_pace_bps(&self, id: u8, connection: usize) -> Option<u64> {
        self.path_pace[usize::from(id)]
            .as_ref()
            .filter(|pace| pace.connection == connection)
            .map(|pace| pace.credit.rate())
    }

    fn mixed_path_service(&self, path: &OutPath) -> u64 {
        let mut service = service_bound_capped(&path.conn, MIXED_SEND_WINDOW);
        let id = usize::from(path.id);
        let connection = path.conn.stable_id();
        if let Some(pace) = self.path_pace[id]
            .as_ref()
            .filter(|p| p.connection == connection)
        {
            service = service.min((pace.credit.rate() / 8_000).max(1));
            if pace.loss_permille >= 50 {
                let surviving = 1_000u64.saturating_sub(pace.loss_permille.min(1_000));
                service = (service.saturating_mul(surviving).saturating_mul(surviving) / 1_000_000)
                    .max(1);
            }
        }
        service.max(1)
    }

    pub fn refund(
        &self,
        pacer: &mut outbound::Pacer,
        groups: &mut [outbound::Pacer; super::MAX_PATHS],
    ) {
        for (group, refund) in groups.iter_mut().zip(self.refunds.iter()) {
            let returned = refund.swap(0, Ordering::Relaxed);
            if returned != 0 {
                group.refund(returned);
                pacer.refund(returned);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn drain(
        &mut self,
        queue: &mut outbound::Queue,
        paths: &[OutPath],
        silent: u8,
        cursor: &mut usize,
        pacer: &mut outbound::Pacer,
        groups: &mut [outbound::Pacer; super::MAX_PATHS],
        now_us: u64,
        feedback_reserve: usize,
        reserved_group: Option<u8>,
    ) {
        let mut order = rotated_path_order(paths.len(), *cursor);
        let order = &mut order[..paths.len()];
        let active_native = paths
            .iter()
            .filter(|p| {
                p.open()
                    && silent & (1 << p.id) == 0
                    && p.native_return
                        .as_ref()
                        .is_some_and(|w| w.reachable.load(Ordering::Acquire))
            })
            .count();
        let mut path_ranks: [(bool, u64); super::MAX_PATHS] = [(true, u64::MAX); super::MAX_PATHS];
        let mut path_pending = [None; super::MAX_PATHS];
        let mut straggler_limit_us = u64::MAX;
        if active_native >= 2 {
            let best_service = paths
                .iter()
                .filter(|p| {
                    p.open()
                        && silent & (1 << p.id) == 0
                        && p.native_return.is_some()
                        && !p.conn.probing_rtt_hint()
                })
                .map(|p| self.mixed_path_service(p))
                .max()
                .unwrap_or(0);
            let next_bytes = queue
                .front(false)
                .map_or(PART_BYTES as u64, |p| p.data.len() as u64);
            let mut best_ect_us = u64::MAX;
            for path in paths.iter() {
                let id = usize::from(path.id);
                let Some(writer) = &path.native_return else {
                    continue;
                };
                if !path.open()
                    || silent & (1 << id) != 0
                    || !writer.reachable.load(Ordering::Acquire)
                {
                    continue;
                }
                let staged = self.queued_bytes(path);
                let (retained, unsent) = path.conn.stream_send_buffer_bytes();
                let queued = retained.saturating_add(staged);
                path_pending[id] = Some(queued != 0);
                let cold = writer.written_bytes() < COLD_BULK_MIN_BYTES
                    && unsent <= SLOW_PATH_BACKLOG_THRESHOLD;
                let rank = path_completion_rank(
                    path.conn.probing_rtt_hint(),
                    path.conn.rtt_hint().as_micros() as u64 / 2,
                    queued,
                    next_bytes,
                    self.mixed_path_service(path),
                    cold,
                    best_service,
                );
                path_ranks[id] = rank;
                if !rank.0 {
                    best_ect_us = best_ect_us.min(rank.1);
                }
            }
            if best_ect_us < u64::MAX {
                straggler_limit_us = best_ect_us.saturating_mul(2).saturating_add(150_000);
            }
            // Finish already-started partial records first, then rank idle paths
            // by estimated completion time for new records.
            rank_path_order(order, |i| {
                let path = &paths[i];
                let id = usize::from(path.id);
                let has_partial = self.partial[id]
                    .as_ref()
                    .is_some_and(|(owner, _)| *owner == path.conn.stable_id() && path.open());
                let Some(writer) = &path.native_return else {
                    return (!has_partial, true, u64::MAX);
                };
                if !path.open() || silent & (1 << id) != 0 || writer.tx.capacity() == 0 {
                    return (!has_partial, true, u64::MAX);
                }
                let (probing, ect) = path_ranks[id];
                (!has_partial, probing, ect)
            });
        }
        for &i in order.iter() {
            let path = &paths[i];
            let id = usize::from(path.id);
            let connection = path.conn.stable_id();
            if self.partial[id]
                .as_ref()
                .is_some_and(|(owner, _)| *owner != connection || !path.open())
            {
                self.partial[id] = None;
            }
            let active = self.path_pace[id].as_ref().is_some_and(|pace| {
                pace.connection == connection
                    && path.open()
                    && silent & (1 << id) == 0
                    && path
                        .native_return
                        .as_ref()
                        .is_some_and(|writer| writer.reachable.load(Ordering::Acquire))
                    && (self.partial[id].is_some()
                        || queue.front(false).is_some()
                        || path_pending[id].unwrap_or_else(|| {
                            // With one path there was no ranking snapshot.
                            // Read held bytes first so a concurrent writer
                            // handoff cannot disappear from both observations.
                            pace.queued.load(Ordering::Acquire) != 0
                                || path.conn.stream_send_buffer_bytes().0 != 0
                        }))
            });
            if let Some(pace) = self.path_pace[id].as_mut() {
                pace.observe_work(now_us, active, path.conn.probing_rtt_hint());
            }
            if !path.open() || silent & (1 << id) != 0 {
                continue;
            }
            let Some(writer) = &path.native_return else {
                continue;
            };
            if !writer.reachable.load(Ordering::Acquire) {
                continue;
            }
            let Ok(permit) = writer.tx.try_reserve() else {
                continue;
            };
            if active_native >= 2 && self.partial[id].is_none() {
                // Only choose a new record here. A partial record must finish
                // on its current H3 writer before the next record can start.
                let avoids_path = |queue: &outbound::Queue| {
                    queue
                        .front(false)
                        .and_then(|record| record.hold.as_ref())
                        .and_then(|hold| hold.avoid_path())
                        == Some(path.id)
                };
                for _ in 0..queue.original_flows().min(16) {
                    if !avoids_path(queue) {
                        break;
                    }
                    queue.rotate_original();
                }
                if avoids_path(queue) {
                    continue;
                }
                let is_rescue = queue
                    .front(false)
                    .and_then(|record| record.hold.as_ref())
                    .and_then(|hold| hold.avoid_path())
                    .is_some();
                if !is_rescue && straggler_limit_us < u64::MAX {
                    let (probing, ect) = path_ranks[id];
                    if probing || ect > straggler_limit_us {
                        continue;
                    }
                }
            }
            let Some(bytes) = self.partial[id]
                .as_ref()
                .map(|(_, b)| b)
                .or_else(|| queue.front(false).map(|pending| &pending.data))
            else {
                continue;
            };
            let group = usize::from(path.group);
            let ceiling = pacer.rate().min(groups[group].rate());
            let slot = &mut self.path_pace[id];
            if slot
                .as_ref()
                .is_none_or(|pace| pace.connection != connection)
            {
                // Mixed channels have no Reader notification. Packetizing
                // queued STREAM bytes must wake a runway-blocked sender too.
                path.conn.set_stream_unsent_notify(self.ready.clone());
                *slot = Some(PathPace::for_connection(
                    connection,
                    &path.conn,
                    now_us,
                    ceiling,
                    active_native >= 2,
                ));
            }
            let path_pace = slot.as_mut().expect("path pacer");
            path_pace.observe(&path.conn, now_us, ceiling);
            writer.set_loss_permille(path_pace.loss_permille);
            let service = self.mixed_path_service(path);
            // Read our token first: a concurrent H3 handoff can then only count
            // bytes twice, never miss them in both this count and Quinn's snapshot.
            let staged = self.queued_bytes(path);
            let (unsent, in_flight, cwnd, mtu) = path.conn.stream_send_admission();
            let count =
                mixed_part_bytes(bytes.len(), service, staged, unsent, in_flight, cwnd, mtu);
            if count == 0 {
                continue;
            }
            let cost = wire_cost(count + H3_PART_ALLOWANCE);
            let reserve = super::GAME_PACKET_RESERVE;
            let group_reserve = if Some(path.group) == reserved_group {
                feedback_reserve.max(reserve)
            } else {
                reserve
            };
            if !pacer.available(cost + reserve.max(feedback_reserve))
                || !groups[group].available(cost + group_reserve)
            {
                continue;
            }
            let path_pace = self.path_pace[id].as_mut().expect("path pacer");
            // Estimate QUIC STREAM packet overhead on the per-path mixed
            // pacer while keeping the conservative wire allowance on shared caps.
            let pace_cost = count + H3_PART_ALLOWANCE + count.div_ceil(1200) * 48;
            if !path_pace.credit.available(pace_cost) {
                path_pace.startup_cap_limited = true;
                continue;
            }
            path_pace.credit.spend(pace_cost);
            let data = bytes.slice(..count);
            let last = count == bytes.len();
            let remaining = (!last).then(|| (connection, bytes.slice(count..)));
            let flight = self.partial[id].is_none().then(|| {
                let pending = queue.pop(false).expect("native queue front");
                let rtt = path.conn.rtt_hint();
                let expected_rtt = if active_native >= 2 {
                    let staged = self.queued_bytes(path);
                    let (retained, _) = path.conn.stream_send_buffer_bytes();
                    let full_queued = retained
                        .saturating_add(staged)
                        .saturating_add(pending.data.len() as u64);
                    let service = self.mixed_path_service(path).max(1);
                    let rtt_us = rtt.as_micros().min(u128::from(u64::MAX)) as u64;
                    std::time::Duration::from_micros(
                        rtt_us.saturating_add(full_queued.saturating_mul(1_000) / service),
                    )
                } else {
                    std::time::Duration::ZERO
                };
                Flight::new_with_ect(
                    pending.hold,
                    path.id,
                    rtt,
                    expected_rtt,
                    writer.reachable.clone(),
                )
            });
            self.partial[id] = remaining;
            pacer.spend(cost);
            groups[group].spend(cost);
            writer
                .written_bytes
                .fetch_add(data.len() as u64, Ordering::Relaxed);
            permit.send(WritePart {
                data,
                start: flight,
                last,
                reservation: Some(Reservation {
                    refunds: self.refunds.clone(),
                    ready: self.ready.clone(),
                    group,
                    cost,
                    queued: Some(QueuedPart::new(
                        self.path_pace[id]
                            .as_ref()
                            .expect("path pacer")
                            .queued
                            .clone(),
                        count + H3_PART_ALLOWANCE,
                    )),
                }),
            });
            *cursor = (i + 1) % paths.len();
        }
    }
}

pub(super) async fn write(
    conn: quinn::Connection,
    stream: h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
    input: Reader,
) {
    if let Some(ready) = &input.ready {
        conn.set_stream_unsent_notify(ready.clone());
    }
    write_parts(conn, stream, input, b"return stream failed").await;
}

pub(super) async fn write_client(
    conn: quinn::Connection,
    stream: h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
    input: Reader,
) {
    write_parts(conn, stream, input, b"upload stream failed").await;
}

// Both H3 stream types have the same send contract. Keep their writer
// accounting and cancellation order shared without boxing an async future.
trait NativeWrite {
    fn send_part(&mut self, data: Bytes) -> impl std::future::Future<Output = bool> + Send;
}
impl NativeWrite for h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes> {
    async fn send_part(&mut self, data: Bytes) -> bool {
        self.send_data(data).await.is_ok()
    }
}
impl NativeWrite for h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes> {
    async fn send_part(&mut self, data: Bytes) -> bool {
        self.send_data(data).await.is_ok()
    }
}

async fn write_parts(
    conn: quinn::Connection,
    mut stream: impl NativeWrite,
    mut input: Reader,
    failure: &[u8],
) {
    let mut flight = None;
    // Subscribe once per writer. Recreating closed() would lock the Quinn
    // connection and register a fresh waiter at both awaits for every part.
    let mut closed = std::pin::pin!(conn.closed());
    loop {
        let Some(mut part) = (tokio::select! {
            value = input.rx.recv() => value,
            _ = &mut closed => break,
        }) else {
            break;
        };
        if let Some(ready) = &input.ready {
            ready.notify_one();
        }
        if let Some(start) = part.start.take() {
            debug_assert!(flight.is_none());
            flight = Some(start);
        }
        let result = tokio::select! {
            biased;
            _ = &mut closed => break,
            result = async {
                if let Some(reservation) = part.reservation.as_mut() {
                    // Once write starts, a failing H3 operation may have
                    // submitted a prefix. Charge the grant conservatively.
                    reservation.cost = 0;
                }
                stream.send_part(part.data).await
            } => result,
        };
        if !result {
            conn.close(0u32.into(), failure);
            break;
        }
        if part.last {
            flight.take().expect("native record started").written = true;
        }
    }
}

// The channel and deferred queue hold the same permits. A slow path can
// use at most eight staged records, across old and new generations. Each
// driver can also be holding one decoded record while waiting for admission.
pub(super) const RX_PATH_RECORDS: usize = 8;

#[derive(Clone)]
pub(super) struct Ingress {
    pub tx: mpsc::Sender<Incoming>,
    pub slots: Arc<Semaphore>,
}

impl Ingress {
    pub fn new(tx: mpsc::Sender<Incoming>) -> Self {
        Self {
            tx,
            slots: Arc::new(Semaphore::new(RX_PATH_RECORDS)),
        }
    }
}

/// Native ingress gets its own process-wide byte budget before entering a
/// session queue; TCP receive credit then owns the retained/reordered bytes.
pub(super) struct Incoming {
    pub decoded: Decoded,
    _credit: OwnedSemaphorePermit,
    _slot: OwnedSemaphorePermit,
}
impl Incoming {
    pub async fn new(decoded: Decoded, slots: Arc<Semaphore>) -> Result<Self> {
        static BUDGET: OnceLock<Arc<Semaphore>> = OnceLock::new();
        let slot = slots.acquire_owned().await?;
        let budget = BUDGET.get_or_init(|| Arc::new(Semaphore::new(32 * 1024 * 1024)));
        let credit = budget
            .clone()
            .acquire_many_owned(decoded.payload_len as u32)
            .await?;
        Ok(Self {
            decoded,
            _credit: credit,
            _slot: slot,
        })
    }
}

#[derive(Debug)]
pub(super) struct Decoded {
    pub stream_id: u32,
    pub frame: stream::Frame,
    payload_len: usize,
    #[cfg(test)]
    pub record_id: u64,
}

impl Decoded {
    pub(super) fn ordered_udp(&self) -> bool {
        super::tcp::is_ordered_udp_data(stream::data_flow(self.stream_id))
    }
}

#[derive(Default)]
pub(super) struct Decoder {
    header: [u8; HEADER_BYTES + stream::DATA_HEADER],
    filled: usize,
    payload_len: usize,
    body: Vec<u8>,
}

impl Decoder {
    pub(super) async fn deliver_udp(
        &mut self,
        body: &mut impl Buf,
        ingress: &Ingress,
    ) -> Result<()> {
        while let Some(record) = self.next(body)? {
            ensure!(record.ordered_udp(), "TCP data on the native UDP carrier");
            let incoming = Incoming::new(record, ingress.slots.clone()).await?;
            ingress
                .tx
                .send(incoming)
                .await
                .context("native UDP receiver closed")?;
        }
        Ok(())
    }

    /// Reads at most one bounded frame; DATA boundaries are not record boundaries.
    pub fn next(&mut self, input: &mut impl Buf) -> Result<Option<Decoded>> {
        if self.filled < self.header.len() {
            let end = self.filled + (self.header.len() - self.filled).min(input.remaining());
            input.copy_to_slice(&mut self.header[self.filled..end]);
            if self.filled < HEADER_BYTES && end >= HEADER_BYTES {
                let len = u32::from_be_bytes(self.header[..4].try_into()?) as usize;
                ensure!(
                    (stream::DATA_HEADER..=PAYLOAD).contains(&len),
                    "invalid return-stream frame length"
                );
                self.payload_len = len;
            }
            self.filled = end;
            if end < self.header.len() {
                return Ok(None);
            }
        }

        // Accumulate across arbitrary H3 splits in the allocation handed to
        // the stream receiver. Leave bytes of the following record untouched.
        let body_len = self.payload_len - stream::DATA_HEADER;
        while self.body.len() < body_len {
            if !input.has_remaining() {
                return Ok(None);
            }
            if self.body.is_empty() {
                self.body = crate::runtime::buffers::take(body_len);
            }
            let chunk = input.chunk();
            let count = (body_len - self.body.len()).min(chunk.len());
            self.body.extend_from_slice(&chunk[..count]);
            input.advance(count);
        }
        let flow = u32::from_be_bytes(self.header[4..8].try_into()?);
        let Some(stream_id) = stream::stream_id(flow).filter(|_| !stream::is_ack_flow(flow)) else {
            anyhow::bail!("invalid return-stream flow");
        };
        let frame = stream::Frame::decode_data(
            &self.header[HEADER_BYTES..],
            std::mem::take(&mut self.body),
        )
        .context("invalid return-stream TCP data frame")?;
        self.filled = 0;
        Ok(Some(Decoded {
            stream_id,
            frame,
            payload_len: self.payload_len,
            #[cfg(test)]
            record_id: u64::from_be_bytes(self.header[8..16].try_into()?),
        }))
    }
    pub fn finish(&self) -> Result<()> {
        ensure!(self.filled == 0, "truncated return-stream frame");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stack_path_order_matches_stable_cached_key_for_all_path_counts() {
        for len in 0..=super::super::MAX_PATHS {
            for cursor in 0..=super::super::MAX_PATHS * 2 {
                for seed in 0..64 {
                    let normal = |i| {
                        (
                            i % 3 == 0,
                            (i + seed) % 5 == 0,
                            i % 2 == 0,
                            false,
                            ((i * 19 + seed) % 4) as u64,
                        )
                    };
                    let mixed = |i| {
                        (
                            i % 3 == 0,
                            (i + seed) % 2 == 0,
                            ((i * 11 + seed) % 3) as u64,
                        )
                    };
                    let mut expected: Vec<_> = (0..len).map(|n| (cursor + n) % len).collect();
                    let mut actual = rotated_path_order(len, cursor);
                    assert_eq!(&actual[..len], expected.as_slice());
                    expected.sort_by_cached_key(|&i| normal(i));
                    let mut calls = 0;
                    rank_path_order(&mut actual[..len], |i| {
                        calls += 1;
                        normal(i)
                    });
                    assert_eq!(calls, len);
                    assert_eq!(&actual[..len], expected.as_slice());
                    let mut actual = rotated_path_order(len, cursor);
                    let mut expected: Vec<_> = (0..len).map(|n| (cursor + n) % len).collect();
                    expected.sort_by_cached_key(|&i| mixed(i));
                    rank_path_order(&mut actual[..len], mixed);
                    assert_eq!(&actual[..len], expected.as_slice());
                }
            }
        }
    }

    #[test]
    fn download_pacing_uses_fresh_stream_delivery_and_recovers_while_busy() {
        let mut pace = DownloadPace::default();
        let mut sample = |at, acked, sent, lost, retained| {
            pace.observe(
                PaceSample {
                    capped_delays: 0,
                    at,
                    acked,
                    sent,
                    lost,
                    recovering_udp: false,
                    udp_acked: 0,
                    ..Default::default()
                },
                100_000,
                retained,
                INITIAL_SEND_WINDOW,
            )
        };
        let busy = 4 * PAYLOAD as u64;
        assert_eq!(sample(0, 0, 0, 0, busy), None);
        // An old interval after suspension must not cap a fresh path.
        assert_eq!(sample(2_000_000, 1_200_000, 1_000, 240, busy), None);
        assert_eq!(
            sample(2_300_000, 2_400_000, 2_000, 450, busy),
            Some(Some(5_000_000))
        );
        assert_eq!(
            sample(2_600_000, 3_750_000, 3_000, 450, busy),
            Some(Some(6_250_000))
        );
        assert_eq!(sample(2_800_000, 3_750_000, 3_000, 450, 0), None);
        assert_eq!(sample(3_599_999, 3_750_000, 3_000, 450, 0), None);
        assert_eq!(sample(3_600_000, 3_750_000, 3_000, 450, 0), Some(None));
    }

    #[test]
    fn tcp_cap_accelerates_only_after_qualified_drained_delivery() {
        let busy = 4 * PAYLOAD as u64;
        // All cases keep the original cap/loss behavior except a proven
        // cap-limited, nearly loss-free TCP sample after the queue drains.
        for (queued, delivered, lost, delays, udp_retained, udp_delivered, expected) in [
            (0, 4_000_000, 0, 4, 0, 0, Some(12_000_000)),
            (70_000, 4_000_000, 0, 4, 0, 0, Some(10_000_000)),
            (0, 500_000, 0, 4, 0, 0, None),
            (0, 4_000_000, 80, 4, 0, 0, Some(10_000_000)),
            (0, 4_000_000, 0, 0, 0, 0, Some(10_000_000)),
            (0, 4_000_000, 0, 4, PAYLOAD as u64, 0, Some(10_000_000)),
            (0, 4_000_000, 0, 4, 0, 16_000, Some(10_000_000)),
        ] {
            let first = PaceSample {
                min_rtt_us: 160_000,
                queued_us: queued,
                ..Default::default()
            };
            let mut pace = DownloadPace {
                limit: Some(8_000_000),
                start: Some(first),
                ..Default::default()
            };
            let sample = PaceSample {
                at: 500_000,
                acked: delivered,
                sent: 4_000,
                lost,
                capped_delays: delays,
                udp_retained,
                udp_acked: udp_delivered,
                ..first
            };
            assert_eq!(
                pace.observe(sample, 160_000 + queued, busy, INITIAL_SEND_WINDOW),
                expected.map(Some)
            );
        }
    }
    #[test]
    fn dedicated_udp_delivery_brakes_a_standing_queue_without_tcp_writes() {
        let mut pace = DownloadPace::default();
        let busy = 4 * PAYLOAD as u64;
        let mut sample = PaceSample {
            acked: 512 * 1024,
            udp_acked: 512 * 1024,
            udp_retained: busy,
            min_rtt_us: 100_000,
            ..Default::default()
        };
        assert_eq!(pace.observe(sample, 100_000, busy, 0), None);
        for expected in [None, Some(Some(175_000))] {
            sample.at += 250_000;
            sample.acked += 50_000;
            sample.udp_acked += 50_000;
            sample.sent += 48;
            sample.queued_us = 200_000;
            assert_eq!(pace.observe(sample, 300_000, busy, 0), expected);
        }
        for (queued_us, expected) in [(190_000, None), (230_000, Some(Some(126_000)))] {
            sample.at += 250_000;
            sample.acked += 36_000;
            sample.udp_acked += 36_000;
            sample.sent += 35;
            sample.capped_delays += 4;
            sample.queued_us = queued_us;
            assert_eq!(pace.observe(sample, 100_000 + queued_us, busy, 0), expected);
        }
        assert!(!pace.delivery_limited_recovery);
    }

    #[test]
    fn drained_downlink_udp_reprobes_only_with_fresh_cap_limited_delivery() {
        let busy = 4 * PAYLOAD as u64;
        let measure = |queued, lost, delays, udp_acked, exclusive, upload| {
            let mut pace = DownloadPace {
                limit: Some(1_000_000),
                udp_exclusive_limit: exclusive,
                ..Default::default()
            };
            let first = PaceSample {
                udp_only: upload,
                acked: 512 * 1024,
                udp_acked: 512 * 1024,
                udp_retained: busy,
                min_rtt_us: 80_000,
                ..Default::default()
            };
            assert_eq!(pace.observe(first, 80_000, busy, INITIAL_SEND_WINDOW), None);
            let sample = PaceSample {
                at: 250_000,
                acked: first.acked + 240_000,
                udp_acked: first.udp_acked + udp_acked,
                sent: 180,
                lost,
                capped_delays: delays,
                queued_us: queued,
                ..first
            };
            pace.observe(sample, 80_000 + queued, busy, INITIAL_SEND_WINDOW)
        };
        assert_eq!(
            measure(8_000, 0, 4, 235_000, true, false),
            Some(Some(1_500_000))
        );
        for sample in [
            (12_000, 0, 4, 235_000, true, false),
            (8_000, 1, 4, 235_000, true, false),
            (8_000, 0, 3, 235_000, true, false),
            (8_000, 0, 4, 195_000, true, false),
            (8_000, 0, 4, 150_000, true, false),
            (8_000, 0, 4, 235_000, false, false),
            (8_000, 0, 4, 235_000, true, true),
        ] {
            let (queued, lost, delays, acked, exclusive, upload) = sample;
            assert_eq!(
                measure(queued, lost, delays, acked, exclusive, upload),
                Some(Some(1_250_000))
            );
        }
    }

    #[test]
    fn downlink_releases_a_udp_only_cap_after_its_carrier_drains() {
        let busy = 4 * PAYLOAD as u64;
        for prior_limit in [None, Some(300_000)] {
            let mut pace = DownloadPace {
                limit: prior_limit,
                ..Default::default()
            };
            let mut sample = PaceSample {
                acked: 512 * 1024,
                udp_acked: 512 * 1024,
                udp_retained: busy,
                min_rtt_us: 80_000,
                queued_us: 100_000,
                ..Default::default()
            };
            assert_eq!(
                pace.observe(sample, 180_000, busy, INITIAL_SEND_WINDOW),
                None
            );
            sample.at = 250_000;
            sample.acked += 100_000;
            sample.udp_acked += 100_000;
            assert_eq!(
                pace.observe(sample, 180_000, busy, INITIAL_SEND_WINDOW),
                prior_limit.is_none().then_some(Some(350_000))
            );
            sample.at += 100_000;
            sample.udp_retained = 1;
            assert_eq!(
                pace.observe(sample, 180_000, busy, INITIAL_SEND_WINDOW),
                None
            );
            sample.at += 100_000;
            sample.udp_retained = 0;
            assert_eq!(
                pace.observe(sample, 180_000, busy, INITIAL_SEND_WINDOW),
                prior_limit.is_none().then_some(None)
            );
            assert_eq!(pace.limit, prior_limit);
        }
    }

    #[test]
    fn upstream_udp_queue_cap_releases_when_tcp_takes_over() {
        let mut pace = DownloadPace::default();
        let busy = 4 * PAYLOAD as u64;
        let mut sample = PaceSample {
            udp_only: true,
            acked: 512 * 1024,
            udp_acked: 512 * 1024,
            udp_retained: busy,
            min_rtt_us: 90_000,
            queued_us: 250_000,
            ..Default::default()
        };
        assert_eq!(pace.observe(sample, 340_000, busy, 0), None);
        sample.at += 250_000;
        sample.acked += 100_000;
        sample.udp_acked += 100_000;
        sample.sent += 90;
        assert_eq!(pace.observe(sample, 340_000, busy, 0), Some(Some(350_000)));
        assert!(pace.upstream_udp_standing);
        sample.at += 250_000;
        sample.acked += 120_000;
        sample.udp_acked += 2_000;
        sample.sent += 160;
        sample.lost += 25;
        assert_eq!(pace.observe(sample, 340_000, busy, 0), Some(None));
        assert!(!pace.upstream_udp_standing);
        sample.at += 250_000;
        sample.acked += 120_000;
        sample.sent += 160;
        sample.lost += 25;
        assert_eq!(pace.observe(sample, 340_000, busy, 0), None);
    }

    #[test]
    fn capped_download_accumulates_small_samples_and_probes_through_moderate_loss() {
        let mut pace = DownloadPace::default();
        let busy = 4 * PAYLOAD as u64;
        let mut sample = PaceSample {
            capped_delays: 0,
            at: 0,
            acked: 0,
            sent: 0,
            lost: 0,
            recovering_udp: false,
            udp_acked: 0,
            ..Default::default()
        };
        let mut step = |acked, sent, lost, delays| {
            sample.capped_delays += delays;
            sample.at += 300_000;
            sample.acked += acked;
            sample.sent += sent;
            sample.lost += lost;
            pace.observe(sample, 150_000, busy, INITIAL_SEND_WINDOW)
        };
        assert_eq!(step(0, 0, 0, 0), None);
        assert_eq!(step(92_160, 140, 35, 0), Some(Some(384_000)));
        // Each interval is too small for a fresh 128-packet rate sample.
        assert_eq!(step(100_000, 96, 0, 0), None);
        assert_eq!(step(100_000, 96, 0, 0), Some(Some(480_000)));
        // A busy recovered path with persistent 5% loss can probe cautiously.
        assert_eq!(step(125_000, 100, 5, 0), None);
        assert_eq!(step(125_000, 100, 5, 0), Some(Some(528_000)));
        // ACK batching leaves measured service below 80% of the cap, but the
        // sender had data and repeatedly had to wait for the external pacer.
        assert_eq!(step(80_000, 150, 0, 6), Some(Some(660_000)));
        // Once the cap is already >2x measured delivery, incidental burst-bucket
        // delays must not keep ratcheting the ceiling into an unpaced overshoot.
        assert_eq!(step(80_000, 150, 0, 6), None);
    }

    #[test]
    fn udp_ack_drought_caps_an_active_retry_queue_before_new_delivery() {
        let mut pace = DownloadPace {
            limit: Some(13_000_000),
            ..Default::default()
        };
        let backlog = 1_200_000;
        let acked = 14_095_587;
        assert_eq!(pace.brake_udp_ack_drought(0, acked, 0, 80_000), None);
        assert_eq!(
            pace.brake_udp_ack_drought(159_999, acked, backlog, 80_000),
            None
        );
        assert_eq!(pace.brake_udp_ack_drought(160_000, acked, 0, 80_000), None);
        assert_eq!(
            pace.brake_udp_ack_drought(160_000, acked, backlog, 80_000),
            Some(Some(150_000))
        );
        assert_eq!(
            pace.brake_udp_ack_drought(260_000, acked, backlog, 80_000),
            None
        );
        pace.limit = Some(400_000);
        assert_eq!(
            pace.brake_udp_ack_drought(300_000, acked + 1, backlog, 80_000),
            None
        );
        assert_eq!(
            pace.brake_udp_ack_drought(400_000, acked + 1, backlog, 80_000),
            None
        );

        let mut tcp = DownloadPace::default();
        assert_eq!(tcp.brake_udp_ack_drought(0, 0, 0, 80_000), None);
        assert_eq!(tcp.brake_udp_ack_drought(300_000, 0, 0, 80_000), None);
    }

    #[test]
    fn udp_drought_recovery_probes_only_above_demonstrated_delivery_and_drains_a_queue() {
        let mut pace = DownloadPace {
            limit: Some(150_000),
            delivery_limited_recovery: true,
            ..Default::default()
        };
        let mut sample = PaceSample {
            udp_retained: 1_200_000,
            min_rtt_us: 80_000,
            recovering_udp: true,
            ..Default::default()
        };
        let busy = 4 * PAYLOAD as u64;
        let observe = |pace: &mut DownloadPace, sample| {
            pace.observe(sample, 90_000, busy, INITIAL_SEND_WINDOW)
        };
        assert_eq!(observe(&mut pace, sample), None);
        sample.at += 315_759;
        sample.udp_acked += 31_321;
        sample.acked += 101_321;
        sample.capped_delays += 6;
        sample.sent += 150;
        // The prior replay doubled the cap on this UDP sample despite a
        // larger aggregate ACK count which includes unrelated streams.
        assert_eq!(observe(&mut pace, sample), None);
        assert_eq!(pace.limit, Some(150_000));
        sample.at += 300_000;
        sample.udp_acked += 53_000;
        sample.acked += 53_000;
        sample.capped_delays += 6;
        assert_eq!(observe(&mut pace, sample), Some(Some(220_832)));
        sample.at += 350_000;
        sample.udp_acked += 56_000;
        sample.acked += 156_000;
        sample.queued_us = 65_000;
        assert_eq!(observe(&mut pace, sample), Some(Some(140_000)));
        sample.udp_retained = 0;
        assert_eq!(observe(&mut pace, sample), None);
        assert!(!pace.delivery_limited_recovery);
    }

    #[test]
    fn udp_recovery_probes_a_deep_cap_after_fresh_unqueued_delivery() {
        let mut pace = DownloadPace {
            limit: Some(105_140),
            ..Default::default()
        };
        let mut sample = PaceSample {
            capped_delays: 0,
            at: 0,
            acked: 0,
            sent: 0,
            lost: 0,
            recovering_udp: true,
            udp_acked: 0,
            ..Default::default()
        };
        let mut step = |at, acked, udp_acked, sent, lost, delays, recovering_udp| {
            sample.at = at;
            sample.acked += acked;
            sample.udp_acked += udp_acked;
            sample.sent += sent;
            sample.lost += lost;
            sample.capped_delays += delays;
            sample.recovering_udp = recovering_udp;
            pace.observe(sample, 80_000, 8 * PAYLOAD as u64, INITIAL_SEND_WINDOW)
        };
        assert_eq!(step(0, 0, 0, 0, 0, 0, true), None);
        // ACKs for another stream cannot establish UDP recovery.
        assert_eq!(step(300_000, 28_000, 0, 26, 0, 50, true), None);
        assert_eq!(step(400_000, 10_000, 10_000, 8, 1, 22, true), None);
        assert_eq!(step(600_000, 21_000, 21_000, 17, 0, 43, true), None);
        assert_eq!(
            step(700_000, 10_000, 10_000, 8, 0, 22, true),
            Some(Some(210_280))
        );
        assert_eq!(step(1_000_000, 28_000, 28_000, 30, 0, 40, false), None);
        assert_eq!(step(1_100_000, 12_000, 12_000, 11, 0, 15, true), None);
        assert_eq!(step(1_400_000, 33_000, 33_000, 31, 0, 0, true), None);
        assert_eq!(
            step(1_500_000, 20_000, 20_000, 18, 0, 25, true),
            Some(Some(420_560))
        );
        assert_eq!(
            step(1_800_000, 80_000, 80_000, 120, 0, 40, true),
            Some(Some(500_000))
        );
        assert_eq!(
            step(2_100_000, 130_000, 130_000, 139, 0, 42, true),
            Some(Some(750_000))
        );
        assert_eq!(
            step(2_400_000, 170_000, 170_000, 161, 0, 44, true),
            Some(Some(1_125_000))
        );
        assert_eq!(
            step(2_700_000, 238_000, 238_000, 240, 0, 45, true),
            Some(Some(1_500_000))
        );
    }

    use crate::runtime::wire::Record;
    #[test]
    fn native_udp_prefers_a_nearby_healthy_route_without_hiding_fallbacks() {
        let mut routes = [
            UdpRoute {
                index: 0,
                delay_ms: 50.0,
                loss: Some(0.006),
            },
            UdpRoute {
                index: 1,
                delay_ms: 55.0,
                loss: Some(0.0),
            },
            UdpRoute {
                index: 2,
                delay_ms: 80.0,
                loss: Some(0.0),
            },
        ];
        rank_udp(&mut routes, 20.0);
        assert_eq!(routes.map(|p| p.index), [1, 0, 2]);
        assert_eq!(
            routes.len(),
            3,
            "a busy healthy path retains both fallbacks"
        );
        for route in &mut routes {
            route.loss = None;
        }
        rank_udp(&mut routes, 20.0);
        assert_eq!(
            routes.map(|p| p.index),
            [0, 1, 2],
            "unknown loss preserves latency order"
        );
        routes[1].loss = Some(0.0);
        routes[0].loss = Some(0.006);
        rank_udp(&mut routes, 2.0);
        assert_eq!(
            routes.map(|p| p.index),
            [0, 1, 2],
            "health preference stays in the delay budget"
        );
        // A newly joined timely sibling (unknown loss) immediately outranks a
        // timely path with proven >=5% severe packet loss.
        let mut high_loss_vs_fresh = [
            UdpRoute {
                index: 1,
                delay_ms: 40.0,
                loss: Some(0.28),
            },
            UdpRoute {
                index: 2,
                delay_ms: 45.7,
                loss: None,
            },
        ];
        rank_udp(&mut high_loss_vs_fresh, 20.0);
        assert_eq!(high_loss_vs_fresh.map(|p| p.index), [2, 1]);

        // A severely lossy fast anchor (>=20% loss) cannot exclude or outrank a
        // clean route whose delay exceeds `fast + slack_ms` (`48 + 20 < 70.3 ms`).
        let mut lossy_fast_anchor = [
            UdpRoute {
                index: 2,
                delay_ms: 48.0,
                loss: Some(0.28),
            },
            UdpRoute {
                index: 1,
                delay_ms: 65.7,
                loss: Some(0.02),
            },
            UdpRoute {
                index: 3,
                delay_ms: 70.3,
                loss: Some(0.0),
            },
        ];
        rank_udp(&mut lossy_fast_anchor, 20.0);
        assert_eq!(lossy_fast_anchor.map(|p| p.index), [3, 1, 2]);
    }

    #[test]
    fn native_udp_latency_scope_includes_fragments_and_preserves_other_carriers() {
        let flow = super::super::associate::FLAG | 1;
        for udp in [flow, flow | super::super::messages::FLAG] {
            assert!(latency_datagram(true, false, Some(udp)));
            assert!(!latency_datagram(false, false, Some(udp)));
            assert!(!latency_datagram(true, true, Some(udp)));
        }
        for other in [
            None,
            Some(7),
            Some(stream::data_flow(1)),
            Some(stream::ack_flow(1)),
            Some(super::super::messages::FLAG | 7),
        ] {
            assert!(!latency_datagram(true, false, other));
        }
    }

    #[test]
    fn native_credit_grows_only_on_clean_storage_limited_service() {
        let mut credit = Credit {
            current: INITIAL_SEND_WINDOW,
            ..Default::default()
        };
        let cwnd = 2 * 1024 * 1024;
        let bdp_floor = cwnd + 2 * SLOW_PATH_WRITER_MARGIN;
        let mut sample = CreditSample {
            cwnd,
            rtt_us: 100_000,
            sent: 500,
            lost: 0,
            queued: false,
            deeply_queued: false,
            probing: false,
            storage_limited: false,
            ack_progress: true,
            retained: 2 * 1024 * 1024,
            unsent: 0,
            bulk_written: INITIAL_SEND_WINDOW,
            initial_window: INITIAL_SEND_WINDOW,
            faster_route: false,
        };
        assert_eq!(credit.update(100_000, sample), None);
        sample.storage_limited = true;
        let mut now_us = 100_000;
        let mut steps = 0;
        while credit.current < MAX_SEND_WINDOW {
            now_us += 100_000;
            sample.sent += 500;
            let next = credit.update(now_us, sample).expect("clean ramp step");
            assert!(next > INITIAL_SEND_WINDOW);
            steps += 1;
            assert!(
                steps <= 12,
                "clean ramp must reach MAX_SEND_WINDOW promptly"
            );
        }
        assert_eq!(credit.current, MAX_SEND_WINDOW);

        sample.probing = true;
        sample.queued = true;
        sample.unsent = 256 * 1024;
        sample.sent += 500;
        now_us += 100_000;
        assert_eq!(credit.update(now_us, sample), None);
        assert_eq!(credit.current, MAX_SEND_WINDOW);

        sample.probing = false;
        sample.sent += 500;
        now_us += 100_000;
        assert_eq!(
            credit.update(now_us, sample),
            Some(MAX_SEND_WINDOW - SEND_WINDOW_BRAKE)
        );
        // Brake cooldown prevents consecutive cuts inside one RTT.
        let after_mild = credit.current;
        sample.deeply_queued = true;
        sample.sent += 500;
        now_us += 100_000;
        assert_eq!(credit.update(now_us, sample), None);
        assert_eq!(credit.current, after_mild);

        // After the cooldown expires, deeply_queued cuts by 3/4 (down to bdp_floor).
        sample.sent += 500;
        now_us += BRAKE_COOLDOWN_MIN_US;
        assert_eq!(credit.update(now_us, sample), Some(after_mild * 3 / 4));

        // 2% random unqueued WAN loss does not collapse the stream window.
        let before_random = credit.current;
        sample.deeply_queued = false;
        sample.queued = false;
        sample.unsent = 0;
        sample.storage_limited = false;
        sample.sent += 500;
        sample.lost += 10;
        now_us += BRAKE_COOLDOWN_MIN_US;
        assert_eq!(credit.update(now_us, sample), None);
        assert_eq!(credit.current, before_random);

        // Severe (>=5%) packet loss shrinks once per cooldown, holds for LOSS_HOLD_US,
        // and recovers additively (never doubling) during LOSS_CAUTIOUS_US.
        sample.storage_limited = true;
        sample.sent += 500;
        sample.lost += 30;
        now_us += BRAKE_COOLDOWN_MIN_US;
        let after_loss = (before_random * 3 / 4).max(bdp_floor);
        assert_eq!(credit.update(now_us, sample), Some(after_loss));

        // Immediate repeat loss inside cooldown refreshes hold without double-cutting.
        sample.sent += 500;
        sample.lost += 30;
        now_us += 100_000;
        assert_eq!(credit.update(now_us, sample), None);
        assert_eq!(credit.current, after_loss);

        // Clean samples during the loss hold cannot re-expand.
        sample.sent += 500;
        now_us += 100_000;
        assert_eq!(credit.update(now_us, sample), None);
        assert_eq!(credit.current, after_loss);

        // Once the loss hold expires, multiple ticks stay strictly additive.
        sample.sent += 500;
        now_us += LOSS_HOLD_US;
        assert_eq!(
            credit.update(now_us, sample),
            Some(after_loss + SEND_WINDOW_GROWTH)
        );
        sample.sent += 500;
        now_us += 100_000;
        assert_eq!(
            credit.update(now_us, sample),
            Some(after_loss + 2 * SEND_WINDOW_GROWTH)
        );
    }

    #[test]
    fn native_credit_preserves_bdp_on_healthy_probe_bw_rtt_bumps() {
        // Healthy 25 Mbps / 100 ms BBR path (~600 KiB cwnd, ~300 KiB BDP):
        // normal ProbeBW RTT spikes trim excess unsent buffer above `cwnd + headroom`
        // without starving Quinn BBR into `app_limited` (`send_window <= cwnd`).
        let mut credit = Credit {
            current: 2 * INITIAL_SEND_WINDOW,
            ..Default::default()
        };
        let cwnd = 600 * 1024;
        let expected_floor = cwnd + 2 * SLOW_PATH_WRITER_MARGIN;
        let mut sample = CreditSample {
            cwnd,
            rtt_us: 120_000,
            sent: 500,
            lost: 0,
            queued: true,
            deeply_queued: true,
            probing: false,
            storage_limited: false,
            ack_progress: true,
            retained: cwnd + 200 * 1024,
            unsent: 200 * 1024,
            bulk_written: INITIAL_SEND_WINDOW,
            initial_window: INITIAL_SEND_WINDOW,
            faster_route: false,
        };
        let mut now_us = 100_000;
        for _ in 0..10 {
            sample.sent += 200;
            now_us += 100_000;
            credit.update(now_us, sample);
        }
        assert_eq!(credit.current, expected_floor);
        // Once unsent == 0, RTT inflation alone never cuts below `cwnd + headroom`.
        sample.unsent = 0;
        sample.retained = cwnd;
        sample.sent += 200;
        now_us += BRAKE_COOLDOWN_MIN_US;
        assert_eq!(credit.update(now_us, sample), None);
        assert_eq!(credit.current, expected_floor);
        // Even severe (10%) loss on a high-cwnd link trims excess buffer without
        // collapsing the stream window below `cwnd + headroom`.
        sample.queued = false;
        sample.deeply_queued = false;
        for _ in 0..5 {
            sample.sent += 100;
            sample.lost += 10;
            now_us += BRAKE_COOLDOWN_MIN_US;
            credit.update(now_us, sample);
        }
        assert_eq!(credit.current, expected_floor);
        // Even heavy (33%) WAN packet loss on a non-slow path must preserve
        // `bdp_floor` (`cwnd + headroom`) so QUIC RACK packet retransmissions
        // never exhaust local `send_window` and stall the connection; only an
        // outpaced slow sibling (`faster_route = true`) steps down to
        // `SLOW_PATH_MIN_WINDOW`.
        for _ in 0..5 {
            sample.sent += 24;
            sample.lost += 8;
            now_us += BRAKE_COOLDOWN_MIN_US;
            credit.update(now_us, sample);
        }
        assert_eq!(credit.current, expected_floor);
        sample.faster_route = true;
        sample.cwnd = 40 * 1024;
        for _ in 0..4 {
            sample.sent += 24;
            sample.lost += 8;
            now_us += BRAKE_COOLDOWN_MIN_US;
            credit.update(now_us, sample);
        }
        assert_eq!(credit.current, SLOW_PATH_MIN_WINDOW);
    }

    #[test]
    fn native_credit_keeps_initial_window_while_idle_then_clamps_slow_exercised_paths() {
        let mut credit = Credit {
            current: INITIAL_SEND_WINDOW,
            ..Default::default()
        };
        let mut sample = CreditSample {
            cwnd: 25 * 1024,
            rtt_us: 90_000,
            sent: 10,
            lost: 0,
            queued: false,
            deeply_queued: false,
            probing: false,
            storage_limited: false,
            ack_progress: true,
            retained: 0,
            unsent: 0,
            bulk_written: 0,
            initial_window: INITIAL_SEND_WINDOW,
            faster_route: false,
        };
        // Idle keepalives (even past 100+ packets) never crush INITIAL_SEND_WINDOW
        // before bulk data exercises the path.
        for step in 1..=5 {
            sample.sent += 40;
            assert_eq!(credit.update(step * 100_000, sample), None);
            assert_eq!(credit.current, INITIAL_SEND_WINDOW);
        }

        // Even on an already-exercised warm path, idle keepalive losses and BBR
        // `RecoveryState` cwnd dips (`retained == 0 && unsent == 0`) must never
        // collapse earned send_window before the next download starts.
        sample.bulk_written = INITIAL_SEND_WINDOW;
        sample.cwnd = 5_888;
        sample.sent += 60;
        sample.lost += 15;
        sample.deeply_queued = true;
        assert_eq!(credit.update(600_000, sample), None);
        assert_eq!(credit.current, INITIAL_SEND_WINDOW);

        // First burst tick exiting idle (`backlog_persisted == false`) keeps
        // earned window intact while BBR exits `RecoveryState`, then clamps a
        // genuinely slow 25 KiB cwnd path once unsent backlog persists for 1 RTT.
        sample.deeply_queued = false;
        sample.cwnd = 25 * 1024;
        sample.retained = 200 * 1024;
        sample.unsent = 175 * 1024;
        sample.sent += 10;
        assert_eq!(credit.update(700_000, sample), None);
        assert_eq!(credit.current, INITIAL_SEND_WINDOW);

        sample.sent += 10;
        assert_eq!(credit.update(900_000, sample), Some(MIN_SEND_WINDOW));

        // When a much faster sibling joins and backlog forms, tighten further
        // to SLOW_PATH_MIN_WINDOW, then restore MIN_SEND_WINDOW once alone again.
        sample.faster_route = true;
        sample.unsent = 200 * 1024;
        sample.sent += 10;
        assert_eq!(credit.update(1_000_000, sample), Some(SLOW_PATH_MIN_WINDOW));

        sample.unsent = 0;
        sample.sent += 50;
        assert_eq!(credit.update(1_100_000, sample), None);
        assert_eq!(credit.current, SLOW_PATH_MIN_WINDOW);

        sample.faster_route = false;
        assert_eq!(credit.update(1_200_000, sample), Some(MIN_SEND_WINDOW));
    }

    #[tokio::test]
    async fn mixed_native_small_buckets_and_cancelled_parts_preserve_credit() {
        let pair = super::super::sender_ready_tests::Pair::connect().await;
        let mut path = pair.path();
        let (writer, mut reader) = mixed_channel();
        path.native_return = Some(writer);
        let group = usize::from(path.group);
        let paths = [path];
        let mut queue = outbound::Queue::default();
        let mut writes = MixedWrites::default();
        let mut cursor = 0;
        let cost = wire_cost(MIN_PART_BYTES + H3_PART_ALLOWANCE);
        let reserve = super::super::GAME_PACKET_RESERVE;
        let mut pacer = outbound::Pacer::new(64_000, cost + reserve);
        let mut groups = std::array::from_fn(|_| outbound::Pacer::new(64_000, cost + reserve));
        let record = encoded();
        for id in [42u64, 43] {
            let mut frame = record.to_vec();
            frame[8..16].copy_from_slice(&id.to_be_bytes());
            queue
                .push(outbound::Pending {
                    game_datagram: false,
                    data: frame.into(),
                    created: Instant::now(),
                    flow: Some(stream::data_flow(17)),
                    record_id: Some(id),
                    block: None,
                    small: false,
                    hold: None,
                })
                .ok()
                .unwrap();
        }
        pacer.refill(2_000_000);
        writes.drain(
            &mut queue,
            &paths,
            0,
            &mut cursor,
            &mut pacer,
            &mut groups,
            2_000_000,
            0,
            None,
        );
        assert!(reader.rx.is_empty(), "group must authorize every fragment");
        groups[group].refill(2_000_000);
        writes.path_pace[0] = Some(PathPace::new(paths[0].conn.stable_id(), 0, 64_000));
        writes.drain(
            &mut queue,
            &paths,
            0,
            &mut cursor,
            &mut pacer,
            &mut groups,
            2_000_000,
            0,
            None,
        );
        assert_eq!(queue.len(), 1);
        assert!(pacer.available(reserve) && groups[group].available(reserve));
        assert!(!pacer.available(reserve + 1) && !groups[group].available(reserve + 1));
        assert_eq!(writes.queued_bytes(&paths[0]), 80);
        let part = reader.rx.try_recv().unwrap();
        assert_eq!(part.data.len(), MIN_PART_BYTES);
        assert!(reader.rx.is_empty());
        assert_eq!(
            writes.queued_bytes(&paths[0]),
            80,
            "writer-held part stays charged"
        );
        let partial = writes.partial[0].clone();
        let written = paths[0].native_return.as_ref().unwrap().written_bytes();
        pacer.refill(3_000_000);
        groups[group].refill(3_000_000);
        writes.drain(
            &mut queue,
            &paths,
            0,
            &mut cursor,
            &mut pacer,
            &mut groups,
            3_000_000,
            0,
            None,
        );
        assert!(
            reader.rx.is_empty(),
            "held bytes block even with an empty channel and credit"
        );
        assert_eq!(writes.partial[0], partial);
        assert_eq!(queue.len(), 1);
        assert_eq!(
            paths[0].native_return.as_ref().unwrap().written_bytes(),
            written
        );
        assert!(pacer.available(cost + reserve) && groups[group].available(cost + reserve));
        drop(part);
        assert_eq!(writes.queued_bytes(&paths[0]), 0);
        assert_eq!(writes.refunds[group].load(Ordering::Relaxed), cost);
        writes.refund(&mut pacer, &mut groups);
        writes.refund(&mut pacer, &mut groups);
        assert_eq!(writes.refunds[group].load(Ordering::Relaxed), 0);
        assert!(pacer.available(cost + reserve) && groups[group].available(cost + reserve));
        // Simulate a new path generation, which owns no partially assigned record.
        writes.partial[0] = None;
        let mut received = Vec::new();
        let mut written_at = 3_000_000;
        loop {
            written_at += 1_000_000;
            pacer.refill(written_at);
            groups[group].refill(written_at);
            writes.drain(
                &mut queue,
                &paths,
                0,
                &mut cursor,
                &mut pacer,
                &mut groups,
                written_at,
                0,
                None,
            );
            let mut part = reader.rx.try_recv().unwrap();
            assert_eq!(part.start.is_some(), received.is_empty());
            part.reservation.as_mut().unwrap().cost = 0;
            assert_eq!(
                writes.queued_bytes(&paths[0]),
                (part.data.len() + H3_PART_ALLOWANCE) as u64
            );
            received.extend_from_slice(&part.data);
            let last = part.last;
            drop(part);
            assert_eq!(writes.queued_bytes(&paths[0]), 0);
            assert_eq!(
                writes.refunds[group].load(Ordering::Relaxed),
                0,
                "started part is never refunded"
            );
            if last {
                break;
            }
        }
        let decoded = Decoder::default()
            .next(&mut received.as_slice())
            .unwrap()
            .unwrap();
        assert_eq!(decoded.record_id, 43);
        assert_eq!(received.len(), record.len());
        writes.refund(&mut pacer, &mut groups);
        assert!(!pacer.available(cost + reserve));
    }

    #[test]
    fn mixed_admission_respects_small_parts_short_tails_and_packet_units() {
        assert_eq!(mixed_part_bytes(PART_BYTES, 1, 0, 0, 0, 4800, 1200), 64);
        assert_eq!(mixed_part_bytes(17, 1, 0, 0, 0, 4800, 1200), 17);
        assert_eq!(mixed_part_bytes(PART_BYTES, 1, 1, 0, 0, 4800, 1200), 0);
        // At a four-MTU cwnd the reserve is capped at one quarter. The last
        // 160 packet bytes cover 64 payload + 16 H3 + 80 wire allowance exactly.
        assert_eq!(
            mixed_part_bytes(PART_BYTES, 10_000, 0, 0, 3440, 4800, 1200),
            64
        );
        assert_eq!(
            mixed_part_bytes(PART_BYTES, 10_000, 0, 0, 3441, 4800, 1200),
            0
        );
        assert_eq!(
            mixed_part_bytes(PART_BYTES, 10_000, 0, 0, 4800, 4800, 1200),
            0
        );
        for wire_room in 0..=3600 {
            let count = mixed_part_bytes(PART_BYTES, 10_000, 17, 31, 3600 - wire_room, 4800, 1200);
            if count != 0 {
                assert!(count >= MIN_PART_BYTES);
                assert!(wire_cost(17 + 31 + count + H3_PART_ALLOWANCE) as u64 <= wire_room);
            }
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn mixed_active_writer_completion_failure_and_cancellation_release_only_their_generation()
    {
        use std::time::Duration;

        struct HeldWrite {
            started: mpsc::UnboundedSender<()>,
            results: mpsc::UnboundedReceiver<bool>,
        }
        impl NativeWrite for HeldWrite {
            async fn send_part(&mut self, _: Bytes) -> bool {
                self.started.send(()).unwrap();
                self.results.recv().await.unwrap_or(false)
            }
        }
        // Control the NativeWrite await boundary, while running the production
        // write_parts loop. This does not substitute fabricated Quinn backlog.
        for (outcome, close_in_second_part) in [
            (Some(true), false),
            (Some(false), false),
            (None, false),
            (Some(true), true),
        ] {
            let pair = super::super::sender_ready_tests::Pair::connect().await;
            let path = pair.path();
            let (writer, reader) = mixed_channel();
            let mut pace = PathPace::new(path.conn.stable_id(), 0, 64_000);
            let held = pace.queued.clone();
            let refunds = Arc::new(std::array::from_fn(|_| AtomicUsize::new(0)));
            let ready = Arc::new(Notify::new());
            let cost = wire_cost(MIN_PART_BYTES + H3_PART_ALLOWANCE);
            let part = |first: bool| WritePart {
                data: Bytes::from(vec![7; MIN_PART_BYTES]),
                start: first.then_some(Flight {
                    hold: None,
                    written: false,
                }),
                last: !first,
                reservation: Some(Reservation {
                    refunds: refunds.clone(),
                    ready: ready.clone(),
                    group: 0,
                    cost,
                    queued: Some(QueuedPart::new(
                        held.clone(),
                        MIN_PART_BYTES + H3_PART_ALLOWANCE,
                    )),
                }),
            };
            writer.tx.send(part(true)).await.ok().unwrap();
            let (started, mut starts) = mpsc::unbounded_channel();
            let (results, outcomes) = mpsc::unbounded_channel();
            let task = tokio::spawn(write_parts(
                path.conn.clone(),
                HeldWrite {
                    started,
                    results: outcomes,
                },
                reader,
                b"fixture send failed",
            ));
            tokio::time::timeout(Duration::from_secs(3), starts.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                held.load(Ordering::Acquire),
                80,
                "active writer retains its charge"
            );
            assert_eq!(path.conn.stream_send_buffer_bytes().1, 0);
            writer.tx.send(part(false)).await.ok().unwrap();
            assert_eq!(
                held.load(Ordering::Acquire),
                160,
                "held and queued parts both count"
            );
            // Replacing a PathPace creates an independent counter. Old writers
            // must release their own generation even after its slot is replaced.
            pace = PathPace::new(path.conn.stable_id().wrapping_add(1), 0, 64_000);
            let next_generation = QueuedPart::new(pace.queued.clone(), 96);
            if let Some(success) = outcome {
                results.send(success).unwrap();
                if success {
                    tokio::time::timeout(Duration::from_secs(3), starts.recv())
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(
                        held.load(Ordering::Acquire),
                        80,
                        "completed first part releases once"
                    );
                    if close_in_second_part {
                        path.conn.close(0u32.into(), b"close while writing");
                        tokio::time::timeout(Duration::from_secs(3), task)
                            .await
                            .unwrap()
                            .unwrap();
                    } else {
                        task.abort();
                        assert!(task.await.unwrap_err().is_cancelled());
                    }
                } else {
                    tokio::time::timeout(Duration::from_secs(3), task)
                        .await
                        .unwrap()
                        .unwrap();
                }
            } else {
                task.abort();
                assert!(task.await.unwrap_err().is_cancelled());
            }
            assert_eq!(held.load(Ordering::Acquire), 0);
            assert_eq!(
                refunds[0].swap(0, Ordering::Relaxed),
                if outcome == Some(true) { 0 } else { cost }
            );
            assert_eq!(refunds[0].load(Ordering::Relaxed), 0);
            assert_eq!(pace.queued.load(Ordering::Acquire), 96);
            drop(next_generation);
            assert_eq!(pace.queued.load(Ordering::Acquire), 0);
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn mixed_in_flight_blocks_until_real_ack_releases_room() {
        use super::super::{capacity_probe, quality, transport, writer};
        use std::{net::SocketAddr, sync::Mutex, time::Duration};
        use tokio::{net::UdpSocket, sync::oneshot, time::timeout};

        let temp = tempfile::tempdir().unwrap();
        let identity = temp.path().join("identity");
        transport::initialize(&identity, "localhost").unwrap();
        let server = transport::server(
            "127.0.0.1:0".parse().unwrap(),
            &identity.join("cert.pem"),
            &identity.join("key.pem"),
            transport::Congestion::Bbr,
        )
        .unwrap();
        let server_addr = server.local_addr().unwrap();
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay.local_addr().unwrap();
        let (command, mut commands) = mpsc::channel::<(bool, oneshot::Sender<usize>)>(1);
        let proxy = tokio::spawn(async move {
            let mut forward = true;
            let mut peer: Option<SocketAddr> = None;
            let mut held: Vec<Vec<u8>> = Vec::new();
            let mut buffer = vec![0; 65_536];
            loop {
                tokio::select! {
                    command = commands.recv() => {
                        let Some((allow, confirmed)) = command else { break };
                        forward = allow;
                        let count = held.len();
                        if forward {
                            for packet in held.drain(..) {
                                relay.send_to(&packet, peer.unwrap()).await.unwrap();
                            }
                        }
                        let _ = confirmed.send(count);
                    }
                    packet = relay.recv_from(&mut buffer) => {
                        let (length, source) = packet.unwrap();
                        if source == server_addr {
                            if forward {
                                relay.send_to(&buffer[..length], peer.unwrap()).await.unwrap();
                            } else {
                                assert!(held.len() < 128, "bounded ACK relay queue");
                                held.push(buffer[..length].to_vec());
                            }
                        } else {
                            peer = Some(source);
                            relay.send_to(&buffer[..length], server_addr).await.unwrap();
                        }
                    }
                }
            }
        });
        // The deployed BBR default starts at 200 MTUs. Use a small, explicit
        // real BBR window here so the ACK hold needs at most 64 local datagrams.
        let mut roots = rustls::RootCertStore::empty();
        for certificate in transport::certificates(&identity.join("cert.pem")).unwrap() {
            roots.add(certificate).unwrap();
        }
        let mut tls = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let mut config = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap(),
        ));
        let mut bbr = quinn::congestion::BbrConfig::default();
        bbr.initial_window(12_000);
        let mut transport_config = transport::config(transport::Congestion::Bbr);
        transport_config.congestion_controller_factory(Arc::new(bbr));
        transport_config.datagram_send_buffer_size(transport::MAX_DATAGRAM_SEND_BUFFER_BYTES);
        config.transport_config(Arc::new(transport_config));
        let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client.set_default_client_config(config);
        let (outgoing, incoming) = timeout(Duration::from_secs(3), async {
            tokio::join!(client.connect(relay_addr, "localhost").unwrap(), async {
                server.accept().await.unwrap().await
            })
        })
        .await
        .expect("relay handshake");
        let outgoing = outgoing.unwrap();
        let incoming = incoming.unwrap();
        // Application traffic proves both handshake directions work before
        // the relay explicitly acknowledges that server-to-client traffic is held.
        outgoing
            .send_datagram(Bytes::from_static(b"ready"))
            .unwrap();
        assert_eq!(
            timeout(Duration::from_secs(3), incoming.read_datagram())
                .await
                .unwrap()
                .unwrap(),
            b"ready"[..]
        );
        incoming
            .send_datagram(Bytes::from_static(b"ready"))
            .unwrap();
        assert_eq!(
            timeout(Duration::from_secs(3), outgoing.read_datagram())
                .await
                .unwrap()
                .unwrap(),
            b"ready"[..]
        );
        timeout(Duration::from_secs(3), async {
            let mut tick = tokio::time::interval(Duration::from_millis(1));
            while outgoing.stream_send_admission().1 != 0 {
                tick.tick().await;
            }
        })
        .await
        .expect("handshake traffic acknowledged");
        let (confirmed, holding) = oneshot::channel();
        command.send((false, confirmed)).await.unwrap();
        timeout(Duration::from_secs(3), holding)
            .await
            .unwrap()
            .unwrap();

        let (native, mut reader) = mixed_channel();
        let paths = [OutPath {
            native_return: Some(native),
            native_udp: None,
            id: 0,
            group: 2,
            conn: outgoing.clone(),
            writer: writer::Writer::spawn(&outgoing, None),
            stream: 0,
            stream_payload: super::super::MAX_PAYLOAD,
            quality: Arc::new(Mutex::new(quality::State::new(7))),
            capacity_probe: Arc::new(Mutex::new(capacity_probe::State::new(7))),
            capacity_probe_enabled: false,
            epoch: Instant::now(),
            probe_reply: Arc::new(Mutex::new(None)),
        }];
        let mut queue = outbound::Queue::default();
        queue
            .push(outbound::Pending {
                game_datagram: false,
                data: encoded(),
                created: Instant::now(),
                record_id: Some(42),
                flow: Some(stream::data_flow(17)),
                block: None,
                small: false,
                hold: None,
            })
            .ok()
            .unwrap();
        let mut writes = MixedWrites::default();
        let mut cursor = 0;
        let cap = PART_WIRE_BYTES + super::super::GAME_PACKET_RESERVE;
        let mut pacer = outbound::Pacer::new(100_000_000, cap);
        let mut groups = std::array::from_fn(|_| outbound::Pacer::new(100_000_000, cap));
        let mut path_pace = PathPace::new(outgoing.stable_id(), 0, 20_000_000);
        // Isolate the in-flight gate with an established 20 Mbps native pace.
        path_pace.credit.set_rate(0, 20_000_000);
        writes.path_pace[0] = Some(path_pace);

        // Fill real packet flight with unreliable DATAGRAMs. No STREAM storage
        // is involved, so an unsent-only gate would incorrectly admit native data.
        let (_, _, cwnd, mtu) = outgoing.stream_send_admission();
        let packets = ((cwnd + 2 * u64::from(mtu)) / 1000 + 4) as usize;
        eprintln!("ACK fixture: cwnd={cwnd}, mtu={mtu}, packets={packets}");
        assert!(
            packets <= 64,
            "bounded initial-window fixture: cwnd={cwnd}, mtu={mtu}, packets={packets}"
        );
        for _ in 0..packets {
            outgoing.send_datagram(Bytes::from(vec![7; 1000])).unwrap();
        }
        let blocked = timeout(Duration::from_secs(3), async {
            let mut tick = tokio::time::interval(Duration::from_millis(1));
            loop {
                tick.tick().await;
                let (unsent, flight, cwnd, mtu) = outgoing.stream_send_admission();
                if mixed_part_bytes(PART_BYTES, 2500, 0, unsent, flight, cwnd, mtu) == 0 {
                    break (unsent, flight, cwnd, mtu);
                }
            }
        })
        .await
        .expect("real unacknowledged packet flight blocks native admission");
        assert_eq!(blocked.0, 0);
        assert!(blocked.1 > 0);
        assert!(mixed_part_bytes(PART_BYTES, 2500, 0, 0, 0, blocked.2, blocked.3) > 0);
        pacer.refill(1_000_000);
        for group in &mut groups {
            group.refill(1_000_000);
        }
        writes.drain(
            &mut queue,
            &paths,
            0,
            &mut cursor,
            &mut pacer,
            &mut groups,
            1_000_000,
            0,
            None,
        );
        assert!(reader.rx.is_empty());
        assert!(writes.partial[0].is_none());
        assert_eq!(queue.len(), 1);
        assert!(
            !writes.path_pace[0].as_ref().unwrap().startup_cap_limited,
            "real cwnd blocking is not path-credit evidence"
        );
        assert_eq!(writes.queued_bytes(&paths[0]), 0);
        assert_eq!(paths[0].native_return.as_ref().unwrap().written_bytes(), 0);
        assert!(pacer.available(cap) && groups[2].available(cap));
        // Sending a packet does not imply that its peer ACK has reached the
        // relay yet. Wait for explicit capture before releasing the hold.
        timeout(Duration::from_secs(3), async {
            let mut tick = tokio::time::interval(Duration::from_millis(1));
            loop {
                let (confirmed, captured) = oneshot::channel();
                command.send((false, confirmed)).await.unwrap();
                if captured.await.unwrap() != 0 {
                    break;
                }
                tick.tick().await;
            }
        })
        .await
        .expect("relay captures peer traffic before release");
        let acks = outgoing.stats().frame_rx.acks;
        let (confirmed, released) = oneshot::channel();
        command.send((true, confirmed)).await.unwrap();
        let held = timeout(Duration::from_secs(3), released)
            .await
            .unwrap()
            .unwrap();
        assert!(
            held > 0,
            "the relay releases real peer packets, not fabricated ACK state"
        );
        let part = timeout(Duration::from_secs(3), async {
            let mut tick = tokio::time::interval(Duration::from_millis(1));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut now_us = 1_001_000;
            loop {
                tick.tick().await;
                pacer.refill(now_us);
                for group in &mut groups {
                    group.refill(now_us);
                }
                writes.drain(
                    &mut queue,
                    &paths,
                    0,
                    &mut cursor,
                    &mut pacer,
                    &mut groups,
                    now_us,
                    0,
                    None,
                );
                if let Ok(part) = reader.rx.try_recv() {
                    break part;
                }
                assert!(writes.partial[0].is_none() && queue.len() == 1);
                assert!(pacer.available(cap) && groups[2].available(cap));
                now_us += 1000;
            }
        })
        .await
        .expect("ACK progress and the 1 ms fallback restore native admission");
        assert!(outgoing.stats().frame_rx.acks > acks);
        assert!(part.start.is_some());
        assert_eq!(part.data, encoded().slice(..part.data.len()));
        assert_eq!(
            writes.queued_bytes(&paths[0]),
            (part.data.len() + H3_PART_ALLOWANCE) as u64
        );
        let cost = wire_cost(part.data.len() + H3_PART_ALLOWANCE);
        drop(part);
        assert_eq!(writes.queued_bytes(&paths[0]), 0);
        assert_eq!(writes.refunds[2].load(Ordering::Relaxed), cost);
        writes.refund(&mut pacer, &mut groups);
        writes.refund(&mut pacer, &mut groups);
        assert!(pacer.available(cap) && groups[2].available(cap));
        proxy.abort();
        assert!(proxy.await.unwrap_err().is_cancelled());
    }

    async fn fill_real_stream_unsent(conn: &quinn::Connection) -> Vec<quinn::SendStream> {
        use std::{
            pin::Pin,
            task::{Context as TaskContext, Poll, Waker},
        };

        let mut streams = tokio::time::timeout(std::time::Duration::from_secs(3), async {
            let mut streams = Vec::new();
            for _ in 0..8 {
                streams.push(conn.open_uni().await.unwrap());
            }
            streams
        })
        .await
        .expect("fixture unidirectional streams");
        // Poll once on the current-thread runtime: no driver can packetize
        // between these writes and the caller's synchronous admission check.
        let data = [7; 16 * 1024];
        let mut cx = TaskContext::from_waker(Waker::noop());
        for stream in &mut streams {
            match Pin::new(&mut *stream).poll_write(&mut cx, &data) {
                Poll::Ready(Ok(bytes)) => assert_eq!(bytes, data.len()),
                result => panic!("fixture STREAM write was not ready: {result:?}"),
            }
            stream.finish().unwrap();
        }
        assert!(conn.stream_send_buffer_bytes().1 > 64 * 1024);
        streams
    }

    #[tokio::test(flavor = "current_thread")]
    async fn mixed_path_pace_keeps_evidence_until_native_transport_drains() {
        use std::time::Duration;

        for with_sibling in [false, true] {
            let pair = super::super::sender_ready_tests::Pair::connect().await;
            let sibling = if with_sibling {
                Some(super::super::sender_ready_tests::Pair::connect().await)
            } else {
                None
            };
            let mut paths = vec![pair.path()];
            if let Some(sibling) = &sibling {
                let mut path = sibling.path();
                path.id = 1;
                paths.push(path);
            }
            let mut readers = Vec::new();
            for path in &mut paths {
                let (writer, reader) = mixed_channel();
                path.native_return = Some(writer);
                readers.push(reader);
            }
            tokio::time::timeout(Duration::from_secs(3), async {
                let mut tick = tokio::time::interval(Duration::from_millis(1));
                while paths[0].conn.stream_send_buffer_bytes().0 != 0
                    || paths[0].conn.probing_rtt_hint()
                {
                    tick.tick().await;
                }
            })
            .await
            .expect("fixture begins with an idle non-probing transport");
            let mut queue = outbound::Queue::default();
            queue
                .push(outbound::Pending {
                    game_datagram: false,
                    data: Bytes::from(vec![7; MIN_PART_BYTES]),
                    created: Instant::now(),
                    flow: Some(stream::data_flow(17)),
                    record_id: Some(42),
                    block: None,
                    small: false,
                    hold: None,
                })
                .ok()
                .unwrap();
            let mut writes = MixedWrites::default();
            let mut cursor = 0;
            let mut pacer = outbound::Pacer::new(100_000_000, 64 * 1024);
            let mut groups = std::array::from_fn(|_| outbound::Pacer::new(100_000_000, 64 * 1024));
            pacer.refill(1_000_000);
            for group in &mut groups {
                group.refill(1_000_000);
            }
            writes.drain(
                &mut queue,
                &paths[..1],
                0,
                &mut cursor,
                &mut pacer,
                &mut groups,
                1_000_000,
                0,
                None,
            );
            let part = readers[0].rx.try_recv().expect("real mixed writer part");
            assert!(part.last && queue.is_empty() && writes.partial[0].is_none());
            assert_eq!(writes.queued_bytes(&paths[0]), 80);
            let pace = writes.path_pace[0].as_mut().unwrap();
            assert_eq!(
                pace.recovery.observe(
                    1_100_000,
                    PathPaceSample {
                        elapsed_us: 100_000,
                        packets: 40,
                        lost: 0,
                        tx_bytes: 48_000,
                        native_acked_delta: 0,
                        rtt_excess: Duration::ZERO,
                    },
                    || false,
                ),
                None
            );
            let mut drain_empty = |writes: &mut MixedWrites, now_us| {
                writes.drain(
                    &mut queue,
                    &paths,
                    0,
                    &mut cursor,
                    &mut pacer,
                    &mut groups,
                    now_us,
                    0,
                    None,
                );
            };
            drain_empty(&mut writes, 1_101_000);
            assert_eq!(
                writes.path_pace[0].as_ref().unwrap().recovery.packets,
                40,
                "an empty application queue is not idle while its writer holds a part"
            );

            let _streams = fill_real_stream_unsent(&paths[0].conn).await;
            drop(part);
            assert_eq!(writes.queued_bytes(&paths[0]), 0);
            assert!(paths[0].conn.stream_send_buffer_bytes().0 > 0);
            drain_empty(&mut writes, 1_102_000);
            assert_eq!(
                writes.path_pace[0].as_ref().unwrap().recovery.packets,
                40,
                "real retained STREAM bytes keep native work active"
            );
            tokio::time::timeout(Duration::from_secs(3), async {
                let mut tick = tokio::time::interval(Duration::from_millis(1));
                while paths[0].conn.stream_send_buffer_bytes().0 != 0 {
                    tick.tick().await;
                }
            })
            .await
            .expect("real STREAM acknowledgement drains retained bytes");
            drain_empty(&mut writes, 1_103_000);
            let recovery = &writes.path_pace[0].as_ref().unwrap().recovery;
            assert_eq!(recovery.packets, 0);
            assert_eq!(recovery.after_us, 1_103_000);
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn mixed_unsent_runway_preserves_partial_credit_and_resumes_on_transport_progress() {
        use std::{
            future::Future,
            task::{Context as TaskContext, Waker},
            time::Duration,
        };

        for with_sibling in [false, true] {
            let pair = super::super::sender_ready_tests::Pair::connect().await;
            let sibling = if with_sibling {
                Some(super::super::sender_ready_tests::Pair::connect().await)
            } else {
                None
            };
            let mut paths = vec![pair.path()];
            if let Some(sibling) = &sibling {
                let mut path = sibling.path();
                path.id = 1;
                paths.push(path);
            }
            let mut readers = Vec::new();
            for path in &mut paths {
                let (writer, reader) = mixed_channel();
                path.native_return = Some(writer);
                readers.push(reader);
            }
            let mut queue = outbound::Queue::default();
            let enqueue = |queue: &mut outbound::Queue, id: u64| {
                let mut data = encoded().to_vec();
                data[8..16].copy_from_slice(&id.to_be_bytes());
                queue
                    .push(outbound::Pending {
                        game_datagram: false,
                        data: data.into(),
                        created: Instant::now(),
                        record_id: Some(id),
                        flow: Some(stream::data_flow(17)),
                        block: None,
                        small: false,
                        hold: None,
                    })
                    .ok()
                    .unwrap();
            };
            enqueue(&mut queue, 42);
            let mut writes = MixedWrites::default();
            let mut cursor = 0;
            let cost = wire_cost(PART_BYTES + H3_PART_ALLOWANCE);
            let pace_cost = PART_BYTES + H3_PART_ALLOWANCE + PART_BYTES.div_ceil(1200) * 48;
            let reserve = super::super::GAME_PACKET_RESERVE;
            let cap = cost + reserve;
            let mut pacer = outbound::Pacer::new(100_000_000, cap);
            let mut groups = std::array::from_fn(|_| outbound::Pacer::new(100_000_000, cap));
            // Start a real partial record on path 0 before adding pressure.
            for now_us in [1_000_000, 1_002_000] {
                pacer.refill(now_us);
                for group in &mut groups {
                    group.refill(now_us);
                }
                writes.drain(
                    &mut queue,
                    &paths[..1],
                    0,
                    &mut cursor,
                    &mut pacer,
                    &mut groups,
                    now_us,
                    0,
                    None,
                );
            }
            let mut first = readers[0].rx.try_recv().expect("first native part");
            assert!(first.start.is_some() && !first.last);
            first.reservation.as_mut().unwrap().cost = 0;
            drop(first);
            let partial = writes.partial[0]
                .clone()
                .expect("part remains on its owner");
            enqueue(&mut queue, 43);
            let _stream_flights = fill_real_stream_unsent(&paths[0].conn).await;
            let pace = writes.path_pace[0].as_mut().unwrap();
            pace.credit = outbound::Pacer::new(20_000_000, pace_cost);
            pace.credit.refill(1_004_000);
            pacer.refill(1_004_000);
            for group in &mut groups {
                group.refill(1_004_000);
            }
            let written = paths[0].native_return.as_ref().unwrap().written_bytes();
            writes.drain(
                &mut queue,
                &paths[..1],
                0,
                &mut cursor,
                &mut pacer,
                &mut groups,
                1_004_000,
                0,
                None,
            );
            assert!(
                readers[0].rx.is_empty(),
                "single-path admission respects unsent"
            );
            assert_eq!(writes.partial[0].as_ref(), Some(&partial));
            assert_eq!(queue.front(false).unwrap().record_id, Some(43));
            assert_eq!(queue.len(), 1);
            assert_eq!(
                paths[0].native_return.as_ref().unwrap().written_bytes(),
                written
            );
            assert!(pacer.available(cap));
            assert!(groups[usize::from(paths[0].group)].available(cap));
            assert!(
                writes.path_pace[0]
                    .as_ref()
                    .unwrap()
                    .credit
                    .available(pace_cost)
            );
            assert!(
                writes
                    .refunds
                    .iter()
                    .all(|refund| refund.load(Ordering::Relaxed) == 0)
            );

            if with_sibling {
                for now_us in [1_004_000, 1_006_000] {
                    writes.drain(
                        &mut queue,
                        &paths,
                        0,
                        &mut cursor,
                        &mut pacer,
                        &mut groups,
                        now_us,
                        0,
                        None,
                    );
                }
                let mut part = readers[1].rx.try_recv().expect("healthy sibling advances");
                assert_eq!(&part.data[8..16], &43u64.to_be_bytes());
                part.reservation.as_mut().unwrap().cost = 0;
                drop(part);
                assert!(queue.is_empty());
                assert!(readers[0].rx.is_empty());
                assert_eq!(writes.partial[0].as_ref(), Some(&partial));
            }
            let ready = writes.ready.clone();
            let mut cx = TaskContext::from_waker(Waker::noop());
            // Clear the completed test part's existing notification. Neither
            // refused admission nor a dropped unused permit may self-wake.
            let completed = ready.notified();
            tokio::pin!(completed);
            assert!(completed.as_mut().poll(&mut cx).is_ready());
            let progressed = ready.notified();
            tokio::pin!(progressed);
            assert!(progressed.as_mut().poll(&mut cx).is_pending());
            tokio::time::timeout(Duration::from_secs(3), async {
                progressed.await;
                while paths[0].conn.stream_send_buffer_bytes().1 != 0 {
                    ready.notified().await;
                }
            })
            .await
            .expect("STREAM packetization wakes the mixed sender without its timer");

            // Packetization releases unsent room, but packet bytes may remain
            // in flight until real ACKs arrive. Exercise the existing 1 ms
            // fallback while preserving the same partial and credit on refusal.
            let resumed = tokio::time::timeout(Duration::from_secs(3), async {
                let mut tick = tokio::time::interval(Duration::from_millis(1));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                let mut now_us = 1_008_000;
                loop {
                    tick.tick().await;
                    pacer.refill(now_us);
                    for group in &mut groups {
                        group.refill(now_us);
                    }
                    writes.drain(
                        &mut queue,
                        &paths[..1],
                        0,
                        &mut cursor,
                        &mut pacer,
                        &mut groups,
                        now_us,
                        0,
                        None,
                    );
                    if let Ok(part) = readers[0].rx.try_recv() {
                        break part;
                    }
                    assert_eq!(writes.partial[0].as_ref(), Some(&partial));
                    assert!(pacer.available(cap));
                    now_us += 1000;
                }
            })
            .await
            .expect("native partial resumes after transport admission room returns");
            assert!(
                resumed.start.is_none(),
                "resume never creates a second flight owner"
            );
            let count = resumed.data.len();
            assert_eq!(resumed.data, partial.1.slice(..count));
            assert_eq!(
                writes.partial[0].as_ref().unwrap().1,
                partial.1.slice(count..)
            );
            let remaining_credit = cap - wire_cost(count + H3_PART_ALLOWANCE);
            assert!(pacer.available(remaining_credit) && !pacer.available(remaining_credit + 1));
            assert!(
                !writes.path_pace[0]
                    .as_ref()
                    .unwrap()
                    .credit
                    .available(pace_cost)
            );
            drop(resumed);
            writes.refund(&mut pacer, &mut groups);
            writes.refund(&mut pacer, &mut groups);
            assert!(pacer.available(cap) && !pacer.available(cap + 1));
            let group = &groups[usize::from(paths[0].group)];
            assert!(group.available(cap) && !group.available(cap + 1));
        }
    }

    fn encoded() -> Bytes {
        let mut sender = stream::Sender::new(false);
        sender.push(&[0; 345]);
        sender.poll_transmit(Instant::now()).unwrap();
        sender.push_owned(vec![7; stream::RELIABLE_SEGMENT]);
        sender.finish();
        let sent = sender
            .poll_transmit_reliable(Instant::now(), PAYLOAD)
            .unwrap();
        let ptr = sent.payload.as_ptr();
        let mut queue = outbound::Queue::default();
        enqueue(
            QueuedRecord {
                record: Record {
                    flow: stream::data_flow(17),
                    id: 42,
                    payload: sent.payload,
                },
                created: Instant::now(),
                hold: None,
            },
            &mut queue,
        );
        let data = queue.pop(false).unwrap().data;
        assert_eq!(ptr, data[HEADER_BYTES..].as_ptr());
        data
    }
    #[test]
    fn native_envelope_keeps_the_bulk_allocation_and_exact_data_offsets() {
        let mut bulk = encoded();
        let mut decoder = Decoder::default();
        let record = decoder.next(&mut bulk).unwrap().unwrap();
        assert_eq!(record.record_id, 42);
        assert_eq!(record.stream_id, 17);
        assert_eq!(record.payload_len, PAYLOAD);
        assert_eq!(
            record.frame,
            stream::Frame::Data {
                offset: 345,
                fin: true,
                data: vec![7; stream::RELIABLE_SEGMENT],
            }
        );
        assert!(bulk.is_empty());
        decoder.finish().unwrap();
    }

    #[test]
    fn one_native_frame_fits_even_the_minimum_operator_rate() {
        let mut cap = outbound::Pacer::for_sender(64_000, BURST);
        cap.refill(5_000_000);
        assert!(cap.available(wire_cost(PAYLOAD + HEADER_BYTES)));
        cap.spend(wire_cost(PAYLOAD + HEADER_BYTES));
        assert!(!cap.available(wire_cost(PAYLOAD + HEADER_BYTES)));
    }

    #[test]
    fn an_empty_ack_request_bypasses_native_data_but_a_fin_keeps_its_carrier() {
        for fin in [false, true] {
            let payload = stream::Frame::Data {
                offset: 32768,
                fin,
                data: vec![],
            }
            .encode();
            assert!(data(stream::data_flow(1), &payload));
            assert_eq!(bulk_data(stream::data_flow(1), &payload), fin);
        }
    }

    #[test]
    fn blocked_native_writer_cannot_pin_the_shared_producer() {
        for written in [false, true] {
            let gauge = Arc::new(outbound::Gauge::default());
            let hold = gauge.hold(9, 123, 1, PAYLOAD, false, false);
            let pending = outbound::Pending {
                game_datagram: false,
                data: Bytes::from_static(b"payload"),
                created: Instant::now(),
                record_id: Some(1),
                flow: Some(stream::data_flow(9)),
                block: None,
                small: false,
                hold: Some(hold),
            };
            let mut flight = Flight::new(
                pending,
                2,
                std::time::Duration::from_millis(100),
                Arc::new(AtomicBool::new(true)),
            );
            assert_eq!(
                gauge.queued(),
                0,
                "a blocked writer cannot block other paths' production"
            );
            let sent = gauge.take_sent();
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0].path, 2);
            assert!(sent[0].reliable.as_ref().unwrap().load(Ordering::Acquire));
            flight.written = written;
            drop(flight);
            if written {
                assert_eq!(gauge.admitted(), PAYLOAD as u64);
                assert!(gauge.take_dropped().is_empty());
            } else {
                assert_eq!(gauge.admitted(), 0);
                assert_eq!(gauge.take_dropped(), vec![(9, 123, 1)]);
            }
            assert_eq!(
                gauge.queued(),
                0,
                "release exactly once on success or cancellation"
            );
        }
    }

    #[test]
    fn a_closed_native_writer_cannot_be_made_reachable_by_an_old_probe() {
        let (writer, reader) = channel();
        assert!(writer.reachable.load(Ordering::Acquire));
        drop(reader);
        assert!(!writer.reachable.load(Ordering::Acquire));
        writer.set_reachable(true);
        assert!(!writer.reachable.load(Ordering::Acquire));
    }

    #[test]
    fn split_body_moves_to_receiver_and_preserves_following_empty_fin() {
        let mut frame = encoded();
        let mut decoder = Decoder::default();
        let mut start = frame.split_to(HEADER_BYTES + stream::DATA_HEADER + 1);
        assert!(decoder.next(&mut start).unwrap().is_none());
        let body = decoder.body.as_ptr();
        let mut fin = encoded()[..HEADER_BYTES + stream::DATA_HEADER].to_vec();
        fin[..4].copy_from_slice(&(stream::DATA_HEADER as u32).to_be_bytes());
        let mut rest = frame.chain(Bytes::from(fin));
        let first = decoder.next(&mut rest).unwrap().unwrap();
        let stream::Frame::Data { data, .. } = first.frame else {
            panic!()
        };
        assert_eq!(data.as_ptr(), body);
        assert_eq!(data.len(), stream::RELIABLE_SEGMENT);
        let last = decoder.next(&mut rest).unwrap().unwrap();
        assert!(
            matches!(last.frame, stream::Frame::Data { fin: true, data, .. } if data.is_empty())
        );
        assert!(!rest.has_remaining());
        decoder.finish().unwrap();
    }

    #[test]
    fn arbitrary_body_splits_and_coalescing() {
        let encoded = encoded();
        let expected_frame = stream::Frame::decode(&encoded[HEADER_BYTES..]).unwrap();
        for size in [1, 7, 16, 997, 65536] {
            let all = [encoded.as_ref(), encoded.as_ref()].concat();
            let mut decoder = Decoder::default();
            let mut records = Vec::new();
            for chunk in all.chunks(size) {
                let mut input = Bytes::copy_from_slice(chunk);
                while let Some(record) = decoder.next(&mut input).unwrap() {
                    records.push(record);
                }
                assert!(!input.has_remaining());
            }
            decoder.finish().unwrap();
            assert_eq!(records.len(), 2);
            for record in records {
                assert_eq!(record.record_id, 42);
                assert_eq!(record.stream_id, 17);
                assert_eq!(record.payload_len, PAYLOAD);
                assert_eq!(record.frame, expected_frame);
            }
        }
    }
    #[test]
    fn download_delay_prices_inflight_and_selective_acks_separately() {
        let delay = |flight, gap| download_arrival_delay_us(125_000, 100_000, flight, 5_000, gap);
        assert_eq!(delay(500_000, 0), 75_000);
        assert_eq!(delay(625_000, 0), 75_000);
        assert_eq!(delay(1_125_000, 0), 150_000);
        assert_eq!(delay(1_125_000, 2 * PAYLOAD as u64), 200_000);
        assert_eq!(download_runway(100), 2 * (PAYLOAD + HEADER_BYTES) as u64);
        assert_eq!(download_runway(5_000), 225_000);
        assert_eq!(
            download_runway(20_000),
            24 * (PAYLOAD + HEADER_BYTES) as u64
        );
    }

    #[test]
    fn udp_rank_prices_queueing_observed_at_the_receiver_once() {
        assert_eq!(udp_arrival_delay_us(80_000, 80_000, 0), 40_000);
        assert_eq!(udp_arrival_delay_us(106_000, 80_000, 19_000), 66_000);
        assert_eq!(udp_arrival_delay_us(106_000, 80_000, 35_000), 75_000);
        assert_eq!(udp_arrival_delay_us(70_000, 80_000, 0), 35_000);
    }

    #[test]
    fn single_download_backlog_rank_accounts_for_queue_and_probing() {
        let fast_clear = path_completion_rank(false, 50_000, 0, 32_768, 12_500, false, 12_500);
        let fast_backlogged =
            path_completion_rank(false, 50_000, 512 * 1024, 32_768, 12_500, false, 12_500);
        let medium_clear = path_completion_rank(false, 55_000, 0, 32_768, 8_000, false, 12_500);
        let slow_clear = path_completion_rank(false, 60_000, 0, 32_768, 2_000, false, 12_500);
        let fast_probing = path_completion_rank(true, 50_000, 0, 32_768, 12_500, false, 12_500);
        assert!(fast_clear < medium_clear);
        assert!(medium_clear < slow_clear);
        assert!(medium_clear < fast_backlogged);
        assert!(slow_clear < fast_probing);
    }

    #[test]
    fn cold_idle_sibling_gets_bounded_warmup_floor_when_primary_builds_backlog() {
        let primary_clear = path_completion_rank(false, 20_000, 0, 32_768, 25_000, false, 25_000);
        let primary_queued =
            path_completion_rank(false, 20_000, 512 * 1024, 32_768, 25_000, false, 25_000);
        // Freshly joined path has tiny initial cwnd (service=200 B/ms) and 60 ms RTT.
        let cold_idle = path_completion_rank(false, 30_000, 0, 32_768, 200, true, 25_000);
        let cold_already_queued =
            path_completion_rank(false, 30_000, 32_768, 32_768, 200, true, 25_000);
        // While primary is uncongested, primary stays preferred.
        assert!(primary_clear < cold_idle);
        // Once primary builds meaningful backlog (~21 ms), cold idle sibling wins
        // one bounded warmup record instead of starving at initial cwnd.
        assert!(cold_idle < primary_queued);
        // Once the cold path already holds a queued record, real measured service governs.
        assert!(primary_queued < cold_already_queued);
    }

    #[test]
    fn mixed_path_pace_recovers_from_loss_below_single_sample_packet_threshold() {
        const CEILING: u64 = 20_000_000;
        let mut pace = PathPace::new(77, 0, CEILING);
        // Recovery keeps the same established rate, independently of its seed.
        pace.credit.set_rate(0, CEILING);
        let initial_rate = pace.observe_rate(
            100_000,
            CEILING,
            PathPaceSample {
                elapsed_us: 100_000,
                packets: 64,
                lost: 4,
                tx_bytes: 62_500,
                native_acked_delta: 0,
                rtt_excess: std::time::Duration::ZERO,
            },
            || false,
        );
        assert_eq!(initial_rate, 4_000_000);

        // Continuous clean progress can fill the reduced rate while each
        // 100 ms observation stays below the old 48-packet growth threshold.
        let clean = PathPaceSample {
            elapsed_us: 100_000,
            packets: 40,
            lost: 0,
            tx_bytes: 48_000,
            native_acked_delta: 0,
            rtt_excess: std::time::Duration::ZERO,
        };
        let rates: Vec<_> = (1..=6)
            .map(|sample| pace.observe_rate((sample + 1) * 100_000, CEILING, clean, || false))
            .collect();
        let recovered = pace.credit.rate();
        eprintln!("initial_rate_bps={initial_rate} recovery_rate_bps={rates:?}");
        assert!(
            recovered > initial_rate,
            "clean progress after the existing pressure cooldown must recover below 48 packets per sample"
        );
        assert!(
            recovered <= 4_224_000,
            "recovery must remain within the measured 3.84 Mbps plus original 10% headroom"
        );
    }

    #[test]
    fn mixed_path_pace_low_sample_recovery_discards_interrupted_evidence() {
        const CEILING: u64 = 20_000_000;
        let clean = PathPaceSample {
            elapsed_us: 100_000,
            packets: 40,
            lost: 0,
            tx_bytes: 48_000,
            native_acked_delta: 0,
            rtt_excess: std::time::Duration::ZERO,
        };
        for interruption in [
            "idle",
            "probe_between_samples",
            "probe_at_sample",
            "loss",
            "pressure",
            "no_progress",
            "long_gap",
            "generation",
        ] {
            let mut pace = PathPace::new(77, 0, CEILING);
            pace.credit.set_rate(0, CEILING);
            pace.observe_rate(
                100_000,
                CEILING,
                PathPaceSample {
                    packets: 64,
                    lost: 4,
                    tx_bytes: 62_500,
                    ..clean
                },
                || false,
            );
            pace.observe_rate(200_000, CEILING, clean, || false);
            assert_eq!(pace.recovery.packets, 40, "{interruption}");
            let mut now_us = 300_000;
            match interruption {
                "idle" | "probe_between_samples" => {
                    pace.observe_work(
                        250_000,
                        interruption != "idle",
                        interruption == "probe_between_samples",
                    );
                    // This window crosses the interruption. Its earlier
                    // packets must not be reintroduced after clearing evidence.
                    pace.observe_rate(now_us, CEILING, clean, || false);
                }
                "probe_at_sample" => {
                    pace.observe_rate(now_us, CEILING, clean, || true);
                }
                "loss" => {
                    pace.observe_rate(now_us, CEILING, PathPaceSample { lost: 1, ..clean }, || {
                        false
                    });
                }
                "pressure" => {
                    pace.observe_rate(
                        now_us,
                        CEILING,
                        PathPaceSample {
                            rtt_excess: std::time::Duration::from_millis(11),
                            ..clean
                        },
                        || false,
                    );
                }
                "no_progress" => {
                    pace.observe_rate(
                        now_us,
                        CEILING,
                        PathPaceSample {
                            packets: 0,
                            tx_bytes: 0,
                            ..clean
                        },
                        || false,
                    );
                }
                "long_gap" => {
                    now_us = 800_001;
                    pace.observe_rate(
                        now_us,
                        CEILING,
                        PathPaceSample {
                            elapsed_us: 600_001,
                            ..clean
                        },
                        || false,
                    );
                }
                "generation" => pace = PathPace::new(88, now_us, CEILING),
                _ => unreachable!(),
            }
            assert_eq!(
                (
                    pace.recovery.packets,
                    pace.recovery.tx_bytes,
                    pace.recovery.elapsed_us
                ),
                (0, 0, 0),
                "{interruption}"
            );
            let previous_rate = pace.credit.rate();
            pace.observe_rate(now_us + 100_000, CEILING, clean, || false);
            assert_eq!(pace.credit.rate(), previous_rate, "{interruption}");
            assert_eq!(pace.recovery.packets, 40, "{interruption}");
        }
    }

    #[test]
    fn mixed_path_pace_recovery_uses_real_elapsed_and_bounded_clean_population() {
        let sample = |elapsed_us, packets, tx_bytes| PathPaceSample {
            elapsed_us,
            packets,
            lost: 0,
            tx_bytes,
            native_acked_delta: 0,
            rtt_excess: std::time::Duration::ZERO,
        };
        let mut recovery = PaceRecovery::default();
        assert_eq!(
            recovery.observe(100_000, sample(100_000, 24, 12_000), || false),
            None
        );
        assert_eq!(
            recovery.observe(300_000, sample(200_000, 24, 36_000), || false),
            Some(1_280_000),
            "48,000 bytes over the actual 300 ms"
        );
        assert_eq!(
            recovery.observe(400_000, sample(100_000, 24, 12_000), || false),
            None,
            "consumed evidence must not authorize a second recovery"
        );

        let mut recovery = PaceRecovery::default();
        for window in 1..=5 {
            assert_eq!(
                recovery.observe(window * 100_000, sample(100_000, 9, 10_800), || false),
                None
            );
        }
        assert_eq!(
            recovery.observe(600_000, sample(100_000, 3, 3_600), || false),
            None,
            "48 packets spanning 600 ms exceed the evidence bound"
        );
        assert_eq!(recovery.packets, 3);
        assert_eq!(
            recovery.observe(1_000_000, sample(400_000, 45, 54_000), || false),
            Some(921_600),
            "the new 48-packet population spans exactly 500 ms"
        );
        assert_eq!(
            recovery.observe(1_500_001, sample(500_001, 24, 28_800), || false),
            None,
            "a single observation beyond the time bound is not recovery evidence"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn mixed_path_pace_starts_with_game_rate_and_real_elapsed_credit() {
        let pair = super::super::sender_ready_tests::Pair::connect().await;
        let path = pair.path();
        let connection = path.conn.stable_id();
        let now_us = 100_000;
        let burst = 2 * PART_WIRE_BYTES;
        for multipath in [false, true] {
            for (ceiling, expected_rate) in [
                (4_000_000, 4_000_000),
                (100_000_000, super::super::GAME_RATE_BPS),
            ] {
                for mut pace in [
                    PathPace::for_connection(connection, &path.conn, now_us, ceiling, multipath),
                    PathPace::new(connection, now_us, ceiling),
                ] {
                    assert_eq!(pace.credit.rate(), expected_rate);
                    assert!(pace.credit.available(burst));
                    assert!(!pace.credit.available(burst + 1));
                    pace.credit.spend(burst);
                    pace.observe(&path.conn, now_us, ceiling);
                    assert!(!pace.credit.available(1), "the same time creates no credit");

                    pace.observe(&path.conn, now_us + 1_000, ceiling);
                    let earned = (expected_rate / 8_000) as usize;
                    assert!(pace.credit.available(earned));
                    assert!(!pace.credit.available(earned + 1));
                    pace.observe(&path.conn, now_us + 99_999, ceiling);
                    assert_eq!(pace.credit.rate(), expected_rate);
                    assert_eq!(pace.sampled_us, now_us, "feedback still waits for 100 ms");
                    assert!(pace.credit.available(burst));
                    assert!(!pace.credit.available(burst + 1));
                }
            }
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn mixed_path_pace_startup_baselines_real_acks_and_excludes_reserved_streams() {
        use std::time::Duration;

        async fn deliver(conn: &quinn::Connection, bytes: usize, reserved: bool) {
            let before = conn.stats().stream_payload_bytes_acked;
            let mut send = conn.open_uni().await.unwrap();
            if reserved {
                conn.reserve_stream_send_window(send.id(), bytes as u64);
            }
            send.write_all(&vec![7; bytes]).await.unwrap();
            send.finish().unwrap();
            tokio::time::timeout(Duration::from_secs(3), async {
                let mut tick = tokio::time::interval(Duration::from_millis(1));
                while conn.stats().stream_payload_bytes_acked < before + bytes as u64 {
                    tick.tick().await;
                }
            })
            .await
            .expect("real peer ACKs account for the STREAM payload");
        }

        let pair = super::super::sender_ready_tests::Pair::connect().await;
        let path = pair.path();
        let conn = &path.conn;
        deliver(conn, 2 * PART_BYTES, false).await;
        let baseline = conn.stats().stream_payload_bytes_acked;
        let mut pace = PathPace::for_connection(conn.stable_id(), conn, 100_000, 55_000_000, false);
        assert_eq!(pace.native_acked, baseline);
        pace.startup_cap_limited = true;
        pace.observe(conn, 200_000, 55_000_000);
        assert_eq!(pace.credit.rate(), super::super::GAME_RATE_BPS);
        assert_eq!(
            pace.native_acked, baseline,
            "old ACKs cannot authorize startup"
        );

        deliver(conn, 3 * PART_BYTES, true).await;
        assert_eq!(
            conn.stats().reserved_stream_payload_bytes_acked,
            (3 * PART_BYTES) as u64
        );
        pace.startup_cap_limited = true;
        pace.observe(conn, 300_000, 55_000_000);
        assert_eq!(
            pace.native_acked, baseline,
            "reserved UDP carrier ACKs are excluded"
        );
        assert_eq!(pace.credit.rate(), super::super::GAME_RATE_BPS);

        deliver(conn, 4 * PART_BYTES, false).await;
        pace.observe(conn, 400_000, 55_000_000);
        assert_eq!(pace.native_acked, baseline + (4 * PART_BYTES) as u64);
        let mut replacement =
            PathPace::for_connection(conn.stable_id(), conn, 400_000, 55_000_000, false);
        assert_eq!(replacement.native_acked, pace.native_acked);
        replacement.startup_cap_limited = true;
        replacement.observe(conn, 500_000, 55_000_000);
        assert_eq!(replacement.credit.rate(), super::super::GAME_RATE_BPS);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn mixed_path_pace_startup_rebind_discards_previous_path_evidence() {
        use std::time::Duration;

        let pair = super::super::sender_ready_tests::Pair::connect().await;
        let path = pair.path();
        let conn = &path.conn;
        let connection = conn.stable_id();
        let mut pace = PathPace::for_connection(connection, conn, 100_000, 55_000_000, false);
        let old_epoch = pace.path_epoch;
        let baseline = pace.native_acked;
        pace.credit.set_rate(100_000, 16_000_000);
        // Exercise the real ACK counters before migration, but leave this
        // progress unsampled by PathPace. Each stream fits the fixture's 16 KiB
        // receive window without requiring an application reader.
        let data = [7; 8 * PART_BYTES];
        for _ in 0..8 {
            let mut send = conn.open_uni().await.unwrap();
            send.write_all(&data).await.unwrap();
            send.finish().unwrap();
        }
        tokio::time::timeout(Duration::from_secs(3), async {
            let mut tick = tokio::time::interval(Duration::from_millis(1));
            while conn.stats().stream_payload_bytes_acked < baseline + (8 * data.len()) as u64 {
                tick.tick().await;
            }
        })
        .await
        .expect("the old path supplies actual native ACK evidence");
        pace.startup_cap_limited = true;
        pair.rebind_client().unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            let mut tick = tokio::time::interval(Duration::from_millis(1));
            while conn.stats().path.pacing_epoch == old_epoch {
                tick.tick().await;
            }
        })
        .await
        .expect("real endpoint rebind changes the pacing epoch");
        let stats = conn.stats();
        assert_eq!(conn.stable_id(), connection);
        assert!(stats.path.sent_packets.saturating_sub(pace.packets) >= 48);
        assert!(stats.stream_payload_bytes_acked > baseline);
        pace.observe(conn, 200_000, 55_000_000);
        assert_eq!(pace.path_epoch, stats.path.pacing_epoch);
        assert!(
            !pace.clean_start,
            "old ACKs may arrive in later windows too"
        );
        assert!(!pace.startup_cap_limited);
        assert_eq!(pace.recovery.after_us, 200_000);
        assert_eq!(
            pace.native_acked,
            stats.stream_payload_bytes_acked - stats.reserved_stream_payload_bytes_acked
        );
        assert!(
            pace.credit.rate() <= 17_600_000,
            "retain at most the original 10% growth, not the 20 Mbps startup allowance"
        );
        assert_ne!(
            pace.credit.rate(),
            super::super::GAME_RATE_BPS,
            "do not restart the seed"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn mixed_path_pace_startup_records_only_its_own_credit_blocking() {
        let pair = super::super::sender_ready_tests::Pair::connect().await;
        let mut path = pair.path();
        let (writer, mut reader) = mixed_channel();
        path.native_return = Some(writer);
        let paths = vec![path];
        let group = usize::from(paths[0].group);
        let mut queue = outbound::Queue::default();
        queue
            .push(outbound::Pending {
                game_datagram: false,
                data: Bytes::from(vec![7; PART_BYTES]),
                created: Instant::now(),
                flow: Some(stream::data_flow(17)),
                record_id: Some(42),
                block: None,
                small: false,
                hold: None,
            })
            .ok()
            .unwrap();
        let mut writes = MixedWrites::default();
        let mut pace = PathPace::for_connection(
            paths[0].conn.stable_id(),
            &paths[0].conn,
            100_000,
            100_000_000,
            false,
        );
        pace.credit.spend(2 * PART_WIRE_BYTES);
        writes.path_pace[0] = Some(pace);
        let mut cursor = 0;
        let cap = 64 * 1024;
        let mut pacer = outbound::Pacer::new(100_000_000, cap);
        let mut groups = std::array::from_fn(|_| outbound::Pacer::new(100_000_000, cap));
        pacer.refill(100_000);
        for group in &mut groups {
            group.refill(100_000);
        }
        for blocked in ["aggregate", "group", "path"] {
            match blocked {
                "aggregate" => pacer.spend(cap),
                "group" => groups[group].spend(cap),
                _ => {}
            }
            writes.drain(
                &mut queue,
                &paths,
                0,
                &mut cursor,
                &mut pacer,
                &mut groups,
                100_000,
                0,
                None,
            );
            assert!(reader.rx.is_empty());
            assert_eq!(queue.len(), 1);
            assert_eq!(
                writes.path_pace[0].as_ref().unwrap().startup_cap_limited,
                blocked == "path",
                "{blocked}"
            );
            match blocked {
                "aggregate" => pacer.refund(cap),
                "group" => groups[group].refund(cap),
                _ => {}
            }
        }
        writes.drain(
            &mut queue,
            &paths,
            0,
            &mut cursor,
            &mut pacer,
            &mut groups,
            102_000,
            0,
            None,
        );
        let part = reader
            .rx
            .try_recv()
            .expect("elapsed time earns a real native part");
        assert_eq!(part.data.len(), PART_BYTES);
        assert!(part.last && queue.is_empty());
        let paid = PART_BYTES + H3_PART_ALLOWANCE + PART_BYTES.div_ceil(1200) * 48;
        let earned = (super::super::GAME_RATE_BPS * 2_000 / 8_000_000) as usize;
        let pace = writes.path_pace[0].as_ref().unwrap();
        assert!(pace.credit.available(earned - paid));
        assert!(!pace.credit.available(earned - paid + 1));
        drop(part);
        writes.drain(
            &mut queue,
            &paths,
            0,
            &mut cursor,
            &mut pacer,
            &mut groups,
            102_001,
            0,
            None,
        );
        assert!(!writes.path_pace[0].as_ref().unwrap().startup_cap_limited);
    }

    #[test]
    fn mixed_path_pace_startup_uses_confirmed_service_without_minting_credit() {
        const CEILING: u64 = 55_000_000;
        let mut pace = PathPace::new(77, 0, CEILING);
        let sample = PathPaceSample {
            elapsed_us: 100_000,
            packets: 100,
            lost: 0,
            tx_bytes: 125_000,
            native_acked_delta: 75_000,
            rtt_excess: std::time::Duration::ZERO,
        };
        pace.credit.refill(100_000);
        pace.credit.spend(2 * PART_WIRE_BYTES);
        pace.startup_cap_limited = true;
        assert_eq!(
            pace.observe_rate(100_000, CEILING, sample, || false),
            16_000_000,
            "add at most the 6 Mbps actually acknowledged in this window"
        );
        assert!(
            !pace.startup_cap_limited,
            "consume the blocked-work evidence"
        );
        assert!(!pace.credit.available(1), "a rate change creates no credit");
        pace.credit.refill(100_001);
        assert!(pace.credit.available(2));
        assert!(!pace.credit.available(3));
        pace.credit.spend(2);

        pace.startup_cap_limited = true;
        assert_eq!(
            pace.observe_rate(200_000, CEILING, sample, || false),
            20_000_000,
            "initial recovery ends at the existing envelope"
        );
        assert!(!pace.clean_start);
        pace.startup_cap_limited = true;
        let busy = PathPaceSample {
            tx_bytes: 275_000,
            native_acked_delta: 200_000,
            ..sample
        };
        assert_eq!(
            pace.observe_rate(300_000, CEILING, busy, || false),
            22_000_000
        );
        pace.credit.set_rate(300_000, 18_000_000);
        pace.startup_cap_limited = true;
        assert_eq!(
            pace.observe_rate(400_000, CEILING, busy, || false),
            19_800_000,
            "a later rate decrease cannot reopen initial recovery"
        );
        for ceiling in [4_000_000, 15_000_000] {
            let mut pace = PathPace::new(77, 0, ceiling);
            pace.startup_cap_limited = true;
            assert_eq!(pace.observe_rate(100_000, ceiling, busy, || false), ceiling);
            assert!(
                !pace.clean_start,
                "the configured ceiling completes startup"
            );
        }
    }

    #[test]
    fn mixed_path_pace_startup_requires_clean_native_ack_and_own_backpressure() {
        const CEILING: u64 = 55_000_000;
        for (case, expected) in [
            ("no_ack", 11_000_000),
            ("control_ack", 11_000_000),
            ("not_cap_limited", 11_000_000),
            ("too_few_packets", 10_000_000),
            ("light_loss", 10_000_000),
            ("queue", 9_500_000),
            ("old_pressure", 10_000_000),
            ("old_loss", 11_000_000),
            ("probe", 10_000_000),
            ("prior_lossy_start", 8_800_000),
        ] {
            let mut pace = PathPace::new(77, 0, CEILING);
            pace.startup_cap_limited = true;
            let mut sample = PathPaceSample {
                elapsed_us: 100_000,
                packets: 100,
                lost: 0,
                tx_bytes: 125_000,
                native_acked_delta: 75_000,
                rtt_excess: std::time::Duration::ZERO,
            };
            match case {
                "no_ack" => sample.native_acked_delta = 0,
                "control_ack" => sample.native_acked_delta = PART_BYTES as u64 - 1,
                "not_cap_limited" => pace.startup_cap_limited = false,
                "too_few_packets" => sample.packets = 47,
                "light_loss" => sample.lost = 1,
                "queue" => sample.rtt_excess = std::time::Duration::from_millis(11),
                "old_pressure" => pace.last_pressure_us = Some(0),
                "old_loss" => pace.loss_permille = 20,
                "probe" => {}
                "prior_lossy_start" => {
                    pace.credit.set_rate(0, 8_000_000);
                    pace.clean_start = false;
                }
                _ => unreachable!(),
            }
            assert_eq!(
                pace.observe_rate(100_000, CEILING, sample, || case == "probe"),
                expected,
                "{case}"
            );
            assert!(!pace.startup_cap_limited, "{case}");
            if case == "prior_lossy_start" {
                pace.credit.set_rate(100_000, super::super::GAME_RATE_BPS);
                pace.startup_cap_limited = true;
                assert_eq!(
                    pace.observe_rate(200_000, CEILING, sample, || false),
                    11_000_000,
                    "the lossy 8 Mbps start remains excluded after its rate grows"
                );
            }
        }
    }

    #[test]
    fn mixed_path_pace_startup_discards_interrupted_ack_evidence() {
        const CEILING: u64 = 55_000_000;
        for interruption in ["idle", "probe", "long_gap", "generation"] {
            let mut pace = PathPace::new(77, 0, CEILING);
            pace.startup_cap_limited = true;
            let mut sample = PathPaceSample {
                elapsed_us: 100_000,
                packets: 100,
                lost: 0,
                tx_bytes: 125_000,
                native_acked_delta: 75_000,
                rtt_excess: std::time::Duration::ZERO,
            };
            let mut now_us = 100_000;
            match interruption {
                "idle" | "probe" => {
                    pace.observe_work(50_000, interruption != "idle", interruption == "probe");
                    assert!(!pace.startup_cap_limited);
                    // New blocked work cannot rehabilitate ACKs from a window
                    // that still includes the earlier idle/probe interval.
                    pace.startup_cap_limited = true;
                }
                "long_gap" => {
                    now_us = PACE_RECOVERY_MAX_US + 1;
                    sample.elapsed_us = now_us;
                }
                "generation" => {
                    pace = PathPace::new(88, 50_000, CEILING);
                    assert!(!pace.startup_cap_limited);
                    pace.startup_cap_limited = true;
                }
                _ => unreachable!(),
            }
            assert_eq!(
                pace.observe_rate(now_us, CEILING, sample, || false),
                11_000_000,
                "{interruption}: retain only the original growth"
            );
            pace.startup_cap_limited = true;
            sample.elapsed_us = 100_000;
            assert_eq!(
                pace.observe_rate(now_us + 100_000, CEILING, sample, || false),
                17_000_000,
                "{interruption}: a new complete clean window can qualify"
            );
        }
    }

    #[test]
    fn mixed_path_pace_retains_single_window_growth_with_low_loss() {
        for (initial_rate, packets, lost, tx_bytes, expected) in [
            (4_000_000, 48, 0, 60_000, 4_400_000),
            (10_000_000, 100, 0, 125_000, 11_000_000),
            (20_000_000, 200, 1, 250_000, 22_000_000),
            (20_000_000, 201, 1, 260_000, 22_000_000),
        ] {
            let mut pace = PathPace::new(77, 0, initial_rate);
            pace.credit.set_rate(0, initial_rate);
            assert_eq!(
                pace.observe_rate(
                    100_000,
                    100_000_000,
                    PathPaceSample {
                        elapsed_us: 100_000,
                        packets,
                        lost,
                        tx_bytes,
                        native_acked_delta: 0,
                        rtt_excess: std::time::Duration::ZERO,
                    },
                    || false,
                ),
                expected,
                "the original >=48-packet decision includes loss below its brake threshold"
            );
            assert_eq!(pace.recovery.packets, 0);
        }
    }

    #[test]
    fn mixed_path_pace_unqueued_light_loss_holds_until_clean_progress() {
        let windows = [
            (96, 3),
            (93, 1),
            (94, 2),
            (89, 0),
            (98, 2),
            (86, 1),
            (91, 1),
            (92, 0),
            (87, 1),
            (102, 2),
            (90, 3),
            (89, 0),
            (97, 2),
            (83, 4),
        ];
        for ceiling in [8_000_000, 55_000_000] {
            let mut pace = PathPace::new(77, 0, ceiling);
            let initial = super::super::GAME_RATE_BPS.min(ceiling);
            assert_eq!(pace.credit.rate(), initial);
            // Busy windows with light loss and little RTT growth establish
            // neither a congestion episode nor positive growth evidence.
            for (index, (packets, lost)) in windows.into_iter().enumerate() {
                let previous = pace.credit.rate();
                let rate = pace.observe_rate(
                    (index as u64 + 1) * 100_000,
                    ceiling,
                    PathPaceSample {
                        elapsed_us: 100_000,
                        packets,
                        lost,
                        tx_bytes: 74_000,
                        native_acked_delta: 0,
                        rtt_excess: std::time::Duration::from_millis(2),
                    },
                    || false,
                );
                if lost > 0 {
                    assert_eq!(rate, previous, "unqueued light loss must hold rate");
                } else if previous < ceiling {
                    assert!(rate > previous, "a clean window can still make progress");
                }
                assert!(rate <= previous + previous / 10, "keep the existing ramp");
                assert!(rate <= ceiling, "respect the configured ceiling");
                assert_eq!(pace.last_pressure_us, None);
                assert_eq!(pace.recovery.packets, 0, "these are not sparse samples");
            }
            assert!(pace.loss_permille > 0, "loss observations remain intact");
            if ceiling > initial {
                assert!(
                    pace.credit.rate() > initial,
                    "do not settle at the loss floor"
                );
                assert!(
                    pace.credit.rate() <= 20_000_000,
                    "retain the existing envelope"
                );
            } else {
                assert_eq!(pace.credit.rate(), ceiling);
            }
        }
    }

    #[test]
    fn mixed_path_pace_unqueued_light_loss_does_not_renew_old_pressure() {
        const CEILING: u64 = 55_000_000;
        for (losses, held_windows, expected_rate) in [
            ([1, 0, 1, 0, 1, 0], 5, 4_500_000),
            ([4, 4, 4, 4, 4, 4], 6, 4_300_000),
        ] {
            let mut pace = PathPace::new(77, 0, CEILING);
            // A real heavy-loss episode still establishes pressure and cuts
            // the native rate to measured service before recovery can begin.
            assert_eq!(
                pace.observe_rate(
                    100_000,
                    CEILING,
                    PathPaceSample {
                        elapsed_us: 100_000,
                        packets: 64,
                        lost: 4,
                        tx_bytes: 62_500,
                        native_acked_delta: 0,
                        rtt_excess: std::time::Duration::ZERO,
                    },
                    || false,
                ),
                4_000_000
            );
            for (index, lost) in losses.into_iter().take(held_windows).enumerate() {
                let now_us = (index as u64 + 2) * 100_000;
                let rate = pace.observe_rate(
                    now_us,
                    CEILING,
                    PathPaceSample {
                        elapsed_us: 100_000,
                        packets: 100,
                        lost,
                        tx_bytes: 60_000,
                        native_acked_delta: 0,
                        rtt_excess: std::time::Duration::from_millis(2),
                    },
                    || false,
                );
                assert_eq!(pace.last_pressure_us, Some(100_000));
                assert_eq!(
                    rate, 4_000_000,
                    "light loss at the cooldown boundary still cannot authorize growth"
                );
            }
            // Both cooldown boundaries were reached in a light-loss window.
            // The following clean window uses the original 500 ms low-loss
            // rule or 600 ms rule, without having to restart either timer.
            assert_eq!(pace.loss_permille < 10, held_windows == 5);
            assert_eq!(
                pace.observe_rate(
                    (held_windows as u64 + 2) * 100_000,
                    CEILING,
                    PathPaceSample {
                        elapsed_us: 100_000,
                        packets: 100,
                        lost: 0,
                        tx_bytes: 60_000,
                        native_acked_delta: 0,
                        rtt_excess: std::time::Duration::from_millis(2),
                    },
                    || false,
                ),
                expected_rate
            );
            assert_eq!(pace.last_pressure_us, Some(100_000));
            assert_eq!(pace.credit.rate(), expected_rate);
        }
    }

    #[test]
    fn mixed_path_pace_keeps_queue_and_heavy_loss_brakes() {
        for (packets, lost, tx_bytes, excess_ms, expected_rate, pressure) in [
            (100, 1, 125_000, 10, 10_000_000, false),
            (100, 1, 125_000, 11, 9_000_000, true),
            (100, 5, 125_000, 2, 8_000_000, true),
            (100, 0, 125_000, 16, 9_500_000, true),
            (40, 0, 48_000, 11, 9_500_000, false),
        ] {
            let mut pace = PathPace::new(77, 0, 55_000_000);
            assert_eq!(pace.credit.rate(), 10_000_000);
            let sample = PathPaceSample {
                elapsed_us: 100_000,
                packets,
                lost,
                tx_bytes,
                native_acked_delta: 0,
                rtt_excess: std::time::Duration::from_millis(excess_ms),
            };
            assert_eq!(
                pace.observe_rate(100_000, 55_000_000, sample, || false),
                expected_rate
            );
            assert_eq!(pace.last_pressure_us, pressure.then_some(100_000));
            assert_eq!(pace.queue_braked, excess_ms > 10);
            if packets == 40 {
                assert_eq!(
                    pace.observe_rate(200_000, 55_000_000, sample, || false),
                    expected_rate,
                    "a continuing moderate queue still receives only its original gentle brake"
                );
            }
        }
    }

    #[test]
    fn mixed_path_pace_exposes_active_connection_rate_with_rate_aware_burst() {
        let mut pace = PathPace::new(77, 100_000, 50_000_000);
        assert_eq!(pace.credit.rate(), super::super::GAME_RATE_BPS);
        // Rate-aware burst holds > 2 ms of 50 Mbps after refill without fixed 4 KiB stall.
        pace.credit.set_rate(100_000, 50_000_000);
        pace.credit.refill(105_000);
        assert!(pace.credit.available(12_000));
        let mut writes = MixedWrites::default();
        writes.path_pace[0] = Some(pace);
        assert_eq!(writes.path_pace_bps(0, 77), Some(50_000_000));
        assert_eq!(writes.path_pace_bps(0, 88), None);
    }

    #[test]
    fn rejects_unbounded_non_data_and_truncation() {
        let mut invalid = Bytes::from_static(&[255; 16]);
        assert!(Decoder::default().next(&mut invalid).is_err());
        let mut truncated = encoded().slice(..20);
        let mut decoder = Decoder::default();
        assert!(decoder.next(&mut truncated).unwrap().is_none());
        assert!(decoder.finish().is_err());
        let mut bad = encoded().to_vec();
        bad[16] = 2;
        assert!(Decoder::default().next(&mut Bytes::from(bad)).is_err());
    }

    #[tokio::test]
    async fn ordered_udp_uses_its_carrier_while_tcp_writer_is_full() {
        let pair = super::super::sender_ready_tests::Pair::connect().await;
        let mut path = pair.path();
        let (tcp, tcp_reader) = mixed_channel();
        let (udp, mut udp_reader) = mixed_channel();
        path.native_return = Some(tcp);
        path.native_udp = Some(udp);
        let paths = [path];
        let _tcp_slot = paths[0]
            .native_return
            .as_ref()
            .unwrap()
            .tx
            .try_reserve()
            .unwrap();
        let mut queue = outbound::Queue::default();
        let udp_id = super::super::tcp::ORDERED_UDP_STREAM | 17;
        for (index, id) in [(1, 17), (2, udp_id)] {
            let flow = stream::data_flow(id);
            let mut data = encoded().to_vec();
            data[4..8].copy_from_slice(&flow.to_be_bytes());
            queue
                .push(outbound::Pending {
                    game_datagram: false,
                    data: data.into(),
                    created: Instant::now(),
                    record_id: Some(index),
                    flow: Some(flow),
                    block: None,
                    small: false,
                    hold: None,
                })
                .ok()
                .unwrap();
        }
        let mut pacer = outbound::Pacer::for_sender(100_000_000, BURST);
        let mut groups = std::array::from_fn(|_| outbound::Pacer::for_sender(100_000_000, BURST));
        pacer.refill(1_000_000);
        for group in &mut groups {
            group.refill(1_000_000);
        }
        drain(
            &mut queue,
            &paths,
            &Default::default(),
            true,
            0,
            &mut 0,
            &mut pacer,
            &mut groups,
        );
        assert_eq!(queue.front(false).unwrap().record_id, Some(1));
        assert!(tcp_reader.rx.is_empty());
        let mut part = udp_reader.rx.try_recv().expect("independent UDP writer");
        let (tx, mut rx) = mpsc::channel(1);
        let ingress = Ingress::new(tx);
        let mut decoder = Decoder::default();
        decoder.deliver_udp(&mut part.data, &ingress).await.unwrap();
        assert_eq!(rx.try_recv().unwrap().decoded.stream_id, udp_id);
        assert!(decoder.deliver_udp(&mut encoded(), &ingress).await.is_err());
    }

    #[tokio::test]
    async fn native_drain_avoids_stalled_path_for_head_rescue() {
        let pair0 = super::super::sender_ready_tests::Pair::connect().await;
        let pair1 = super::super::sender_ready_tests::Pair::connect().await;
        let mut p0 = pair0.path();
        let mut p1 = pair1.path();
        p0.id = 0;
        p1.id = 1;
        let (w0, mut r0) = channel();
        let (w1, mut r1) = channel();
        p0.native_return = Some(w0);
        p1.native_return = Some(w1);
        let paths = [p0, p1];
        let gauge = Arc::new(outbound::Gauge::default());
        let hold = gauge.hold_with_avoid(17, 0, 2, PAYLOAD, false, false, Some(0));
        let mut queue = outbound::Queue::default();
        queue
            .push(outbound::Pending {
                game_datagram: false,
                data: encoded(),
                created: Instant::now(),
                record_id: Some(42),
                flow: Some(stream::data_flow(17)),
                block: None,
                small: false,
                hold: Some(hold),
            })
            .ok()
            .unwrap();
        let mut cursor = 0;
        let mut pacer = outbound::Pacer::for_sender(100_000_000, BURST);
        let mut groups = std::array::from_fn(|_| outbound::Pacer::for_sender(100_000_000, BURST));
        pacer.refill(1_000_000);
        for g in &mut groups {
            g.refill(1_000_000);
        }
        drain(
            &mut queue,
            &paths,
            &Default::default(),
            true,
            0,
            &mut cursor,
            &mut pacer,
            &mut groups,
        );
        assert!(queue.is_empty());
        assert!(
            r0.rx.try_recv().is_err(),
            "rescue copy must avoid stalled path 0"
        );
        assert!(
            r1.rx.try_recv().is_ok(),
            "rescue copy must route onto healthy sibling path 1"
        );
    }

    #[tokio::test]
    async fn blocked_head_rescue_leaves_other_flows_sendable_in_native_and_mixed() {
        let pair0 = super::super::sender_ready_tests::Pair::connect().await;
        let pair1 = super::super::sender_ready_tests::Pair::connect().await;
        for mixed in [false, true] {
            let mut paths = [pair0.path(), pair1.path()];
            let mut readers = Vec::new();
            for (id, path) in paths.iter_mut().enumerate() {
                let (writer, reader) = if mixed { mixed_channel() } else { channel() };
                path.id = id as u8;
                path.native_return = Some(writer);
                readers.push(reader);
            }
            let sibling = &paths[1].native_return.as_ref().unwrap().tx;
            let permits: Vec<_> = (0..sibling.max_capacity())
                .map(|_| sibling.try_reserve().unwrap())
                .collect();
            let mut queue = outbound::Queue::default();
            let gauge = Arc::new(outbound::Gauge::default());
            for (id, avoid) in [(17, Some(0)), (18, None)] {
                let mut data = encoded().to_vec();
                data[8..16].copy_from_slice(&u64::from(id).to_be_bytes());
                queue
                    .push(outbound::Pending {
                        game_datagram: false,
                        data: data.into(),
                        created: Instant::now(),
                        record_id: Some(u64::from(id)),
                        flow: Some(stream::data_flow(id)),
                        block: None,
                        small: false,
                        hold: Some(gauge.hold_with_avoid(id, 0, 2, PAYLOAD, false, false, avoid)),
                    })
                    .ok()
                    .unwrap();
            }
            let mut writes = MixedWrites::default();
            let mut cursor = 0;
            let mut pacer = outbound::Pacer::for_sender(100_000_000, BURST);
            let mut groups =
                std::array::from_fn(|_| outbound::Pacer::for_sender(100_000_000, BURST));
            let mut run = |now_us, queue: &mut outbound::Queue| {
                pacer.refill(now_us);
                for group in &mut groups {
                    group.refill(now_us);
                }
                if mixed {
                    writes.drain(
                        queue,
                        &paths,
                        0,
                        &mut cursor,
                        &mut pacer,
                        &mut groups,
                        now_us,
                        0,
                        None,
                    );
                } else {
                    drain(
                        queue,
                        &paths,
                        &Default::default(),
                        true,
                        0,
                        &mut cursor,
                        &mut pacer,
                        &mut groups,
                    );
                }
            };
            run(1_000_000, &mut queue);
            assert_eq!(queue.front(false).unwrap().record_id, Some(17));
            let normal = readers[0].rx.try_recv().expect("other flow uses path 0");
            assert_eq!(&normal.data[8..16], &18u64.to_be_bytes());
            assert!(readers[1].rx.is_empty());

            drop(permits);
            run(2_000_000, &mut queue);
            let rescue = readers[1]
                .rx
                .try_recv()
                .expect("rescue uses sibling path 1");
            assert_eq!(&rescue.data[8..16], &17u64.to_be_bytes());
            assert!(queue.is_empty());
        }
    }

    #[tokio::test]
    async fn native_drain_counts_intra_batch_dispatched_bytes_once() {
        let pair = super::super::sender_ready_tests::Pair::connect().await;
        for download in [false, true] {
            // Share one connection's exact cwnd/RTT so any rank difference comes
            // strictly from queued byte accounting (`staged + local_dispatched`).
            let mut p0 = pair.path();
            let mut p1 = pair.path();
            p0.id = 0;
            p1.id = 1;
            let (w0, mut r0) = channel();
            let (w1, mut r1) = channel();
            w0.written_bytes
                .store(INITIAL_SEND_WINDOW, Ordering::Relaxed);
            w1.written_bytes
                .store(INITIAL_SEND_WINDOW, Ordering::Relaxed);
            p0.native_return = Some(w0);
            p1.native_return = Some(w1);
            let paths = [p0, p1];
            // Pre-stage 2 records (64 KiB) on path 1 while path 0 starts empty.
            let tx1 = &paths[1].native_return.as_ref().unwrap().tx;
            let held_p1 = [tx1.try_reserve().unwrap(), tx1.try_reserve().unwrap()];

            let mut queue = outbound::Queue::default();
            for seq in 0..3u64 {
                let mut data = encoded().to_vec();
                data[8..16].copy_from_slice(&seq.to_be_bytes());
                queue
                    .push(outbound::Pending {
                        game_datagram: false,
                        data: data.into(),
                        created: Instant::now(),
                        record_id: Some(seq),
                        flow: Some(stream::data_flow(21)),
                        block: None,
                        small: false,
                        hold: None,
                    })
                    .ok()
                    .unwrap();
            }
            let mut cursor = 0;
            let mut pacer = outbound::Pacer::for_sender(500_000_000, BURST * 4);
            let mut groups =
                std::array::from_fn(|_| outbound::Pacer::for_sender(500_000_000, BURST * 4));
            pacer.refill(2_000_000);
            for g in &mut groups {
                g.refill(2_000_000);
            }
            let credits = std::array::from_fn(|_| {
                let mut c = Credit::default();
                c.delivery.ceiling_bytes_per_ms = Some(1_000);
                c
            });
            drain(
                &mut queue,
                &paths,
                &credits,
                download,
                0,
                &mut cursor,
                &mut pacer,
                &mut groups,
            );
            assert_eq!(queue.is_empty(), !download);
            // Path 0 must receive 2 records (reaching 64 KiB) before path 1 (already
            // holding 64 KiB staged) receives the 3rd; double-counting `staged` +
            // `local_dispatched` would have diverted the 2nd record to path 1.
            assert!(r0.rx.try_recv().is_ok());
            assert!(r0.rx.try_recv().is_ok());
            assert!(r0.rx.try_recv().is_err());
            assert_eq!(r1.rx.try_recv().is_ok(), !download);
            assert!(r1.rx.try_recv().is_err());
            drop(held_p1);
            if download {
                // Both runways were full. Once reservations clear the third original can move.
                drain(
                    &mut queue,
                    &paths,
                    &credits,
                    true,
                    0,
                    &mut cursor,
                    &mut pacer,
                    &mut groups,
                );
                assert!(queue.is_empty());
                assert_eq!(r0.rx.len() + r1.rx.len(), 1);
            }
        }
    }

    #[tokio::test]
    async fn download_runway_on_fast_path_preserves_best_ect_and_blocks_slow_straggler() {
        let pair = super::super::sender_ready_tests::Pair::connect().await;
        let mut p0 = pair.path();
        let mut p1 = pair.path();
        p0.id = 0;
        p1.id = 1;
        let (w0, mut r0) = channel();
        let (w1, mut r1) = channel();
        w0.written_bytes
            .store(INITIAL_SEND_WINDOW, Ordering::Relaxed);
        w1.written_bytes
            .store(INITIAL_SEND_WINDOW, Ordering::Relaxed);
        p0.native_return = Some(w0);
        p1.native_return = Some(w1);
        let paths = [p0, p1];
        // Fill fast path 0's 2-record runway (at 700 B/ms) while slow path 1 (200 B/ms)
        // holds 1 record: still within path 1's 2-record runway floor, but slower than
        // path 0's ECT limit.
        let tx0 = &paths[0].native_return.as_ref().unwrap().tx;
        let held_p0 = [tx0.try_reserve().unwrap(), tx0.try_reserve().unwrap()];
        let tx1 = &paths[1].native_return.as_ref().unwrap().tx;
        let _held_p1 = tx1.try_reserve().unwrap();

        let mut queue = outbound::Queue::default();
        queue
            .push(outbound::Pending {
                game_datagram: false,
                data: encoded(),
                created: Instant::now(),
                record_id: Some(7),
                flow: Some(stream::data_flow(21)),
                block: None,
                small: false,
                hold: None,
            })
            .ok()
            .unwrap();
        let mut credits: [Credit; super::super::MAX_PATHS] = Default::default();
        credits[0].delivery.ceiling_bytes_per_ms = Some(700);
        credits[1].delivery.ceiling_bytes_per_ms = Some(200);
        let mut cursor = 0;
        let mut pacer = outbound::Pacer::for_sender(500_000_000, BURST * 4);
        let mut groups =
            std::array::from_fn(|_| outbound::Pacer::for_sender(500_000_000, BURST * 4));
        pacer.refill(2_000_000);
        for g in &mut groups {
            g.refill(2_000_000);
        }
        drain(
            &mut queue,
            &paths,
            &credits,
            true,
            0,
            &mut cursor,
            &mut pacer,
            &mut groups,
        );
        assert!(
            !queue.is_empty(),
            "record must stay unbound rather than spilling onto slow straggler"
        );
        assert!(r0.rx.try_recv().is_err());
        assert!(r1.rx.try_recv().is_err());

        drop(held_p0);
        drain(
            &mut queue,
            &paths,
            &credits,
            true,
            0,
            &mut cursor,
            &mut pacer,
            &mut groups,
        );
        assert!(queue.is_empty());
        assert!(r0.rx.try_recv().is_ok());
        assert!(r1.rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn native_drain_drops_speculative_rescue_when_all_siblings_have_heavy_loss() {
        let pair0 = super::super::sender_ready_tests::Pair::connect().await;
        let pair1 = super::super::sender_ready_tests::Pair::connect().await;
        let mut p0 = pair0.path();
        let mut p1 = pair1.path();
        p0.id = 0;
        p1.id = 1;
        let (w0, mut r0) = channel();
        let (w1, mut r1) = channel();
        w0.set_loss_permille(350);
        w1.set_loss_permille(410);
        p0.native_return = Some(w0);
        p1.native_return = Some(w1);
        let paths = [p0, p1];

        let gauge = Arc::new(outbound::Gauge::default());
        let mut queue = outbound::Queue::default();
        for (id, avoid) in [(17u32, Some(0u8)), (18u32, None)] {
            let mut data = encoded().to_vec();
            data[8..16].copy_from_slice(&u64::from(id).to_be_bytes());
            queue
                .push(outbound::Pending {
                    game_datagram: false,
                    data: data.into(),
                    created: Instant::now(),
                    record_id: Some(u64::from(id)),
                    flow: Some(stream::data_flow(id)),
                    block: None,
                    small: false,
                    hold: Some(gauge.hold_with_avoid(id, 0, 2, PAYLOAD, false, false, avoid)),
                })
                .ok()
                .unwrap();
        }
        let mut cursor = 0;
        let mut pacer = outbound::Pacer::for_sender(100_000_000, BURST * 2);
        let mut groups =
            std::array::from_fn(|_| outbound::Pacer::for_sender(100_000_000, BURST * 2));
        pacer.refill(1_000_000);
        for g in &mut groups {
            g.refill(1_000_000);
        }
        drain(
            &mut queue,
            &paths,
            &Default::default(),
            true,
            0,
            &mut cursor,
            &mut pacer,
            &mut groups,
        );
        assert!(queue.is_empty());
        assert_eq!(gauge.take_dropped(), vec![(17, 0, 2)]);
        let delivered = r0
            .rx
            .try_recv()
            .or_else(|_| r1.rx.try_recv())
            .expect("normal flow still dispatches");
        assert_eq!(&delivered.data[8..16], &18u64.to_be_bytes());
    }

    #[test]
    fn backlogged_path_rank_tracks_unique_delivery_and_excludes_idle_time() {
        let mut delivery = AckService::default();
        let queued = 1024 * 1024;
        let cwnd = 1024 * 1024;
        delivery.observe(0, 120_000, cwnd, queued, 0, 0, 0);
        delivery.observe(100_000, 120_000, cwnd, queued, 0, 0, 0);
        assert_eq!(delivery.ceiling_bytes_per_ms, None);
        delivery.observe(250_000, 120_000, cwnd, queued, 0, 0, 0);
        assert_eq!(delivery.ceiling_bytes_per_ms, Some(1));
        delivery.observe(500_000, 120_000, cwnd, queued, 0, 0, 500_000);
        assert_eq!(delivery.ceiling_bytes_per_ms, Some(4_000));
        delivery.observe(600_000, 120_000, cwnd, 0, 0, 0, 510_000);
        delivery.observe(10_000_000, 120_000, cwnd, queued, 0, 0, 510_000);
        assert_eq!(delivery.ceiling_bytes_per_ms, None);

        // App-limited bursts (`peak_buffered < cwnd / 2` and promptly ACKed)
        // must not manufacture a false low ceiling on a healthy secondary path.
        let mut app_limited = AckService::default();
        app_limited.observe(0, 100_000, 512 * 1024, 240 * 1024, 24 * 1024, 0, 0);
        app_limited.observe(220_000, 100_000, 512 * 1024, 40 * 1024, 0, 0, 200 * 1024);
        assert_eq!(app_limited.ceiling_bytes_per_ms, None);
    }

    #[test]
    fn upload_credit_starts_at_bounded_window_and_ramps_or_clamps() {
        // An unacked burst into a deep router queue (`sent_packets` advancing
        // with `unsent == 0` but `ack_progress == false`) must NOT expand a
        // 0.43 Mbps straggler before remote stream ACKs arrive.
        let mut unacked = Credit {
            current: INITIAL_UPLOAD_SEND_WINDOW,
            ..Default::default()
        };
        let unacked_sample = CreditSample {
            cwnd: 240 * 1024,
            rtt_us: 96_000,
            sent: 135,
            lost: 0,
            queued: false,
            deeply_queued: false,
            probing: false,
            storage_limited: true,
            ack_progress: false,
            retained: INITIAL_UPLOAD_SEND_WINDOW,
            unsent: 0,
            bulk_written: INITIAL_UPLOAD_SEND_WINDOW / 2,
            initial_window: INITIAL_UPLOAD_SEND_WINDOW,
            faster_route: false,
        };
        assert_eq!(unacked.update(100_000, unacked_sample), None);
        assert_eq!(unacked.current, INITIAL_UPLOAD_SEND_WINDOW);

        let warm_no_ack = CreditSample {
            bulk_written: INITIAL_SEND_WINDOW,
            ..unacked_sample
        };
        assert_eq!(unacked.update(200_000, warm_no_ack), None);

        let mut slow = Credit {
            current: INITIAL_UPLOAD_SEND_WINDOW,
            ..Default::default()
        };
        let slow_sample = CreditSample {
            cwnd: 19 * 1024,
            rtt_us: 100_000,
            sent: 30,
            lost: 0,
            queued: true,
            deeply_queued: true,
            probing: false,
            storage_limited: false,
            ack_progress: false,
            retained: INITIAL_UPLOAD_SEND_WINDOW,
            unsent: 160 * 1024,
            bulk_written: COLD_BULK_MIN_BYTES,
            initial_window: INITIAL_UPLOAD_SEND_WINDOW,
            faster_route: true,
        };
        assert_eq!(
            slow.update(100_000, slow_sample),
            Some(SLOW_PATH_MIN_WINDOW)
        );

        let mut fast = Credit {
            current: INITIAL_UPLOAD_SEND_WINDOW,
            ..Default::default()
        };
        let mut fast_sample = CreditSample {
            cwnd: 512 * 1024,
            rtt_us: 100_000,
            sent: 100,
            lost: 0,
            queued: false,
            deeply_queued: false,
            probing: false,
            storage_limited: true,
            ack_progress: true,
            retained: INITIAL_UPLOAD_SEND_WINDOW,
            unsent: 0,
            bulk_written: INITIAL_UPLOAD_SEND_WINDOW * 2,
            initial_window: INITIAL_UPLOAD_SEND_WINDOW,
            faster_route: false,
        };
        let step1 = fast.update(100_000, fast_sample).expect("fast ramp step 1");
        assert!(step1 >= INITIAL_UPLOAD_SEND_WINDOW * 2);
        fast_sample.retained = fast.current;
        fast_sample.sent += 200;
        let step2 = fast.update(200_000, fast_sample).expect("fast ramp step 2");
        assert!(step2 >= INITIAL_UPLOAD_SEND_WINDOW * 4);
    }

    #[test]
    fn ack_service_preserves_drought_across_short_drain() {
        let mut credit = Credit {
            connection: Some(42),
            current: SLOW_PATH_MIN_WINDOW,
            ..Default::default()
        };
        let occupied = 2 * 1024 * 1024;
        credit
            .delivery
            .observe(1_000_000, 150_000, occupied, occupied, 0, 500, 200_000);
        credit
            .delivery
            .observe(1_350_000, 150_000, occupied, occupied, 0, 500, 210_000);
        let drought_ceiling = credit
            .delivery
            .ceiling_bytes_per_ms
            .expect("drought ceiling");
        assert!(drought_ceiling < 100);

        // A single cumulative ACK burst while loss remains high (`loss_permille >= 120`)
        // steps recovery cautiously instead of erasing the drought ceiling in one jump.
        credit
            .delivery
            .observe(1_700_000, 150_000, occupied, 64 * 1024, 0, 500, 1_650_000);
        let stepped = credit.delivery.ceiling_bytes_per_ms.expect("stepped");
        assert!(stepped < 200);

        // Brief inter-batch drain (`retained == 0` for 100 ms < 8 * RTT) preserves
        // the observed drought ceiling so the next batch cannot dump megabytes.
        credit
            .delivery
            .observe(1_750_000, 150_000, occupied, 0, 0, 500, 1_660_000);
        credit
            .delivery
            .observe(1_850_000, 150_000, occupied, occupied, 0, 500, 1_660_000);
        assert_eq!(credit.delivery.ceiling_bytes_per_ms, Some(stepped));

        // Sustained application idle (>= 8 * RTT) clears the stale ceiling.
        credit
            .delivery
            .observe(2_000_000, 150_000, occupied, 0, 0, 0, 1_660_000);
        credit.delivery.observe(
            2_000_000 + ack_ceiling_idle_reset_us(150_000),
            150_000,
            occupied,
            occupied,
            0,
            0,
            1_660_000,
        );
        assert_eq!(credit.delivery.ceiling_bytes_per_ms, None);
    }

    #[tokio::test]
    async fn credit_keeps_drought_on_same_connection_and_resets_for_replacement() {
        let old_pair = super::super::sender_ready_tests::Pair::connect().await;
        let new_pair = super::super::sender_ready_tests::Pair::connect().await;
        let old = old_pair.path();
        let replacement = new_pair.path();
        let (writer, _reader) = channel();
        let mut credit = Credit {
            connection: Some(old.conn.stable_id()),
            sampled_us: 1_000_000,
            current: SLOW_PATH_MIN_WINDOW,
            lossy_streak: 5,
            loss_permille: 600,
            ..Default::default()
        };
        credit.delivery.ceiling_bytes_per_ms = Some(1);
        for (now, reachable) in [(1_010_000, false), (1_020_000, true)] {
            writer.set_reachable(reachable);
            assert_eq!(
                credit.observe(&old.conn, &writer, now, 20, 0, INITIAL_SEND_WINDOW),
                None,
            );
        }
        assert_eq!(credit.current, SLOW_PATH_MIN_WINDOW);
        assert_eq!(credit.delivery.ceiling_bytes_per_ms, Some(1));
        assert_eq!(credit.loss_permille(), 600);

        writer.set_reachable(false);
        credit.observe(&old.conn, &writer, 1_030_000, 20, 0, INITIAL_SEND_WINDOW);
        writer.set_reachable(true);
        assert_eq!(
            credit.effective_service(&replacement.conn),
            service_bound(&replacement.conn).max(1),
        );
        assert_eq!(
            credit.observe(
                &replacement.conn,
                &writer,
                1_040_000,
                20,
                0,
                INITIAL_SEND_WINDOW
            ),
            None,
            "a replacement starts with the window set during path admission"
        );
        assert_eq!(credit.current, INITIAL_SEND_WINDOW);
        assert_eq!(credit.delivery.ceiling_bytes_per_ms, None);
        assert_eq!(credit.loss_permille(), 0);
    }

    #[test]
    fn credit_ramps_return_to_bdp_under_wan_startup_loss_without_bloating_upload() {
        let mut startup = Credit {
            current: INITIAL_SEND_WINDOW,
            ..Default::default()
        };
        let cwnd = 2 * 1024 * 1024;
        let mut sample = CreditSample {
            cwnd,
            rtt_us: 150_000,
            sent: 200,
            lost: 30, // 15% WAN Startup packet loss
            queued: true,
            deeply_queued: true, // 55-75 ms BBR Startup probe queue
            probing: false,
            storage_limited: true,
            ack_progress: true,
            retained: INITIAL_SEND_WINDOW,
            unsent: 0,
            bulk_written: INITIAL_SEND_WINDOW,
            initial_window: INITIAL_SEND_WINDOW,
            faster_route: false,
        };
        let step1 = startup
            .update(100_000, sample)
            .expect("must grow toward cwnd BDP despite WAN Startup loss");
        assert!(step1 > INITIAL_SEND_WINDOW);
        sample.sent += 200;
        sample.lost += 30;
        sample.retained = startup.current;
        let step2 = startup
            .update(200_000, sample)
            .expect("second BDP catchup step");
        assert!(step2 >= cwnd);

        // Forward uploads (`INITIAL_UPLOAD_SEND_WINDOW`) that are already
        // deeply queued on an asymmetric access link must NOT inflate above
        // their initial 128 KiB window.
        let mut upload = Credit {
            current: INITIAL_UPLOAD_SEND_WINDOW,
            ..Default::default()
        };
        let upload_queued = CreditSample {
            cwnd: 460 * 1024,
            retained: INITIAL_UPLOAD_SEND_WINDOW,
            bulk_written: INITIAL_UPLOAD_SEND_WINDOW * 2,
            initial_window: INITIAL_UPLOAD_SEND_WINDOW,
            lost: 0,
            ..sample
        };
        assert_eq!(upload.update(100_000, upload_queued), None);
        assert_eq!(upload.current, INITIAL_UPLOAD_SEND_WINDOW);
    }

    #[test]
    fn secondary_relay_startup_ramp_and_recovery_dips_do_not_starve_window_or_ack_service() {
        // 1. AckService must not clamp a healthy secondary relay ramping BBR
        // Startup from 14 KiB with 512 KiB pre-staged in INITIAL_SEND_WINDOW.
        let mut ack_service = AckService::default();
        ack_service.observe(22_000_000, 120_000, 14 * 1024, 512 * 1024, 498 * 1024, 0, 0);
        ack_service.observe(
            22_250_000,
            120_000,
            120 * 1024,
            454 * 1024,
            334 * 1024,
            0,
            58 * 1024,
        );
        assert_eq!(
            ack_service.ceiling_bytes_per_ms, None,
            "clean BBR Startup cwnd growth must not manufacture a false drought ceiling"
        );
        ack_service.observe(
            22_500_000,
            120_000,
            960 * 1024,
            512 * 1024,
            0,
            0,
            512 * 1024,
        );
        assert_eq!(ack_service.ceiling_bytes_per_ms, None);

        // 2. Credit must preserve INITIAL_SEND_WINDOW on a secondary relay
        // (`faster_route == true`) while its cwnd is actively ramping over
        // 128 ms RTT ticks (including sub-RTT pigeonhole ticks), and must not
        // ratchet down an earned window on a 1-RTT RecoveryState cwnd dip when
        // Quinn has already packetized all local bytes (`unsent == 0`).
        let mut relay = Credit {
            current: INITIAL_SEND_WINDOW,
            max_cwnd: 14 * 1024,
            ..Default::default()
        };
        let mut sample = CreditSample {
            cwnd: 42 * 1024,
            rtt_us: 128_000,
            sent: 45,
            lost: 0,
            queued: false,
            deeply_queued: false,
            probing: false,
            storage_limited: false,
            ack_progress: true,
            retained: 640 * 1024,
            unsent: 598 * 1024,
            bulk_written: 640 * 1024,
            initial_window: INITIAL_SEND_WINDOW,
            faster_route: true,
        };
        relay.acked = 14 * 1024;
        assert_eq!(relay.update(22_130_000, sample), None);
        assert_eq!(relay.current, INITIAL_SEND_WINDOW);

        // Sub-RTT tick before next ACK round arrives (`cwnd` unchanged for 100 ms):
        sample.sent += 20;
        sample.ack_progress = false;
        assert_eq!(relay.update(22_230_000, sample), None);
        assert_eq!(relay.current, INITIAL_SEND_WINDOW);

        // Next RTT doubles cwnd again (`122 KiB -> 353 KiB`):
        relay.acked = 180 * 1024;
        sample.cwnd = 353 * 1024;
        sample.unsent = 287 * 1024;
        sample.sent += 80;
        sample.ack_progress = true;
        assert_eq!(relay.update(22_360_000, sample), None);
        assert_eq!(relay.current, INITIAL_SEND_WINDOW);

        // Once steady-state ProbeBW has packetized all local data (`unsent == 0`),
        // a 1-RTT BBR RecoveryState dip (`cwnd = 220 KiB`) must NOT pull down
        // `current` (`1 MiB`), preventing the app_limited downward ratchet.
        relay.acked = 2 * INITIAL_SEND_WINDOW;
        sample.cwnd = 220 * 1024;
        sample.retained = 400 * 1024;
        sample.unsent = 0;
        sample.sent += 60;
        sample.lost += 2;
        assert_eq!(relay.update(23_000_000, sample), None);
        assert_eq!(relay.current, INITIAL_SEND_WINDOW);
    }

    #[tokio::test]
    async fn overshot_startup_cwnd_brakes_to_two_mib_and_mixed_drain_bounds_stragglers() {
        // 1. When BBR Startup overshoots `cwnd` to 10 MiB and packetizes all
        // 4 MiB into a congested bottleneck (`unsent == 0`, `deeply_queued`),
        // `Credit` must brake back down to `2 * INITIAL_SEND_WINDOW` (2 MiB)
        // rather than pinning 3-4 MiB per path of standing bufferbloat.
        let mut bloated = Credit {
            current: MAX_SEND_WINDOW,
            max_cwnd: 10 * 1024 * 1024,
            ..Default::default()
        };
        let mut sample = CreditSample {
            cwnd: 10 * 1024 * 1024,
            rtt_us: 120_000,
            sent: 400,
            lost: 0,
            queued: true,
            deeply_queued: true,
            probing: false,
            storage_limited: false,
            ack_progress: true,
            retained: 3 * 1024 * 1024,
            unsent: 0,
            bulk_written: 8 * INITIAL_SEND_WINDOW,
            initial_window: INITIAL_SEND_WINDOW,
            faster_route: false,
        };
        bloated.acked = 8 * INITIAL_SEND_WINDOW;
        let mut now_us = 1_000_000;
        for _ in 0..6 {
            sample.sent += 300;
            now_us += BRAKE_COOLDOWN_MIN_US;
            bloated.update(now_us, sample);
            sample.retained = bloated.current;
        }
        assert_eq!(bloated.current, 2 * INITIAL_SEND_WINDOW);

        // Mild queueing or >=1% packet loss must not re-inflate above 2 MiB.
        sample.deeply_queued = false;
        sample.queued = true;
        sample.storage_limited = true;
        sample.sent += 200;
        now_us += BRAKE_COOLDOWN_MIN_US;
        assert_eq!(bloated.update(now_us, sample), None);
        assert_eq!(bloated.current, 2 * INITIAL_SEND_WINDOW);

        // 2. Multi-path `MixedWrites::drain` starts clean siblings at the Game rate,
        // records non-zero `expected_rtt`, and skips starting new 32 KiB records
        // on a heavily lossy slow straggler while a fast sibling is open.
        let pair0 = super::super::sender_ready_tests::Pair::connect().await;
        let pair1 = super::super::sender_ready_tests::Pair::connect().await;
        let mut fast = pair0.path();
        let mut slow = pair1.path();
        fast.id = 0;
        slow.id = 1;
        let (w0, mut r0) = mixed_channel();
        let (w1, mut r1) = mixed_channel();
        w0.written_bytes
            .store(COLD_BULK_MIN_BYTES, Ordering::Relaxed);
        w1.written_bytes
            .store(COLD_BULK_MIN_BYTES, Ordering::Relaxed);
        fast.native_return = Some(w0);
        slow.native_return = Some(w1);
        let fast_cid = fast.conn.stable_id();
        let slow_cid = slow.conn.stable_id();
        let paths = [fast, slow];

        let gauge = Arc::new(outbound::Gauge::default());
        let mut queue = outbound::Queue::default();
        for id in [1u64, 2] {
            let hold = gauge.hold(21, (id - 1) * PAYLOAD as u64, 1, PAYLOAD, false, false);
            queue
                .push(outbound::Pending {
                    game_datagram: false,
                    data: encoded(),
                    created: Instant::now(),
                    flow: Some(stream::data_flow(21)),
                    record_id: Some(id),
                    block: None,
                    small: false,
                    hold: Some(hold),
                })
                .ok()
                .unwrap();
        }
        let mut writes = MixedWrites::default();
        let mut slow_pace =
            PathPace::for_connection(slow_cid, &paths[1].conn, 100_000, 100_000_000, true);
        assert_eq!(slow_pace.credit.rate(), super::super::GAME_RATE_BPS);
        slow_pace.credit.set_rate(100_000, 3_000_000);
        slow_pace.loss_permille = 850;
        writes.path_pace[1] = Some(slow_pace);

        let mut fast_pace =
            PathPace::for_connection(fast_cid, &paths[0].conn, 100_000, 100_000_000, true);
        fast_pace.credit.set_rate(100_000, 80_000_000);
        writes.path_pace[0] = Some(fast_pace);

        let mut cursor = 0;
        let mut pacer = outbound::Pacer::for_sender(100_000_000, 32 * 1024)
            .with_packet_reserve(super::super::GAME_PACKET_RESERVE);
        let mut groups = std::array::from_fn(|_| {
            outbound::Pacer::for_sender(100_000_000, 32 * 1024)
                .with_packet_reserve(super::super::GAME_PACKET_RESERVE)
        });
        pacer.refill(150_000);
        for g in &mut groups {
            g.refill(150_000);
        }
        writes.drain(
            &mut queue,
            &paths,
            0,
            &mut cursor,
            &mut pacer,
            &mut groups,
            150_000,
            0,
            None,
        );
        assert!(r0.rx.try_recv().is_ok(), "fast sibling starts record 1");
        assert!(
            r1.rx.try_recv().is_err(),
            "heavily lossy straggler must not steal record 2 ahead of fast sibling"
        );
        assert_eq!(queue.len(), 1);
        let sent = gauge.take_sent();
        assert_eq!(sent.len(), 1);
        assert!(sent[0].expected_rtt > std::time::Duration::ZERO);
    }
}
