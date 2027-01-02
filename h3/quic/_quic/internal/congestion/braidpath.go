package congestion

import (
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
)

// Only a tight train of QUIC acknowledgments after admission can
// qualify the first bulk write. Neither a receipt nor a peer rate
// report proves delivery of an opening flight.
const (
	openingBytes     = 4 * protocol.MinInitialPacketSize
	fullOpeningBytes = openingBytes + protocol.MinInitialPacketSize/2
	// Match the application train ceiling in src/path/startup.rs.
	fastBytes       = 3_000_000
	fastDelivery    = fastBytes * bytesPerSecond
	mediumMinWindow = 256 << 10
	mediumPauseRTTs = 8
)

// Scale the transition to delivery pacing with the measured propagation
// time. Four application records per ACK delay match the shared path
// threshold in src/path.rs. A longer pipe still needs measured delivery
// before probing beyond one MiB.
func mediumOpening(base time.Duration) protocol.ByteCount {
	return min(1<<20, protocol.ByteCount((4*64<<10)*base/(8*time.Millisecond)))
}

type openingTrain struct {
	start        monotime.Time
	first, acked protocol.ByteCount
	span, excess time.Duration
	slowBatches  int
}

func (c *renoSender) observeOpening(now monotime.Time, bytes protocol.ByteCount, base time.Duration) {
	span := min(base/8, 12*time.Millisecond)
	if base <= 16*time.Millisecond || !c.inSlowStart() ||
		c.largestSentAtLastCutback != protocol.InvalidPacketNumber ||
		c.connStats.BraidPathSessions.Load() == 0 {
		c.opening = openingTrain{}
		return
	}
	// Delivery of a later control reply must not replace the train
	// between scheduling the stream and sending its first packet.
	if c.connStats.BraidPathBulkEnd.Load() != 0 {
		return
	}
	if c.opening.acked >= fullOpeningBytes {
		// Several small replies on a long path can outlast the
		// admission sample. A fresh, prompt ACK keeps a complete
		// sample live without adding bytes to it or reviving an
		// idle connection. Never refresh a stretched train.
		if base > 50*time.Millisecond && now.Sub(c.opening.start) <= 2*time.Second &&
			c.opening.span <= 1500*time.Microsecond && c.opening.excess <= min(base/12, 6*time.Millisecond) &&
			max(c.rttStats.LatestRTT(), c.rttStats.SmoothedRTT()) <= base+min(base/32, 3*time.Millisecond) {
			c.opening.start = now
		}
		return
	}
	if c.rttStats.LatestRTT() > base+span || c.rttStats.SmoothedRTT() > base+base/4 {
		c.opening = openingTrain{}
		return
	}
	// A small control ACK can precede the first data batch by
	// several milliseconds. Do not charge this gap to the train.
	if c.opening.acked < protocol.MinInitialPacketSize/2 || now.Sub(c.opening.start) > span {
		c.opening = openingTrain{start: now, first: bytes}
	}
	elapsed := now.Sub(c.opening.start)
	// The first ACK has no preceding delivery interval. A single
	// scheduling pause is not enough to infer slow serialization.
	if gap := elapsed - c.opening.span; gap > 0 && bytes >= protocol.MinInitialPacketSize &&
		bandwidthFromDelta(bytes, gap) <= bandwidthFromDelta(16<<10, 8*time.Millisecond) {
		c.opening.slowBatches++
	}
	c.opening.span = elapsed
	c.opening.excess = max(c.opening.excess, c.rttStats.LatestRTT()-base)
	c.opening.acked += bytes
}

// Consume the sample once, only when the application has scheduled a
// bulk stream. Keep the normal Reno window on an idle or cut path.
func (c *renoSender) startOpening(now monotime.Time) {
	if c.connStats.BraidPathSessions.Load() == 0 || now.Sub(c.opening.start) > 2*time.Second {
		c.opening = openingTrain{}
		return
	}
	end := c.connStats.BraidPathBulkEnd.Load()
	if end == 0 {
		return
	}
	train := c.opening
	c.opening = openingTrain{}
	if c.connStats.PacketsSent.Load() >= end || c.connStats.BytesSent.Load() >= 32<<10 ||
		!c.inSlowStart() || c.largestSentAtLastCutback != protocol.InvalidPacketNumber ||
		c.congestionWindow > initialCongestionWindow*c.maxDatagramSize {
		return
	}
	// Require a full delivery sample, with little spread or excess
	// delay on the selected path.
	base := c.rttStats.MinRTT()
	full := train.acked >= fullOpeningBytes
	if base <= 50*time.Millisecond {
		if mediumRTT(base) && full && train.span <= 700*time.Microsecond && train.excess <= base/10 {
			// Admission ACKs can all arrive at once even on a narrow
			// link. Require actual data in mediumBulk before granting
			// more than one slow-start doubling.
			c.congestionWindow *= 2
		}
		return
	}
	c.congestionWindow *= 2
	// A compressed ACK train cannot override the short records
	// selected by the gateway download clock. Start halfway between
	// one and two such records per ACK delay. A stretched train can
	// reduce this estimate, excluding its first ACK batch.
	later := train.acked - train.first
	stretched := full && later >= 3*protocol.MinInitialPacketSize &&
		train.span > 1500*time.Microsecond && train.excess >= train.span/2
	if c.bulkActive(now) && (c.connStats.BraidPathShortOpening.Load() ||
		(stretched && train.slowBatches >= 2)) {
		rate := bandwidthFromDelta(12<<10, 8*time.Millisecond)
		if stretched {
			rate = min(rate, bandwidthFromDelta(later, train.span))
		}
		c.bulk.limit = rate
		flight := protocol.ByteCount(rate / bytesPerSecond * bandwidth(base) / bandwidth(time.Second))
		c.congestionWindow = max(c.congestionWindow, min(128*c.maxDatagramSize, flight))
		return
	}
	if full && c.bulkActive(now) && train.span <= 1500*time.Microsecond &&
		train.excess <= min(base/12, 6*time.Millisecond) && c.rttStats.SmoothedRTT() <= base+base/8 {
		// Bound the probe by the receiver's opening grant and a
		// packet budget. Subsequent growth still needs ACKs.
		grant := protocol.ByteCount(base.Seconds() * 1.5 * fastBytes)
		c.congestionWindow = max(c.congestionWindow, min(256*c.maxDatagramSize, grant))
	}
}

// Slow start can fill a short path before HyStart has a whole round
// of samples. Grow linearly while queued there. On a long clean path, probe
// only a busy initial flight before the first cut.
func (c *renoSender) startupIncrement(flight protocol.ByteCount) protocol.ByteCount {
	mtu := c.maxDatagramSize
	if flight < 8*mtu {
		return mtu
	}
	if c.connStats.BraidPathSessions.Load() == 0 {
		// Avoid a final doubling on a busy shared site. Leave small
		// responses and the first flights of a large transfer alone.
		if flight >= 128*mtu && c.siteTransfer(monotime.Now()) {
			if flight >= 256*mtu {
				return mtu / 4
			}
			if min(c.rttStats.LatestRTT(), c.rttStats.SmoothedRTT()) > c.rttStats.MinRTT()*5/4 {
				return mtu / 2
			}
		}
		return mtu
	}
	base := c.rttStats.MinRTT()
	delay := max(c.rttStats.LatestRTT(), c.rttStats.SmoothedRTT()) - base
	// A long opening flight can fill a slow link before HyStart exits.
	queuedOpening := base > 50*time.Millisecond && c.congestionWindow >= 64*mtu &&
		delay > min(base/12, 8*time.Millisecond) &&
		(c.connStats.PacketsSent.Load() < c.connStats.BraidPathBulkEnd.Load() ||
			(c.congestionWindow >= 96*mtu && c.bulkActive(monotime.Now())))
	// A delivery limit can keep the queue low even while slow start
	// doubles the window. Pause that growth once the current window
	// can already sustain the requested rate.
	paceWithSlack := c.bulk.limit
	clearLong := base > 50*time.Millisecond && c.bulk.limit > fastDelivery &&
		c.bulk.saturated == 0 && delay <= min(base/64, time.Millisecond)
	if (clearLong || (mediumRTT(base) && delay < base/4)) && c.largestSentAtLastCutback == protocol.InvalidPacketNumber {
		// A busy sender still needs credit for the ACKs that arrive
		// together after one delayed renewal. Only expand the window,
		// never the pacing rate.
		paceWithSlack += paceWithSlack / 8
	}
	metered := paceWithSlack != 0 && c.bulkActive(monotime.Now()) && c.bandwidthEstimate() >= paceWithSlack
	// A verified upload can hold an entire download ACK batch.
	// Refill only a fresh, loss-free flight. If the delivery pacer
	// is running, stop adding credit when the window can sustain it.
	if queuedOpening && !metered && c.reverseRefill(base, delay) {
		return mtu / 16
	}
	// A growing queue can already hold a full batch of return ACKs
	// before HyStart sees a complete round on a short path.
	shortQueue := base > 0 && base <= 16*time.Millisecond &&
		delay > max(500*time.Microsecond, min(base/4, 2*time.Millisecond))
	if queuedOpening || metered || shortQueue {
		// Returning data can delay the ACKs for an entire flight.
		// Keep probing by about one packet per window.
		return max(1, mtu*mtu/c.congestionWindow)
	}
	// A full slow-start doubling at this size can fill a shallow
	// queue before the next group of ACKs reaches the sender.
	if base > 3*time.Millisecond && base <= 16*time.Millisecond && c.congestionWindow >= 96*mtu {
		now := monotime.Now()
		sharing := now < monotime.Time(c.connStats.BraidPathSiteEnd.Load())
		if c.bulkActive(now) && (c.congestionWindow >= 256*mtu || sharing) {
			// Leave the first shallow queue to the competing website.
			// Keep probing when both ACK clocks are still prompt.
			if sharing && delay > min(base/16, 500*time.Microsecond) {
				return max(1, mtu*mtu/c.congestionWindow)
			}
			return mtu / 4
		}
	}
	if mediumRTT(base) {
		return c.mediumIncrement(flight, base, delay)
	}
	// Keep the first clean flight bounded until the delivery pacer
	// has enough data to distinguish a pause from congestion.
	busy := base > 50*time.Millisecond && c.bulkActive(monotime.Now())
	limit := 384 * mtu
	if busy {
		established := c.connStats.BytesSent.Load() >= 512<<10
		if delay <= min(base/48, 2*time.Millisecond) {
			limit = c.openingWindow()
		}
		if c.congestionWindow >= limit {
			switch {
			case delay > min(base/20, 4*time.Millisecond):
				// Before a full delivery sample, a concurrent upload
				// can delay a whole flight of download ACKs. Reserve
				// a small refill only on a clean, backlogged opening.
				if established && c.bulk.limit == 0 && c.congestionWindow < 1<<20 &&
					c.largestSentAtLastCutback == protocol.InvalidPacketNumber &&
					flight >= c.congestionWindow*3/4 && c.connStats.BytesReceived.Load() >= 64<<10 &&
					delay <= c.returnDelay()+2*time.Millisecond && delay < base/10 {
					return mtu / 4
				}
				return max(1, mtu*mtu/c.congestionWindow)
			case !established && c.congestionWindow < 2<<20:
				return mtu / 8
			case c.congestionWindow >= 1<<20 && c.largestSentAtLastCutback == protocol.InvalidPacketNumber && c.bulk.limit == 0:
				// The next ACK still describes the previous paced flight.
				// Keep one renewal within the normal 25 percent pace gain.
				if delay >= min(base/48, 2*time.Millisecond) {
					return max(1, mtu*mtu/c.congestionWindow)
				}
				return mtu / 4
			case c.congestionWindow < 2<<20 && delay >= base/32:
				return mtu / 4
			default:
				return mtu / 2
			}
		}
	}
	if base <= 50*time.Millisecond || delay > min(base/32, 3*time.Millisecond) ||
		c.congestionWindow >= limit ||
		c.largestSentAtLastCutback != protocol.InvalidPacketNumber ||
		c.connStats.PacketsSent.Load() >= c.connStats.BraidPathBulkEnd.Load() {
		return mtu
	}
	// At least 24 full packets have gone out without a cut. Probe
	// up to four times that flight once, then grow per ACK again.
	if c.congestionWindow < 96*mtu && flight >= 24*mtu && delay <= 2*time.Millisecond {
		return max(mtu, 96*mtu-c.congestionWindow)
	}
	return max(mtu, min(4*mtu, limit-c.congestionWindow))
}

// Refill on a busy reverse link only while the forward queue is small.
func (c *renoSender) reverseRefill(base, delay time.Duration) bool {
	return base > 50*time.Millisecond && c.bulk.reverse > 0 &&
		c.largestSentAtLastCutback == protocol.InvalidPacketNumber && c.congestionWindow < 2<<20 &&
		delay < base/6 && delay <= c.bulk.reverse+min(base/16, 4*time.Millisecond) &&
		c.bulkActive(monotime.Now())
}

// A receiver timestamp can explain delayed ACKs. It cannot change
// the RTT recorded by QUIC or grant transport credit.
func (c *renoSender) returnDelay() time.Duration {
	return time.Duration(min(c.connStats.BraidPathReturnUS.Load(), 10_000)) * time.Microsecond
}

func mediumRTT(base time.Duration) bool {
	return base > 16*time.Millisecond && base <= 50*time.Millisecond
}

// Both sessions can be sending their first records at once. Limit a
// clean opening probe to 96 packets, then taper growth as delay rises.
func (c *renoSender) mediumIncrement(flight protocol.ByteCount, base, delay time.Duration) protocol.ByteCount {
	mtu := c.maxDatagramSize
	// An upload can delay all ACKs for a window. Count a deep queue
	// in full even when recent receipts also arrived late.
	if delay < base/3 {
		delay -= min(delay, c.bulk.reverse)
	}
	active := c.bulkActive(monotime.Now())
	opening := c.connStats.PacketsSent.Load() < c.connStats.BraidPathBulkEnd.Load()
	// The first range may have finished while its ACKs still reflect a
	// full queue. Keep the opening growth bound on a slow, active path
	// until fresh delivery or a prompt ACK shows room for the next range.
	if (opening || (active && c.bulk.saturated <= fastDelivery)) &&
		c.congestionWindow >= 24*mtu && c.rttStats.LatestRTT() > base+base/10 {
		return max(1, mtu*mtu/c.congestionWindow)
	}
	if opening {
		// While sampling a bulk transfer, let mediumBulk meter the
		// first flight. One prompt ACK cannot prove spare capacity.
		if c.largestSentAtLastCutback == protocol.InvalidPacketNumber &&
			(c.bulk.saturated > fastDelivery || c.bulk.saturated == 0 && !active) &&
			flight >= 16*mtu && c.congestionWindow < 256*mtu &&
			delay <= min(base/8, 5*time.Millisecond) &&
			c.rttStats.LatestRTT() <= base+min(base/24, 2*time.Millisecond) {
			if flight >= 24*mtu && c.congestionWindow < 64*mtu {
				target := 64 * mtu
				if active {
					target = 96 * mtu
				}
				return max(mtu, target-c.congestionWindow)
			}
			return 2 * mtu
		}
	}
	// Once we have measured a busy half-round, let a drained
	// opening refill even if its first records are already complete.
	if active && c.bulk.saturated > fastDelivery &&
		c.congestionWindow < mediumOpening(base) && c.largestSentAtLastCutback == protocol.InvalidPacketNumber &&
		c.rttStats.LatestRTT() <= base+min(base/8, 3*time.Millisecond)+c.bulk.reverse && delay <= base/3 {
		// One prompt full batch can precede a much larger read. Grow
		// within the initial budget while both RTT samples stay low.
		if flight >= 32*mtu && c.congestionWindow < mediumOpening(base)*3/4 &&
			c.rttStats.LatestRTT() < base+base/32 && delay < base/16 {
			return 4 * mtu
		}
		return 2 * mtu
	}
	if c.congestionWindow < 128*mtu || !active {
		return mtu
	}
	if delay > base/14 {
		if min(c.rttStats.LatestRTT(), c.rttStats.SmoothedRTT()) > base+base/8 {
			return max(1, mtu*mtu/c.congestionWindow)
		}
		return mtu / 4
	}
	if c.congestionWindow >= mediumOpening(base) {
		return mtu / 4
	}
	return mtu
}

// Only stretch a clean first flight if most acknowledged bytes saw
// little queuing. Bound the extra credit by a record and a quarter
// per ACK delay so a shorter round doesn't raise the initial rate.
func (c *renoSender) openingWindow() protocol.ByteCount {
	b := &c.bulk
	limit := 512 * c.maxDatagramSize
	if b.prompt*3 >= b.bytes*2 {
		return max(limit, c.measuredOpening())
	}
	return limit
}

func (c *renoSender) measuredOpening() protocol.ByteCount {
	b := &c.bulk
	if !b.epoch.IsZero() || b.limit != 0 || b.bytes < 64<<10 ||
		c.largestSentAtLastCutback != protocol.InvalidPacketNumber || c.rttStats.MinRTT() <= 50*time.Millisecond {
		return 0
	}
	flight := protocol.ByteCount((80 << 10) * (c.rttStats.MinRTT() / time.Microsecond) / 8000)
	return min(768*c.maxDatagramSize, flight)
}

func mediumProbe(base time.Duration, service bandwidth, sharing bool) bandwidth {
	// Start below the opening budget. If the sender itself is the
	// bottleneck, each busy half round can earn one eighth more.
	opening := bandwidthFromDelta(mediumOpening(base)*3/4, base)
	// Leave half the unmeasured opening to a concurrent website.
	// A sustained delivery sample can still earn the full rate.
	if sharing {
		opening /= 2
	}
	return max(service*9/8, opening)
}

// Don't apply Reno's full pacing gain to a stretched flight. A
// shorter pipe has no extra opening credit, so retain half the gain
// to refill it while the first full delivery sample is pending.
func (c *renoSender) openingPace() bandwidth {
	// A few short responses can leave a full window with no current
	// delivery sample. Don't spend it in half a round on the next
	// transfer. Stop on a measured pace or a congestion cut.
	if base := c.rttStats.MinRTT(); mediumRTT(base) &&
		c.congestionWindow >= mediumMinWindow && c.largestSentAtLastCutback == protocol.InvalidPacketNumber {
		return min(c.bandwidthEstimate()*5/4, mediumProbe(base, c.bulk.saturated, c.siteTransfer(monotime.Now())))
	}
	if c.congestionWindow < 512*c.maxDatagramSize || !c.inSlowStart() {
		return 0
	}
	flight := c.measuredOpening()
	if flight == 0 {
		return 0
	}
	if flight <= 512*c.maxDatagramSize {
		return c.bandwidthEstimate() * 9 / 8
	}
	return c.bandwidthEstimate()
}

// A returning upload can end slow start before a long download
// sustains the pace earned by fresh delivery. Stop at that pace,
// or as soon as either RTT sample shows a queue.
func (c *renoSender) pacedRefill(base time.Duration) bool {
	if c.congestionWindow <= 2<<20 || base <= 50*time.Millisecond || !c.hybridSlowStart.hystartFound ||
		c.largestSentAtLastCutback != protocol.InvalidPacketNumber || c.bulk.saturated != 0 ||
		c.bulk.limit <= c.bandwidthEstimate() || !c.clearLongFlight(base) {
		return false
	}
	now := monotime.Now()
	return !c.bulk.start.IsZero() && now.Sub(c.bulk.start) <= base && c.bulkActive(now)
}

// Count batches that are still busy when a window jump or cut
// would otherwise make a continuously sending stream appear idle.
func (c *renoSender) batchLimited(available protocol.ByteCount) bool {
	if c.inSlowStart() {
		// During a clean opening the tail of a short response can
		// acknowledge a full batch after the window has already grown
		// past twice the remaining flight.
		base := c.rttStats.MinRTT()
		busy := base > 50*time.Millisecond &&
			c.connStats.PacketsSent.Load() < c.connStats.BraidPathBulkEnd.Load()
		slack := min(base/32, 3*time.Millisecond)
		if mediumRTT(base) && c.bulkActive(monotime.Now()) {
			// Small HTTP range requests can end just as the first
			// burst expires. Count the portion still in flight while
			// the path is clear, up to the first full renewal.
			busy = c.connStats.BytesSent.Load() < 1<<20 &&
				c.bulk.saturated > fastDelivery
			slack = min(base/12, 2*time.Millisecond)
		}
		return busy && c.congestionWindow >= 96*c.maxDatagramSize &&
			c.congestionWindow < c.openingWindow() &&
			c.congestionWindow-available >= 24*c.maxDatagramSize &&
			c.connStats.BraidPathSessions.Load() > 0 &&
			c.largestSentAtLastCutback == protocol.InvalidPacketNumber &&
			max(c.rttStats.LatestRTT(), c.rttStats.SmoothedRTT()) <= base+slack
	}
	if available <= c.congestionWindow/3 && (c.bulkRefill() || c.clearRefill(c.rttStats.MinRTT())) {
		return true
	}
	if available > min(c.congestionWindow/8, 128<<10) {
		return false
	}
	base := c.rttStats.MinRTT()
	if base > 16*time.Millisecond {
		if c.pacedRefill(base) {
			return true
		}
		return c.connStats.BraidPathSessions.Load() > 0 && c.congestionWindow >= 64*c.maxDatagramSize &&
			c.refilling(base, max(c.rttStats.LatestRTT(), c.rttStats.SmoothedRTT())-base)
	}
	return base > 3*time.Millisecond && c.congestionWindow >= 64*c.maxDatagramSize &&
		available <= min(c.congestionWindow/16, protocol.MaxLargePacketBufferSize) &&
		c.acksPerIncrement() < uint64(c.congestionWindow/c.maxDatagramSize)
}

// A longer route can trip HyStart before the first busy flight fits.
// Grant additional headroom only after two rolling RTT lows agree. Keep
// the original Reno measurements after a cutback or with variable delay.
func (c *renoSender) routeFloor(base time.Duration) time.Duration {
	if c.bulk.previousLow <= base || !c.hybridSlowStart.hystartFound ||
		c.largestSentAtLastCutback != protocol.InvalidPacketNumber ||
		c.rttStats.MeanDeviation() > min(base/20, 4*time.Millisecond) {
		return base
	}
	return max(base, min(c.bulk.previousLow, c.bulk.low, 2*base)-2*time.Millisecond)
}

func (c *renoSender) bulkDelay(base time.Duration) time.Duration {
	floor := base
	if base > 50*time.Millisecond && c.bulk.previousLow > base && c.bulkActive(monotime.Now()) {
		floor = c.routeFloor(base)
	}
	return max(c.rttStats.LatestRTT(), c.rttStats.SmoothedRTT()) - floor
}

// A delayed opening flight can end slow start before one bulk batch
// fills the path. After HyStart or a loss, count a partial batch as busy
// while the RTT is stable. Reno still ignores ACKs in the recovery flight.
func (c *renoSender) bulkRefill() bool {
	if (!c.undoState.IsActive() && !c.hybridSlowStart.hystartFound) || c.congestionWindow < 12*c.maxDatagramSize ||
		c.congestionWindow > 2<<20 || c.connStats.BraidPathSessions.Load() == 0 {
		return false
	}
	base := c.rttStats.MinRTT()
	if base <= 50*time.Millisecond || c.rttStats.MeanDeviation() > min(base/20, 4*time.Millisecond) {
		return false
	}
	delay := c.bulkDelay(base)
	// A long download can still be refilling at 1 MiB. Keep the batch
	// allowance for one more doubling only while bulk writes continue
	// and the RTT stays below the delivery pacer's queue threshold.
	if c.congestionWindow > 1<<20 {
		return delay <= min(base/12, 7*time.Millisecond) && c.bulkActive(monotime.Now())
	}
	return delay <= min(base/6, 14*time.Millisecond) &&
		(c.connStats.PacketsSent.Load() < c.connStats.BraidPathBulkEnd.Load() || c.bulkActive(monotime.Now()))
}

func (c *renoSender) refilling(base, delay time.Duration) bool {
	return c.undoState.IsActive() && c.congestionWindow < c.undoState.congestionWindow &&
		delay <= min(base/20, 3*time.Millisecond)
}

// A recent cut can leave a long, busy transfer below one flight.
// Above 1 MiB, require both clocks to stay close to the minimum.
func (c *renoSender) clearLongFlight(base time.Duration) bool {
	return base > 50*time.Millisecond &&
		max(c.rttStats.SmoothedRTT(), c.rttStats.LatestRTT())-base <= min(base/32, 2*time.Millisecond)
}

// Only an admitted, busy transfer may use the recent-loss clock.
// The first loss always gets the Reno cut.
func (c *renoSender) recoveryFlight(base time.Duration, now monotime.Time) bool {
	return now < c.lossEnd && base > 3*time.Millisecond &&
		c.undoState.IsActive() && c.undoState.numCongestionEvents <= 3 &&
		c.congestionWindow >= 12*c.maxDatagramSize &&
		(c.congestionWindow <= 1<<20 || (c.congestionWindow <= 2<<20 && c.clearLongFlight(base))) &&
		c.bulkActive(now)
}

func (c *renoSender) recoveryDelay(base time.Duration) time.Duration {
	return 4*time.Millisecond + min(base/8, c.returnDelay(), 5*time.Millisecond)
}

// The ACK clock, not the receiver timestamp, earns each extra packet.
// Reno holds growth during recovery. On short routes a single round
// can overfill a shallow queue, so end the bonus at the pre-cut window.
func (c *renoSender) clearRefill(base time.Duration) bool {
	// Longer paths use the separate bulk refill check.
	return c.lossEnd != 0 && base <= 50*time.Millisecond && c.congestionWindow < 1<<20 &&
		(base > 16*time.Millisecond || c.congestionWindow < c.undoState.congestionWindow) &&
		c.recoveryFlight(base, monotime.Now()) &&
		max(c.rttStats.LatestRTT(), c.rttStats.SmoothedRTT())-base <= min(base/4, c.recoveryDelay(base))
}

// In congestion avoidance, a single delayed ACK or a standing
// queue stops accelerated growth. Recovery still holds the window.
func (c *renoSender) acksPerIncrement() uint64 {
	packets := uint64(c.congestionWindow / c.maxDatagramSize)
	if packets < 6 || c.connStats.BraidPathSessions.Load() == 0 {
		return packets
	}
	base := c.rttStats.MinRTT()
	if base <= 0 {
		return packets
	}
	delay := max(c.rttStats.LatestRTT(), c.rttStats.SmoothedRTT()) - base
	// Recover only a recently lost, small ordered flight. Require
	// actual ACKs, the end of recovery and a shallow queue. Neither
	// a new application write nor an ECN mark authorizes a refill.
	now := monotime.Now()
	if packets < 32 && mediumRTT(base) && now < c.lossEnd &&
		now < monotime.Time(c.connStats.BraidPathOrderedEnd.Load()) && !c.inRecovery() &&
		c.undoState.IsActive() && c.undoState.numCongestionEvents <= 3 &&
		c.congestionWindow < c.undoState.congestionWindow &&
		delay <= min(base/6, 5*time.Millisecond) {
		return 3
	}
	if packets < 12 {
		return packets
	}
	// A busy upload can delay return ACKs. Discount at most a quarter
	// of the minimum RTT, only away from an ongoing website transfer.
	if base > 8*time.Millisecond && base <= 16*time.Millisecond &&
		now >= monotime.Time(c.connStats.BraidPathSiteEnd.Load()) {
		delay -= c.shortReturnDelay(base)
		// Restore a small window quickly after the competing transfer
		// leaves. A loss or an ECN cut still uses normal recovery.
		if delay < min(base/8, 1500*time.Microsecond) && c.bulkActive(now) &&
			c.largestSentAtLastCutback == protocol.InvalidPacketNumber &&
			c.congestionWindow <= 384<<10 && packets >= 32 {
			return 2
		}
	}
	// While a website is also backlogged, give its Reno window room
	// to recover. A full tunnel flight with rising delay probes at the
	// ordinary rate instead of reclaiming a recent cut in one round.
	if delay > min(base/8, time.Millisecond) && c.siteTransfer(now) {
		return packets
	}
	// A large propagation step can end slow start before the opening
	// transfer gets under way. Refill at most one packet per ACK, and
	// only while both the latest and smoothed RTT stay near the new low.
	if base > 50*time.Millisecond && c.congestionWindow <= 1<<20 &&
		c.bulk.previousLow > base+base/4 && c.bulkActive(monotime.Now()) {
		if floor := c.routeFloor(base); floor > base+base/4 && delay <= floor-base+3*time.Millisecond {
			return 1
		}
	}
	// A reverse queue can persist after leaving slow start. Allow
	// the same small refill under an existing, measured pacing limit.
	if c.bulk.limit > c.bandwidthEstimate() && c.reverseRefill(base, delay) {
		return 16
	}
	// Until the first bulk burst ends, grow conservatively even if
	// HyStart has already exited. A full queue gets ordinary Reno.
	if packets >= 64 && base > 50*time.Millisecond && c.hybridSlowStart.hystartFound &&
		c.connStats.PacketsSent.Load() < c.connStats.BraidPathBulkEnd.Load() {
		if delay > min(base/24, 4*time.Millisecond) {
			return packets
		}
		return 6
	}
	// Allow a small, loss-free window to grow again when the first
	// busy flight tripped HyStart but subsequent ACKs have settled.
	if base > 50*time.Millisecond && c.hybridSlowStart.hystartFound &&
		c.largestSentAtLastCutback == protocol.InvalidPacketNumber &&
		c.slowStartThreshold <= 128*c.maxDatagramSize &&
		delay <= min(base/4, 24*time.Millisecond) &&
		c.rttStats.MeanDeviation() < max(time.Millisecond, min(base/64, 2*time.Millisecond)) {
		// Once the connection has delivered beyond the early-exit
		// range, allow the same bounded growth as a low-delay refill.
		if packets > 128 {
			return max(2, (packets+255)/256)
		}
		return 3
	}
	if c.bulkRefill() {
		// Refill at most one packet per ACK after recovery, only on
		// the same quiet flight that qualifies for sparse-loss cuts.
		if c.clearLongFlight(base) && c.recoveryFlight(base, monotime.Now()) {
			return 1
		}
		return max(2, (packets+255)/256)
	}
	if c.clearRefill(base) {
		return 1
	}
	// Loss during an upload can leave the reverse sender with only
	// a few packets. After recovery, let busy small flights probe
	// without the batch headroom available to larger windows.
	if mediumRTT(base) && c.bulkActive(monotime.Now()) &&
		c.largestSentAtLastCutback != protocol.InvalidPacketNumber &&
		c.congestionWindow <= 256*c.maxDatagramSize && c.undoState.numCongestionEvents <= 1 &&
		c.rttStats.MeanDeviation() < base/10 && delay < base/4 {
		reverse := min(c.returnDelay(), 6*time.Millisecond)
		if delay <= min(base/10, 4*time.Millisecond)+min(base/8, reverse) {
			return 3
		}
	}
	if packets < 64 {
		if !c.undoState.IsActive() || base <= 3*time.Millisecond {
			return packets
		}
		budget := base / 4
		if base > 16*time.Millisecond {
			budget = base / 32
		}
		if delay <= min(budget, 2*time.Millisecond) {
			return 6
		}
		return packets
	}
	if base <= 3*time.Millisecond {
		// A short burst can already occupy most of this flight.
		if delay > base/8 {
			return packets
		}
		return max(32, (packets+7)/8)
	}
	if base > 16*time.Millisecond {
		// When delivery speed increases, small additive steps can
		// take many seconds to refill a long path. Probe only very
		// close to its floor. The receiver still limits every write.
		delay = c.bulkDelay(base)
		// A concurrent upload can trigger HyStart with an empty downlink.
		// Only discount the recent return delay on a busy, uncut flight.
		if base <= 50*time.Millisecond && c.largestSentAtLastCutback == protocol.InvalidPacketNumber &&
			c.hybridSlowStart.hystartFound && c.bulkActive(monotime.Now()) &&
			delay < base/3 && c.bulk.saturated > fastDelivery {
			reverse := c.returnDelay()
			if delay <= min(reverse, base/4)+min(base/10, 3*time.Millisecond) {
				return max(1, (packets+255)/256)
			}
		}
		if delay > min(base/12, 5*time.Millisecond) {
			return packets
		}
		if c.pacedRefill(base) {
			return max(3, (packets+511)/512)
		}
		// After recovery, refill up to the pre-cut window while both
		// RTT samples show even less queueing than a normal probe.
		if c.refilling(base, delay) {
			return max(2, (packets+255)/256)
		}
		return max(3, (packets+127)/128)
	}
	// A full return flight can delay ACKs even after a loss has
	// drained the send queue. Limit the increase to one packet per
	// four acknowledgments and at most 128 packets per window.
	if delay > min(base/3, 3500*time.Microsecond) {
		return packets
	}
	return max(4, (packets+127)/128)
}

type bulkDelivery struct {
	returnBusy       bool
	start            monotime.Time
	bytes            protocol.ByteCount
	received         uint64
	sent             uint64
	resumeUntil      monotime.Time
	limit            bandwidth
	epoch            monotime.Time
	low, previousLow time.Duration
	initialWindow    protocol.ByteCount
	saturated        bandwidth
	busyRate         bandwidth // medium-path delivery under a standing queue
	sharedQueue      bool      // last busy sample overlapped a website response
	sitePace         bandwidth // temporarily space a leading website's packets
	prompt           protocol.ByteCount
	reverse          time.Duration // measured upload delay in the last sample
}

// A short bulk transfer can spend two timer ticks of credit in one
// burst. Limit its remaining credit to one tick, keeping a small batch
// at low rates. Never add tokens or slow down an unrelated connection.
func (c *renoSender) boundBurst(now monotime.Time, bytes protocol.ByteCount, rate bandwidth) {
	if base := c.rttStats.MinRTT(); base <= 3*time.Millisecond || base > 16*time.Millisecond || (!c.bulkActive(now) && !c.siteTransfer(now)) {
		return
	}
	budget := max(c.pacer.timeScaledBandwidth(minPacingDelay, rate), 6*c.maxDatagramSize)
	c.pacer.budgetAtLastSent = min(c.pacer.budgetAtLastSent, max(0, budget-bytes))
}

func (c *renoSender) bulkActive(now monotime.Time) bool {
	if c.connStats.BraidPathSessions.Load() == 0 {
		return false
	}
	if now < monotime.Time(c.connStats.BraidPathPaceEnd.Load()) {
		return true
	}
	// While writers are blocked behind a slower link, the time since
	// the last record started says little about current delivery.
	if c.connStats.BraidPathBulkWrites.Load() == 0 || c.bulk.start.IsZero() {
		return false
	}
	base := c.rttStats.MinRTT()
	return mediumRTT(base) && now.Sub(c.bulk.start) <= 2*base
}

// Once a large burst is in flight, keep slow start's window growth
// but use the ordinary 1.25x pace to leave room for reverse ACKs.
func (c *renoSender) largeBulkFlight() bool {
	base := c.rttStats.MinRTT()
	now := monotime.Now()
	if base <= 3*time.Millisecond {
		return false
	}
	if !c.bulkActive(now) {
		return c.siteTransfer(now)
	}
	if base <= 16*time.Millisecond {
		return c.congestionWindow >= 128*c.maxDatagramSize ||
			(c.congestionWindow >= 32*c.maxDatagramSize && min(c.rttStats.LatestRTT(), c.rttStats.SmoothedRTT()) > base+min(base/8, time.Millisecond))
	}
	if c.congestionWindow >= 512<<10 {
		return true
	}
	if mediumRTT(base) {
		return c.congestionWindow >= 128*c.maxDatagramSize &&
			min(c.rttStats.LatestRTT(), c.rttStats.SmoothedRTT()) > base+min(base/20, 2*time.Millisecond)
	}
	sent := c.connStats.BytesSent.Load()
	if sent >= 128<<10 && c.congestionWindow >= 96*c.maxDatagramSize &&
		min(c.rttStats.LatestRTT(), c.rttStats.SmoothedRTT()) > base+min(base/48, 2*time.Millisecond) {
		// A queued, tightly paced first flight can overrun a narrow
		// link before the next ACK batch. Keep normal window growth.
		return true
	}
	return c.congestionWindow >= 256*c.maxDatagramSize && sent >= 256<<10
}

// A pause between range requests can leave just a few ACKs or upload
// receipts. Keep a recent pace while waiting for a new delivery sample.
func (c *renoSender) holdMediumPace(now monotime.Time, base, span time.Duration, sent, acked protocol.ByteCount, inbound uint64) bool {
	if c.congestionWindow < mediumMinWindow {
		return false
	}
	b := &c.bulk
	if c.largestSentAtLastCutback != protocol.InvalidPacketNumber {
		// Wait for ACK progress past two windows after a loss. ECN
		// clears the marker and a persistent queue prevents a hold.
		progress := c.largestAckedPacketNumber - c.largestSentAtLastCutback
		if c.lossEnd == 0 || b.limit <= fastDelivery ||
			max(c.rttStats.SmoothedRTT(), c.rttStats.LatestRTT()) >= base+base/4 {
			return false
		}
		if progress < protocol.PacketNumber(2*c.congestionWindow/c.maxDatagramSize) {
			// After recovery, a silent tail can erase a measured cap
			// just before a large window reopens. Retain only a brake:
			// no live writer, no pending ACK batch and no rate increase.
			if c.inRecovery() || now >= c.lossEnd || b.limit >= c.bandwidthEstimate() ||
				c.connStats.BraidPathBulkWrites.Load() != 0 ||
				max(sent, acked) >= 10*c.maxDatagramSize {
				return false
			}
			if b.resumeUntil == 0 && b.saturated > fastDelivery {
				b.limit = min(b.limit, b.saturated)
				b.saturated = 0
				b.resumeUntil = now.Add(mediumPauseRTTs * base)
			}
			return now < b.resumeUntil
		}
	}
	if c.connStats.BraidPathBulkWrites.Load() == 0 {
		// ACKs from the previous burst may still look fast when the
		// sender is already waiting for another range.
		quiet := b.sent >= mediumMinWindow && b.limit > fastDelivery && bandwidthFromDelta(sent, span) < b.limit/2
		// A range request can end with only a few response bytes and
		// no upload. Preserve its measured pace for a bounded restart.
		// A later trickle of ACKs must not keep extending the pause.
		idle := quiet && b.resumeUntil == 0 && sent < 10*c.maxDatagramSize &&
			(span >= base || acked < 10*c.maxDatagramSize) &&
			max(c.rttStats.SmoothedRTT(), c.rttStats.LatestRTT()) < base+base/4
		if idle || (inbound >= 16<<10 && (quiet || acked < max(10*c.maxDatagramSize, c.congestionWindow/12))) {
			b.resumeUntil = now.Add(mediumPauseRTTs * base)
			b.saturated = 0
			return true
		}
	}
	if now >= b.resumeUntil || c.rttStats.SmoothedRTT() >= base+base/3 || c.rttStats.LatestRTT() >= base+base/2 {
		return false
	}
	// Give old ACKs one RTT to drain. Seed the next round with the
	// first substantial delivery sample from the resumed transfer.
	if b.resumeUntil.Sub(now) <= (mediumPauseRTTs-1)*base && acked >= 10*c.maxDatagramSize {
		if rate := bandwidthFromDelta(acked, span); rate >= b.limit*3/4 {
			b.saturated = rate
			b.previousLow = b.low
			b.resumeUntil = 0
		}
	}
	return true
}

// On medium paths, a doubling can fill the bottleneck before
// the next feedback round. Follow actual delivery while both the
// latest and smoothed RTTs show queueing.
func (c *renoSender) mediumBulk(now monotime.Time, base time.Duration, bytes protocol.ByteCount) {
	b := &c.bulk
	span := now.Sub(b.start)
	if b.start.IsZero() || span > 2*base || !b.epoch.IsZero() {
		next := bulkDelivery{start: now, received: c.connStats.BytesReceived.Load(), sent: c.connStats.BytesSent.Load()}
		// Keep only the rate bound across a brief pause. Stale ACKs
		// and elapsed idle time must not enter the next sample.
		if now < b.resumeUntil && b.limit > fastDelivery && b.epoch.IsZero() && !c.inRecovery() {
			next.limit, next.resumeUntil = b.limit, b.resumeUntil
		}
		*b = next
		return
	}
	// A single delayed ACK may include both a scheduler pause and
	// a full upload burst. Measure standing delay over the interval.
	latest := min(c.rttStats.LatestRTT(), c.rttStats.SmoothedRTT())
	if b.bytes == 0 || latest < b.low {
		b.low = latest
	}
	b.bytes += bytes
	if span < base/2 {
		// Only prompt data ACKs can qualify the first bulk write
		// for a larger probe, even after a tight admission train.
		grant := mediumOpening(base) / 4
		if c.congestionWindow < grant &&
			b.limit == 0 && b.saturated == 0 &&
			c.largestSentAtLastCutback == protocol.InvalidPacketNumber && c.inSlowStart() &&
			c.connStats.BytesSent.Load() < 128<<10 && !c.connStats.BraidPathShortOpening.Load() {
			// Admission ACK delay can persist in the smoothed sample
			// after fresh data has reached the propagation floor.
			// Tolerate at most one ACK interval in that history.
			if c.rttStats.LatestRTT() > base+base/24 ||
				c.rttStats.SmoothedRTT() >= base+min(base/4, 8*time.Millisecond) {
				b.prompt = 0
				return
			}
			b.prompt += bytes
			if b.prompt < 8*c.maxDatagramSize {
				return
			}
			// ACK compression cannot shorten the sample below one tick.
			elapsed := max(span, protocol.TimerGranularity)
			flight := b.prompt * protocol.ByteCount(base) / protocol.ByteCount(elapsed)
			// A sender still paced by its initial window can only
			// demonstrate its own rate. Allow one slow-start doubling.
			c.congestionWindow = max(c.congestionWindow, min(flight*2, grant))
		}
		return
	}
	b.prompt = 0
	acked := b.bytes
	incoming := c.connStats.BytesReceived.Load()
	inbound := incoming - b.received
	b.received = incoming
	// On a narrow uplink two busy half rounds can each deliver
	// less than one 16 KiB batch. Require a full round of data,
	// well above the volume of ACKs alone.
	previousBusy := b.returnBusy
	b.returnBusy = inbound >= max(8<<10, uint64(acked)/8) && acked >= 10*c.maxDatagramSize && span <= base
	outgoing := c.connStats.BytesSent.Load()
	sent := protocol.ByteCount(outgoing - b.sent)
	b.sent = outgoing
	b.reverse = 0
	b.bytes, b.start = 0, now
	if c.holdMediumPace(now, base, span, sent, acked, inbound) {
		return
	}
	b.resumeUntil = 0
	if acked < 10*c.maxDatagramSize {
		b.limit, b.saturated, b.busyRate = 0, 0, 0
		return
	}
	delivery := bandwidthFromDelta(acked, span)
	// Use the faster of two adjacent half-rounds so a single batch
	// of delayed ACKs cannot cap the next flight at its trough.
	previous := b.saturated
	service := max(previous, delivery)
	b.saturated = delivery
	previousLow := b.previousLow
	b.previousLow = b.low
	delay := (latest+2*b.low)/3 - base
	if service <= fastDelivery {
		if delay >= base/6 && !c.inRecovery() {
			b.limit = (delivery + service) * 7 / 16
		} else {
			b.limit = 0
		}
		return
	}
	uploading := inbound >= max(16<<10, uint64(acked)/16) || (previousBusy && b.returnBusy)
	if delay < base/4 {
		reverse := c.returnDelay()
		if uploading {
			// A receipt on a full uplink can wait behind the same
			// packets as our download ACKs.
			b.reverse = min(reverse, base/6)
		} else {
			b.reverse = min(max(0, reverse-time.Millisecond), time.Millisecond/2)
		}
		delay -= min(delay, b.reverse)
	}
	target := max(2*time.Millisecond, base/10)
	// A loss already reduced the window for this flight. Only drain
	// the delivery clock as well if the queue is still above target.
	if delay < target && now < c.lossEnd && c.inRecovery() {
		return
	}
	window := mediumOpening(base)
	opening := c.congestionWindow < window+window/8 && c.largestSentAtLastCutback == protocol.InvalidPacketNumber
	smoothed := c.rttStats.SmoothedRTT() - base
	drained := b.busyRate == 0 && smoothed < protocol.TimerGranularity
	slower := min(previous, delivery)
	// Before a second batch returns, the apparent spare capacity can
	// still belong to the website's opening flight. Hold the shared
	// pace for the other half of this round, even on a clear path.
	if b.limit == 0 && previous == 0 && delay < target && c.congestionWindow >= mediumMinWindow &&
		c.largestSentAtLastCutback == protocol.InvalidPacketNumber && c.siteTransfer(now) {
		if probe := mediumProbe(base, 0, true); delivery > probe {
			b.limit = probe
			return
		}
	}
	if b.limit == 0 && opening && c.congestionWindow >= mediumMinWindow &&
		smoothed >= target/2 && delay < base/4 && delivery > fastDelivery &&
		bandwidthFromDelta(c.congestionWindow, base) >= service {
		// When both delay estimates show a queue, two busy half-rounds
		// can differ more than on a path with only historical delay.
		pressure := smoothed >= target || delay >= target/2
		if slower > fastDelivery && slower >= service/2 && (pressure || slower >= service*7/8) {
			b.limit = service * 9 / 8
			return
		}
		if pressure && delay < target {
			// A partial ACK batch is a weak service estimate. Avoid
			// pinning the first metered window to a trough. At the
			// delay target, use the queue drain below instead.
			b.limit = max(service, bandwidthFromDelta(mediumMinWindow, base)) * 5 / 4
			// On a shared opening one compressed batch must not
			// displace the website before its first window returns.
			if c.siteTransfer(now) {
				b.limit = min(b.limit, mediumProbe(base, slower, true))
			}
			return
		}
	}
	if !c.inRecovery() && delay < base/4 && slower > fastDelivery {
		// A drained opening can return to slow start only when the
		// window is close to the current pace. A much larger window
		// needs a gradual refill even after two prompt ACK batches.
		if opening && drained && c.congestionWindow < window && delay < target/2 &&
			c.rttStats.LatestRTT() < base+base/8 && b.limit != 0 && service >= b.limit {
			if rate := c.bandwidthEstimate(); b.limit < rate && rate <= b.limit*3/2 {
				// During an upload, a compressed ACK batch can make
				// the path look empty for one tick. Probe at most the
				// current window instead of unpaced slow start.
				if uploading {
					b.limit = rate
				} else {
					b.limit = 0
				}
				return
			}
		}
		if b.limit == 0 && c.congestionWindow >= window && delay < target {
			// Cap the ordinary Reno pace at the opening budget. A
			// late first sample may already have a much larger window.
			b.limit = bandwidthFromDelta(window, base) * 5 / 4
			if sharing := c.siteTransfer(now); (uploading || sharing) && c.largestSentAtLastCutback == protocol.InvalidPacketNumber {
				b.limit = min(b.limit, mediumProbe(base, service, sharing))
			}
			// The opening window is a ceiling, not a delivery sample.
			// Leave at most one ordinary pacing gain above the faster
			// half-round when delay is already rising.
			if c.largestSentAtLastCutback == protocol.InvalidPacketNumber &&
				smoothed >= target/2 && delay >= target/6 {
				b.limit = min(b.limit, max(service, bandwidthFromDelta(mediumMinWindow, base))*5/4)
			}
			return
		}
		if b.limit != 0 && c.congestionWindow >= mediumMinWindow {
			next := c.mediumPace(base, delay, previous, delivery)
			current := (previous + delivery) / 2
			// Each half-round can raise the pace before a full round
			// of ACKs returns. When a solo download queues for a full tick,
			// allow each probe half the remaining delay budget above
			// measured delivery. Keep fast refill on a clear path.
			queued := max(delay, smoothed)
			// One full delivery round below a sustained send rate can
			// precede a rising RTT minimum. Drain before the queue fills.
			if smoothed >= target && service < b.limit*3/4 && slower >= service*7/8 &&
				bandwidthFromDelta(sent, span) >= b.limit*7/8 {
				next = min(next, service*9/8)
			}
			if !uploading && queued >= protocol.TimerGranularity && next > b.limit && c.congestionWindow >= window {
				slack := max(0, target-queued)
				ceiling := current + current*bandwidth(slack)/bandwidth(2*base)
				next = min(next, max(b.limit, ceiling))
			}
			// A full round with a standing queue gives a service
			// estimate. Refill towards it after a gap, then probe
			// above it in small steps until service rises too.
			if delay >= target && slower >= b.limit*3/4 {
				if b.busyRate == 0 {
					b.busyRate = current
				} else {
					b.busyRate = (3*b.busyRate + current) / 4
				}
				b.sharedQueue = c.siteTransfer(now)
			}
			if b.busyRate != 0 && next > b.limit {
				// A shared estimate can itself prevent the sender
				// from exceeding it after the website finishes.
				// Still require two busy, prompt half-rounds.
				ended := b.sharedQueue && !c.siteTransfer(now) && slower >= b.limit*3/4 &&
					current >= b.limit*7/8 && c.largestSentAtLastCutback == protocol.InvalidPacketNumber
				if (slower > b.busyRate || ended) && max(previousLow, b.low) < base+base/32 &&
					delay < target/2 && c.rttStats.SmoothedRTT() < base+base/16 {
					b.busyRate = 0
				} else {
					next = min(next, max(b.busyRate*33/32, b.limit*65/64))
				}
			}
			b.limit = next
			return
		}
	}
	if delay < target && (b.limit == 0 || opening) {
		// A weak half-round can follow a queued batch. Keep its
		// limit until the queue drains or both samples go quiet.
		if drained {
			b.limit = 0
		}
		return
	}
	old := b.limit
	if delay >= target*2 {
		b.limit = (service + delivery) * 7 / 16
	} else if delay >= target {
		b.limit = service * 31 / 32
	} else if delay >= target/2 {
		b.limit = service * 17 / 16
	} else {
		b.limit = min(service*5/4, max(b.limit*17/16, service*9/8))
	}
	// A burst of delayed ACKs can straddle the two half-rounds.
	// On the first deep queue after a clear sample, drain a quarter
	// before trusting the slower service rate. A second queued sample
	// or a loss needs the full reduction immediately.
	if delay >= base/4 && previousLow < base+base/4 && !c.inRecovery() &&
		slower > fastDelivery && c.congestionWindow >= mediumMinWindow {
		b.limit = max(b.limit, old*3/4)
	}
	// A backlog of delayed ACKs can all arrive together during
	// recovery. Drain first, then probe with a new, clear sample.
	if old != 0 && (delay >= target || c.inRecovery()) {
		b.limit = min(old, b.limit)
	}
}

// Budget the next half-round against a full round of ACKs. Keep the
// faster reopening probe for a full, prompt, loss-free flight only.
func (c *renoSender) mediumPace(base, delay time.Duration, previous, delivery bandwidth) bandwidth {
	pace := c.bulk.limit
	current := (previous + delivery) / 2
	target := min(base/10, 2500*time.Microsecond)
	// A prompt ACK can follow an entire queued batch. Keep the rapid
	// probe for a drained flight, including the smoothed RTT.
	if delay < target/2 && c.rttStats.LatestRTT() < base+target/2 &&
		c.rttStats.SmoothedRTT() < base+base/16 && current >= pace*7/8 {
		if c.clearRefill(base) && min(previous, delivery) >= pace*3/4 && !c.inRecovery() {
			return min(pace*9/8, current*5/4)
		}
		if c.bulk.low < base+base/32 && c.inSlowStart() &&
			c.largestSentAtLastCutback == protocol.InvalidPacketNumber {
			// A batch crossing the boundary can leave only half a
			// flight in one sample. Require a clear smoothed RTT and
			// no queued service sample before relaxing the smaller one.
			smaller := min(previous, delivery)
			if smaller >= pace*3/4 {
				return min(pace*9/8, current*5/4)
			}
			if smaller >= pace/2 && c.bulk.busyRate == 0 &&
				c.rttStats.SmoothedRTT() < base+base/24 {
				return pace * 17 / 16
			}
		}
		// With spare window and a drained queue, refill below the
		// pre-stall flight.
		if room := c.bandwidthEstimate() * 3 / 4; pace < room {
			return min(room, max(pace*9/8, min(current, pace*5/4)))
		}
	}
	next := (7*pace + current) / 8
	if delay < target {
		next = max(next, pace) + pace*bandwidth(target-delay)/bandwidth(3*base)
		if delay >= target/2 && current < pace && min(previous, delivery) >= pace*3/4 {
			// Stop accelerating into a standing queue when an
			// entire round is already slower than the pacer.
			next = (3*pace + current) / 4
		}
		// An application pause provides no evidence of spare capacity.
		next = min(next, max(pace, current*17/16))
	} else {
		// Match a rising queue to this round's service before the
		// delay can build for another full round trip.
		next = min((pace+current)/2, pace)
		next -= min(next/16, pace*bandwidth(delay-target)/bandwidth(2*base))
		// Feedback lags a rate reduction by one round. Two busy
		// samples draining faster than the new pace do not warrant
		// another full cut while the delay is still shallow.
		if delay < base/4 && min(previous, delivery) >= pace*7/8 {
			next = max(next, min(pace*63/64, current*31/32))
		}
	}
	return max(pace*15/16, min(pace*17/16, next))
}

// OnDelivery measures one flight at a time. A peer can meter a bulk
// transfer before Reno leaves slow start. Start measuring after two
// windows or the first MiB, whichever comes first. This keeps a large
// opening window from sending every renewal in one burst.
func (c *renoSender) OnDelivery(now monotime.Time, bytes protocol.ByteCount) {
	base := c.rttStats.MinRTT()
	leader := utils.NoLeader
	if until := c.connStats.BraidPathSiteEnd.Load(); until != 0 {
		if now >= monotime.Time(until) {
			c.connStats.BraidPathSiteEnd.CompareAndSwap(until, 0)
		} else {
			website := c.connStats.BraidPathSessions.Load() == 0
			if share := c.connStats.BraidPathDelivery.Load(); share != nil {
				leader = share.Observe(now, base, website, int64(bytes))
			}
			if website {
				c.shortBulk(now, base, bytes, leader)
				return
			}
		}
	}
	if c.connStats.BraidPathPaceEnd.Load() == 0 {
		c.bulk = bulkDelivery{}
		c.observeOpening(now, bytes, base)
		return
	}
	local := base >= 750*time.Microsecond && base <= 3*time.Millisecond
	short := base > 8*time.Millisecond && base <= 16*time.Millisecond
	// On paths shorter than one ACK delay, ordinary website sends
	// already yield to a full queue. Include a busy tunnel in the
	// same response while both are writing and its window is large.
	shared := base > 3*time.Millisecond && base <= 8*time.Millisecond &&
		c.siteTransfer(now)
	if (local || short || shared) && c.bulkActive(now) {
		c.shortBulk(now, base, bytes, leader)
		return
	}
	if mediumRTT(base) {
		if c.bulkActive(now) {
			c.mediumBulk(now, base, bytes)
			return
		}
		if now < c.bulk.resumeUntil && c.connStats.BraidPathSessions.Load() != 0 {
			// Keep the sample, not the pace, while no transfer is active.
			return
		}
	}
	if base <= 50*time.Millisecond || !c.bulkActive(now) {
		c.bulk = bulkDelivery{}
		return
	}
	b := &c.bulk
	if c.inSlowStart() && b.limit == 0 && c.connStats.BytesSent.Load() < min(2*uint64(c.congestionWindow), 1<<20) {
		// Count the first flight separately. App pauses between
		// range requests must not enter the steady-state rate.
		if !b.epoch.IsZero() || now.Sub(b.start) > 2*base {
			*b = bulkDelivery{}
		}
		if c.congestionWindow < 1<<20 && c.connStats.BytesSent.Load() >= 128<<10 &&
			c.largestSentAtLastCutback == protocol.InvalidPacketNumber && b.bytes < 192<<10 {
			if b.start.IsZero() {
				b.start = now
			}
			b.bytes += bytes
			if c.rttStats.LatestRTT() <= base+min(base/64, time.Millisecond) {
				b.prompt += bytes
			}
		}
		return
	}
	span := now.Sub(b.start)
	if b.epoch.IsZero() || span > 2*base {
		// On the first ACK, keep the admission train's pace until
		// actual bulk deliveries replace it. An idle interval clears it.
		var opening bandwidth
		if b.start.IsZero() {
			opening = b.limit
		} else if span <= 2*base {
			opening = c.openingPace()
		}
		*b = bulkDelivery{
			start: now, epoch: now, limit: opening, previousLow: base, low: 2 * base,
			initialWindow: c.congestionWindow,
			received:      c.connStats.BytesReceived.Load(),
		}
		return
	}
	// Keep the lower smoothed RTT from two busy intervals. Usually
	// the handshake minimum survives eight rounds. If a substantial
	// reduction in the opening window didn't drain a large, steady
	// delay, avoid repeatedly cutting the same flight. Never shorten
	// the interval across loss or count a smaller RTT as a step.
	rtt := c.rttStats.SmoothedRTT()
	elapsed := now.Sub(b.epoch)
	if elapsed >= 8*base || (elapsed >= 2*base &&
		c.congestionWindow <= b.initialWindow*7/8 && min(b.low, rtt) > base+base/4 &&
		c.hybridSlowStart.hystartFound && c.largestSentAtLastCutback == protocol.InvalidPacketNumber &&
		c.rttStats.MeanDeviation() <= min(base/32, 2*time.Millisecond)) {
		b.initialWindow = 0
		b.epoch = now
		b.previousLow, b.low = b.low, rtt
	}
	b.low = min(b.low, rtt)
	b.bytes += bytes
	// Count actual bytes returned close to the propagation delay.
	// A bulk upload can bunch the remaining ACKs behind its own packets.
	// Exclude the ACK that closes the round. A lone timely batch
	// after a long pause says nothing about the rest of that flight.
	if r := c.rttStats.LatestRTT(); span < base && r >= base && r <= base+3*time.Millisecond {
		b.prompt += bytes
	}
	// A sudden loss of capacity can leave Reno recovering a multi-MiB
	// window over a much slower route. Count ACKs even during recovery.
	// Require a deep queue, many losses and at least half a round of
	// delivery before reducing the flight. Preserve the undo snapshot.
	if c.inRecovery() {
		if rtt < base+base/3 {
			c.bulk = bulkDelivery{}
		} else if span >= base/2 && b.bytes >= 32*c.maxDatagramSize && c.undoState.numCongestionEvents >= 32 {
			flight := protocol.ByteCount(float64(b.bytes) * float64(base) / float64(span))
			if flight < c.congestionWindow/2 {
				c.congestionWindow = max(32*c.maxDatagramSize, flight*9/8)
				c.slowStartThreshold = c.congestionWindow
			}
			c.bulk = bulkDelivery{}
		}
		return
	}
	if span < base {
		// A fast opening flight can fill the queue before the first
		// round ends. Only its first limit may use a shorter sample.
		if b.limit != 0 || !c.inSlowStart() || span < base/3 ||
			b.bytes < 256<<10 || rtt <= base+min(base/9, 9*time.Millisecond) {
			return
		}
	}
	delivery := bandwidthFromDelta(b.bytes, span)
	// A busy reverse path can delay ACKs. Ignore small amounts of
	// feedback and only use this hint while the queue is shallow.
	received := c.connStats.BytesReceived.Load()
	inbound := received - b.received
	duplex := inbound >= max(32<<10, uint64(b.bytes)/32)
	downloadHeavy := inbound < uint64(b.bytes)/2
	b.received = received
	prev := b.limit
	prompt := b.prompt >= max(32*c.maxDatagramSize, b.bytes/4)
	promptFlight := b.prompt >= c.congestionWindow*3/4
	b.start, b.bytes, b.limit, b.prompt = now, 0, 0, 0
	// Leave a queue allowance even on a consistently longer path.
	floor := max(c.routeFloor(base), min(b.low, b.previousLow, base+base/4)-2*time.Millisecond)
	queue := rtt - floor
	// An upload on a companion connection also delays our ACKs. The
	// application measures the fastest receipt in each sampling period.
	// Leave room for batching on the receiver. Only discount a shallow
	// queue and never treat a peer timestamp as transport credit.
	previousReverse := b.reverse
	b.reverse = 0
	if delivery > fastDelivery && queue > 0 && queue < base/4 {
		delay := c.returnDelay()
		allowance := max(0, delay-2*time.Millisecond)
		if duplex && downloadHeavy && span >= base && queue <= min(base/6, 12*time.Millisecond) &&
			inbound <= uint64(fastBytes*span/time.Second) &&
			c.largestSentAtLastCutback == protocol.InvalidPacketNumber {
			// An ACK can wait behind the other direction's 10-packet batch.
			// Derive the cost of half a batch from actual inbound bytes.
			batch := time.Duration(uint64(span) * uint64(4*c.maxDatagramSize) / inbound)
			allowance = max(allowance, min(batch, delay, base/14, 5*time.Millisecond))
			b.reverse = min(allowance, base/12, 6*time.Millisecond)
		}
		queue -= min(queue, allowance)
	}
	if delivery < 250_000*bytesPerSecond {
		return
	}
	if duplex && delivery <= fastDelivery && span >= base && queue > 0 && queue < base/3 {
		// When an upload fills a narrow return path, every ACK can
		// wait behind it. Discount at most half of the observed
		// delay, without letting a peer hint create a new probe.
		queue -= min(queue/2, c.returnDelay()/2, 12*time.Millisecond)
	}
	if !duplex && delivery < fastDelivery && queue > 0 && queue < base/5 {
		// Leave space for a pair of packets serialized on a slow hop.
		pair := time.Duration(2*c.maxDatagramSize) * time.Second / time.Duration(delivery/bytesPerSecond)
		queue -= min(queue, pair, 2*time.Millisecond)
	}
	// A simultaneous upload can hold ACKs behind its own traffic.
	// Learn downstream service only if the download dominates,
	// kept up with its pace and the delay is well below a stall.
	downstream := downloadHeavy && delivery > fastDelivery &&
		delivery >= prev*4/5 && queue < min(base/5, 20*time.Millisecond)
	if (!duplex || downstream) && queue >= min(base/16, 6*time.Millisecond) {
		c.queuedBulk(delivery, base, floor, queue)
	}
	if prev == 0 {
		// Permit ACK batching and the peer's own startup pacing.
		threshold := min(base/12, 6*time.Millisecond)
		if delivery < fastDelivery {
			threshold = min(base/4, 20*time.Millisecond)
		}
		if queue < threshold || c.refilling(base, queue) {
			// Return traffic can mask the growth of the forward queue.
			// Start from a full delivery round when two return samples
			// agree or a recent loss burst has cleared the old pace.
			if duplex && downstream && !prompt && span >= base &&
				inbound <= uint64(fastBytes*span/time.Second) &&
				((previousReverse > 0 && b.reverse > 0) ||
					(now < c.lossEnd && c.undoState.numCongestionEvents >= 4)) {
				b.limit = delivery * 9 / 8
			}
			return
		}
	}
	switch {
	case !duplex && floor > base+base/4 &&
		max(rtt, c.rttStats.LatestRTT()) <= floor+2500*time.Microsecond:
		// A limit measured during the drain describes a partial
		// flight. Return to window pacing on the confirmed new path.
		return
	case !duplex && floor >= base+min(base/12, 7*time.Millisecond) && queue <= 2500*time.Microsecond:
		// Two sustained minima confirm a longer path. Refill the
		// extra propagation delay once the queue there has drained.
		b.limit = max(prev, delivery*9/8)
	case duplex && downstream && prompt && span >= base && prev != 0 && !c.inSlowStart() &&
		delivery >= prev*7/8 && c.largestSentAtLastCutback == protocol.InvalidPacketNumber &&
		queue <= min(base/8, 8*time.Millisecond):
		// Grow only an existing pace. Never release the first limit
		// or outrun measured delivery on a busy reverse link.
		b.limit = min(prev*17/16, delivery*9/8)
	case duplex && downstream && b.saturated != 0 &&
		prev >= max(b.saturated, delivery)*4/5 && delivery >= b.saturated*4/5:
		// Probe near the measured rate. A large increase after a
		// stalled upload still needs the full refill below.
		b.limit = b.probe(prev, delivery, queue)
		// Full flights with few prompt ACKs can sit above the service
		// rate while the return direction is also busy. Aim to drain
		// the excess over the next two rounds, at most 1/16 per round.
		if !prompt && queue > 3*time.Millisecond {
			service := b.saturated
			excess := min(queue-3*time.Millisecond, base/8)
			drain := bandwidth(float64(service) * float64(excess) / float64(2*base))
			b.limit = min(b.limit, max(prev*15/16, service-drain))
		}
	case !duplex && b.saturated == 0 && prev > fastDelivery &&
		(c.inSlowStart() || delivery >= prev*15/16) &&
		c.largestSentAtLastCutback == protocol.InvalidPacketNumber &&
		c.congestionWindow >= 512<<10 && span >= base && prompt && delivery >= prev*7/8 &&
		max(c.rttStats.LatestRTT(), rtt)-base <= min(base/48, 2*time.Millisecond):
		// A clear full round at the opening pace measures our own limit.
		// On a large flight require prompt ACKs for three quarters of
		// the window, not just a full interval at a low opening pace.
		b.limit = max(prev, min(delivery, prev)*5/4)
		if delivery >= prev*15/16 && (c.congestionWindow < 2<<20 || promptFlight) &&
			max(rtt, c.rttStats.LatestRTT()) <= base+time.Millisecond {
			b.limit = min(delivery, prev) * 11 / 8
		}
	case !duplex && prev != 0 && queue < min(base/8, 12*time.Millisecond):
		b.limit = b.probe(prev, delivery, queue)
	case duplex && queue < min(base/20, 5*time.Millisecond):
		// A late ACK can reflect the upload. Once the queue drains,
		// let fresh delivery raise a stale pacing limit again.
		b.limit = max(prev, delivery*5/4)
	case duplex && queue < min(base/4, 20*time.Millisecond):
		b.limit = max(prev*31/32, delivery*33/32)
	case queue >= base/3:
		b.limit = delivery * 7 / 8
	case queue > min(base/8, 12*time.Millisecond):
		b.limit = delivery * 15 / 16
		// A partial flight following a cut may reflect our own limiter.
		// On a deeper queue, still drain to measured service immediately.
		if queue < base/4 {
			b.limit = max(b.limit, prev*15/16)
		}
	case queue > min(base/12, 7*time.Millisecond):
		b.limit = max(prev*15/16, delivery*33/32)
	default:
		// A partial flight after a pause can reflect application demand.
		// Don't turn it into another cut while the queue is clear.
		b.limit = max(prev, delivery*9/8)
	}
	// A sudden upload backlog can move half a flight of ACKs to
	// the next sample. After a shallow, busy return path, cut at
	// most a quarter on the first deep sample. A deep round clears
	// reverse, so a second one sees the full reduction immediately.
	if previousReverse > 0 && duplex && downloadHeavy && queue >= base/4 &&
		span >= base && min(prev, delivery) > fastDelivery &&
		c.largestSentAtLastCutback == protocol.InvalidPacketNumber {
		b.limit = max(b.limit, prev*3/4)
	}
	// A narrow reverse link can drain before the next ACK and
	// compress an entire flight. Probe a little each full round.
	if duplex && prev > 0 && prev <= fastDelivery && delivery <= fastDelivery &&
		delivery >= prev*3/4 && span >= base && queue > 0 {
		b.limit = min(b.limit, prev+prev/32)
	}
	// ACKs can arrive together after a busy upload. A fast download
	// must not add half a flight to the same queue in one probe.
	if prev > fastDelivery {
		// Avoid compounding probes just above a confirmed service
		// rate. Both a sustained rate increase and a large drop
		// supersede the old sample.
		if b.saturated != 0 && prev >= b.saturated && delivery >= prev*7/8 && delivery <= prev*17/16 &&
			inbound <= uint64(fastBytes*span/time.Second) {
			// A busy reverse link can lower the first service sample.
			// Refill only near that sample on full, prompt flights.
			step := prev / 64
			if downstream && b.reverse >= min(base/24, 3*time.Millisecond) &&
				queue <= min(base/32, 2*time.Millisecond) && delivery >= prev*15/16 &&
				prev < b.saturated*9/8 {
				step = prev / 32
			}
			b.limit = min(b.limit, prev+step)
		} else if duplex && (!c.inSlowStart() || b.reverse > 0 || (downstream && delivery <= prev*9/8)) {
			step := prev / 16
			// The upload can be busy without delaying the download.
			// Grow only on a full delivery round close to the current
			// pace, with prompt ACKs before the final batch. Require
			// both raw clocks to be clear without a return allowance.
			if downstream && span >= base && prompt && c.inSlowStart() && b.saturated == 0 &&
				c.largestSentAtLastCutback == protocol.InvalidPacketNumber &&
				delivery >= prev*7/8 && delivery <= prev*17/16 &&
				max(rtt, c.rttStats.LatestRTT()) <= base+min(base/48, 2*time.Millisecond) {
				step = prev / 8
			}
			b.limit = min(b.limit, prev+step)
		}
		if downstream && c.inSlowStart() && !prompt && delivery < prev && queue > base/24 {
			// A whole flight of late deliveries with excess forward
			// delay needs to drain before another probe.
			b.limit = min(b.limit, max(prev*31/32, delivery*33/32))
		}
	}
}

// Remember service under load. Average neighbouring samples to absorb
// ACK batching, but follow a large change in either direction at once.
func (c *renoSender) queuedBulk(delivery bandwidth, base, floor, queue time.Duration) {
	b := &c.bulk
	if b.saturated == 0 || delivery > b.saturated*9/8 || delivery < b.saturated*2/3 {
		b.saturated = delivery
	} else {
		b.saturated = (3*b.saturated + delivery) / 4
	}
	// An idle interval resets the pacer. Keep the old opening window
	// from immediately refilling the queue after a pause.
	if delivery < 1_000_000*bytesPerSecond || queue < min(base/12, 7*time.Millisecond) {
		return
	}
	span := floor + min(base/16, 5*time.Millisecond)
	// The first paced flight can include the tail of an overshoot.
	// Use the same filtered service estimate on a shallow queue.
	if queue < base/5 && delivery > fastDelivery {
		delivery = max(delivery, b.saturated)
	}
	target := protocol.ByteCount(float64(delivery/bytesPerSecond) * span.Seconds())
	if target < 32*c.maxDatagramSize || target >= c.congestionWindow {
		return
	}
	growing := c.inSlowStart()
	c.congestionWindow = max(target, c.congestionWindow*3/4)
	if !growing {
		c.slowStartThreshold = min(c.slowStartThreshold, c.congestionWindow)
	}
}

// Grow cautiously on a shallow queue. Both the last limit and new
// delivery must exceed the saturated rate before probing a faster link.
func (b *bulkDelivery) probe(prev, delivery bandwidth, queue time.Duration) bandwidth {
	switch {
	case queue < 4*time.Millisecond && b.saturated != 0 && min(prev, delivery) > b.saturated*5/4:
		return max(prev, delivery*3/2)
	case queue <= 2500*time.Microsecond && b.saturated > fastDelivery &&
		delivery >= prev*7/8 && (prev <= b.saturated || delivery > b.saturated):
		// Our own limiter can keep every clean flight just below
		// the first service sample. Probe a busy path, but do not
		// compound an unconfirmed increase.
		return max(prev*17/16, min(b.saturated, delivery*5/4))
	case queue <= 4*time.Millisecond && delivery < b.saturated:
		// Refill to a recently measured service rate after a brief
		// pause. A sustained slowdown replaces the sample on the next
		// busy round.
		if queue <= 2*time.Millisecond && delivery >= prev*7/8 && prev < b.saturated*9/8 &&
			b.saturated > fastDelivery {
			return prev * 33 / 32
		}
		return max(prev, min(b.saturated, delivery*5/4))
	case queue <= 3200*time.Microsecond && b.saturated > fastDelivery:
		// A compressed group of ACKs can briefly exceed the last pace.
		// Require growth across whole rounds before increasing it faster.
		return max(prev, min(prev, delivery)*33/32)
	case queue <= 3200*time.Microsecond:
		return max(prev, delivery*17/16)
	case queue <= 4*time.Millisecond:
		return max(prev, min(prev, delivery)*65/64)
	case queue <= 6*time.Millisecond:
		return max(prev*15/16, delivery*127/128)
	default:
		return max(prev*15/16, delivery*31/32)
	}
}

func (c *renoSender) shortReturnDelay(base time.Duration) time.Duration {
	// On a small flight, even one loss can be a full forward queue.
	// A large flight can still tolerate isolated loss, but a burst
	// outweighs any estimate of delay on the return path.
	if c.undoState.numCongestionEvents > 3 ||
		(c.undoState.IsActive() && c.congestionWindow < 128*c.maxDatagramSize) {
		return 0
	}
	return min(c.returnDelay(), base/4)
}

// Two established senders on one short path can hold several flights
// at the shared bottleneck. Track the lowest smoothed sample, so a
// single late ACK or a short scheduler pause cannot shrink the window.
func (c *renoSender) shortBulk(now monotime.Time, base time.Duration, bytes protocol.ByteCount, leader utils.SiteLeader) {
	b := &c.bulk
	floor := 96 * c.maxDatagramSize
	if base > 8*time.Millisecond {
		floor = 32 * c.maxDatagramSize
	}
	// A regular website has no tunnel-specific refill after a cut.
	// Leave small windows to Reno, including after loss or ECN.
	site := c.connStats.BraidPathSessions.Load() == 0
	sharing := !site && leader != utils.WebsiteAhead && now < monotime.Time(c.connStats.BraidPathSiteEnd.Load())
	if site {
		floor = 128 * c.maxDatagramSize
	} else if base > 8*time.Millisecond && sharing {
		floor = 48 * c.maxDatagramSize
	}
	if c.inRecovery() || c.congestionWindow < floor {
		*b = bulkDelivery{}
		return
	}
	rtt := c.rttStats.SmoothedRTT()
	span := now.Sub(b.start)
	if b.start.IsZero() || span > 6*base {
		*b = bulkDelivery{start: now, low: rtt}
		return
	}
	b.low = min(b.low, rtt)
	b.bytes += bytes
	period, delay := 3*base, max(base*3/8, 500*time.Microsecond)
	if base <= 8*time.Millisecond {
		// Leave a shallow shared queue to the tunnel. Only it can
		// refill quickly when the other transfer finishes.
		if site {
			delay = base / 2
		} else if sharing {
			delay = base / 4
		}
	} else {
		// A pair of full flights can keep a queue even after slow start.
		period, delay = 2*base, base/4
		if site {
			// Reno can only recover one packet a round. Leave shallow
			// queues to the tunnel, which can refill after the overlap.
			delay = 5 * base / 16
			if leader == utils.TunnelAhead {
				delay = base / 2
			}
		} else {
			delay = min(delay, 2*time.Millisecond)
			if sharing {
				delay = min(delay, base/8)
			} else {
				delay += c.shortReturnDelay(base)
			}
		}
		// When the standing queue exceeds the propagation delay,
		// sampling every two base RTTs can miss a full flight forever.
		if b.bytes < c.congestionWindow && b.low > 2*base {
			period = min(4*base, b.low+base/4)
		}
	}
	if span < period {
		return
	}
	reserve := b.initialWindow
	var pace bandwidth
	if b.low <= base+delay {
		reserve = 0
		// A shallow queue can come from either sender. Pace the
		// leading website for one sample without making it recover
		// a permanent window cut at only one packet per RTT.
		if site && leader == utils.WebsiteAhead && b.low > base+min(base/8, 2*time.Millisecond) && b.bytes >= c.congestionWindow {
			pace = max(c.bandwidthEstimate()*7/8, bandwidthFromDelta(b.bytes, span)*15/16)
		}
	} else if b.bytes >= c.congestionWindow {
		if base > 8*time.Millisecond && reserve == 0 && !sharing {
			// Another transfer can keep the same queue full after
			// each reduction. Bound the total delay-based cut by this
			// sender's first unqueued flight, measured on both clocks.
			delivered := b.bytes * protocol.ByteCount(base) / protocol.ByteCount(span)
			window := c.congestionWindow * protocol.ByteCount(base) / protocol.ByteCount(b.low)
			reserve = min(delivered, window)
		}
		// A loss or ECN reduction always takes precedence.
		next := c.congestionWindow * 15 / 16
		if base > 8*time.Millisecond && b.low > base+base/2 && c.congestionWindow >= 128*c.maxDatagramSize {
			next = c.congestionWindow * 7 / 8
		}
		c.congestionWindow = max(floor, min(reserve, c.congestionWindow), next)
		c.slowStartThreshold = min(c.slowStartThreshold, c.congestionWindow)
	}
	*b = bulkDelivery{start: now, low: rtt, initialWindow: reserve, sitePace: pace}
}

// ECN signals congestion directly. Keep the full Reno response and
// revoke the loss allowance even if the same flight already took a cut.
func (c *renoSender) OnCongestionEvent(pn protocol.PacketNumber) {
	c.lossEnd = 0
	c.bulk.resumeUntil = 0
	c.cutWindow(pn, renoBeta)
}

func (c *renoSender) OnPacketLost(pn protocol.PacketNumber) {
	if pn <= c.largestSentAtLastCutback {
		// Maintain the undo count without starting a new recovery.
		c.cutWindow(pn, renoBeta)
		return
	}
	base := c.rttStats.MinRTT()
	if base <= 3*time.Millisecond || c.connStats.BraidPathSessions.Load() == 0 {
		c.OnCongestionEvent(pn)
		return
	}
	now := monotime.Now()
	factor := renoBeta
	// A few spaced losses on an otherwise clear, busy link can arrive
	// every round. Still cut once per flight and wait for recovery to end.
	if c.recoveryFlight(base, now) && c.largestSentPacketNumber-c.largestSentAtLastCutback >= 64 &&
		c.rttStats.SmoothedRTT() <= base+min(c.recoveryDelay(base), base/3) &&
		c.rttStats.LatestRTT() <= base+min(base/3, 17*time.Millisecond) {
		factor = 0.95
	} else if n := c.undoState.numCongestionEvents; mediumRTT(base) && now < c.lossEnd && n >= 4 && n <= 6 &&
		c.congestionWindow >= mediumMinWindow && c.congestionWindow <= 1<<20 && c.bulkActive(now) &&
		c.largestSentPacketNumber-c.largestSentAtLastCutback >= protocol.PacketNumber(n*100) &&
		max(c.rttStats.LatestRTT(), c.rttStats.SmoothedRTT()) <= base+min(c.recoveryDelay(base), base/6) {
		// Two pairs of losses can span a single large flight. Require
		// at least 100 new sends per loss after the previous cut and
		// a shallow queue. This grants no accelerated refill.
		factor = 0.85
	}
	c.lossEnd = 0
	if c.bulkActive(now) || now < monotime.Time(c.connStats.BraidPathOrderedEnd.Load()) {
		// Do not retain a loss hint beyond 800 ms on a long path.
		c.lossEnd = now.Add(16 * min(base, 50*time.Millisecond))
	}
	c.bulk.resumeUntil = 0
	c.cutWindow(pn, factor)
}

// Website downloads share only the delay response, never the accelerated
// startup, window recovery or admission state of an authenticated tunnel.
func (c *renoSender) siteTransfer(now monotime.Time) bool {
	until := monotime.Time(c.connStats.BraidPathSiteEnd.Load())
	return until != 0 && now < until && c.congestionWindow >= 128*c.maxDatagramSize
}
