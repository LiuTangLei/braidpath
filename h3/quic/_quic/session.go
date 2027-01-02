package quic

import (
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/internal/wire"
)

// NoteBraidPathSite records overlapping HTTP/3 and tunnel writes on a
// busy gateway route. This never admits a session or changes the ACK policy.
func (c *Conn) NoteBraidPathSite(delivery *utils.SiteDelivery) {
	base := c.rttStats.MinRTT()
	if base > 3*time.Millisecond && base <= 50*time.Millisecond {
		c.connStats.BraidPathDelivery.Store(delivery)
		c.connStats.BraidPathSiteEnd.Store(int64(monotime.Now().Add(2 * base)))
	}
}

// NewBraidPathWriter shares one completion callback across the
// session. A rate drop can block all writers for several round trips.
func (c *Conn) NewBraidPathWriter() func(StreamID, bool, bool, bool) func() {
	done := func() { c.connStats.BraidPathBulkWrites.Add(-1) }
	return func(id StreamID, bulk, shortRecord, ordered bool) func() {
		if !bulk {
			// Coalescing changes the record size, not its delivery order.
			// Finish small records at the same priority without starting the bulk pacer.
			if ordered && c.connStats.BraidPathSessions.Load() > 0 {
				if base := c.rttStats.MinRTT(); base > 16*time.Millisecond && base <= 50*time.Millisecond {
					c.connStats.BraidPathOrderedEnd.Store(int64(monotime.Now().Add(2 * base)))
				}
				c.setBraidPathPriority(id, defaultUrgency)
			}
			return nil
		}
		c.scheduleBraidPathBulk(id, shortRecord, ordered)
		c.connStats.BraidPathBulkWrites.Add(1)
		return done
	}
}

// scheduleBraidPathBulk runs before the first write on a new record.
// Finishing one record at a time avoids waking the receiver for many
// partial records per batch. Leave other streams at their own priority.
func (c *Conn) scheduleBraidPathBulk(id StreamID, shortRecord, ordered bool) {
	base := c.rttStats.MinRTT()
	urgency := int8(defaultUrgency)
	if base > 16*time.Millisecond {
		if c.connStats.BraidPathSessions.Load() == 0 {
			return
		}
		sent := c.connStats.BytesSent.Load()
		if sent < 32<<10 && c.connStats.BraidPathBulkEnd.Load() == 0 {
			// A regular read can also be short. Only the download clock
			// knows whether it selected a smaller record for this path.
			c.connStats.BraidPathShortOpening.Store(shortRecord)
		}
		if base <= 50*time.Millisecond {
			// Keep the initial ACK policy. After the opening, finish
			// one record at a time behind small, normal-priority replies.
			c.connStats.BraidPathPaceEnd.Store(int64(monotime.Now().Add(4 * base)))
			if sent < 128<<10 {
				c.connStats.BraidPathBulkEnd.Store(c.connStats.PacketsSent.Load() + 128)
			} else {
				urgency++
			}
		} else {
			// A small reply can arrive during the very first long flight.
			urgency++
			c.connStats.BraidPathPaceEnd.Store(int64(monotime.Now().Add(2 * base)))
			if sent < 1<<20 {
				// A long flight can use up to 256 packets before the
				// application schedules another record.
				c.connStats.BraidPathBulkEnd.Store(c.connStats.PacketsSent.Load() + 256)
			} else {
				// Leave the reverse link room for uploads after startup.
				c.requestBulkACKs(8 * time.Millisecond)
			}
		}
	} else {
		if base > 0 && base <= 3*time.Millisecond {
			c.requestBulkACKs(2 * time.Millisecond)
			if base >= 750*time.Microsecond && c.connStats.BraidPathSessions.Load() > 0 {
				c.connStats.BraidPathPaceEnd.Store(int64(monotime.Now().Add(6 * base)))
			}
		} else if base > 3*time.Millisecond && c.connStats.BraidPathSessions.Load() > 0 {
			// Cover two delivery intervals on a busy short path without
			// changing the ACK policy or the priority of other streams.
			c.connStats.BraidPathPaceEnd.Store(int64(monotime.Now().Add(4 * base)))
		}
		// On a local gateway, interleaving several records wakes the
		// client for each fragment. Finish one at a time here too, but
		// keep the sub-millisecond path free of the short-path pacer.
		if base < 750*time.Microsecond && (base == 0 || c.connStats.BraidPathSessions.Load() == 0) {
			return
		}
	}
	// A later small reply cannot pass a coalesced ordered UDP record at
	// the receiver. Keep both at one priority even on a busy download.
	if ordered {
		urgency = defaultUrgency
	}
	c.setBraidPathPriority(id, urgency)
}

func (c *Conn) setBraidPathPriority(id StreamID, urgency int8) {
	if s, err := c.streamsMap.outgoingUniStreams.GetStream(id); err == nil && s != nil {
		s.SetPriority(urgency, false)
	}
}

// Only a peer advertising min_ack_delay can receive ACK_FREQUENCY.
// Ask for the same packet threshold as the native transport. Leave the
// local PTO at the peer's original (longer) maximum delay throughout.
func (c *Conn) requestBulkACKs(delay time.Duration) {
	if c.bpAckSeq.Load()%2 != 0 {
		return
	}
	p := c.peerParams.Load()
	if p == nil || p.MinAckDelay == nil || *p.MinAckDelay > delay || p.MaxAckDelay < delay {
		return
	}
	m := c.streamsMap.incomingUniStreams
	m.mutex.Lock()
	defer m.mutex.Unlock()
	if c.connStats.BraidPathSessions.Load() > 0 && c.bpAckSeq.Load()%2 == 0 {
		c.setBraidPathACKs(6, delay)
	}
}

// Transitions share the session lock. Odd sequence numbers request
// batching, even numbers restore the peer's ordinary ACK policy.
func (c *Conn) setBraidPathACKs(threshold uint64, delay time.Duration) {
	c.queueControlFrame(&wire.AckFrequencyFrame{
		SequenceNumber:        c.bpAckSeq.Add(1),
		AckElicitingThreshold: threshold,
		RequestMaxAckDelay:    delay,
		ReorderingThreshold:   1,
	})
}

// NewBraidPathLossReader starts at this session's packet count. The
// WebTransport dispatch loop is the only caller of the returned function.
func (c *Conn) NewBraidPathLossReader() func() bool {
	previous := c.connStats.PacketsLost.Load()
	return func() bool {
		current := c.connStats.PacketsLost.Load()
		increased := current > previous
		previous = current
		return increased
	}
}

// Small requests can precede the first upload by seconds. Use two
// recent application reads to measure a busy opening on an admitted
// connection. The normal auto-tuner takes over after the first window.
type braidPathUpload struct {
	at   monotime.Time
	read protocol.ByteCount
}

func (u *braidPathUpload) observe(c *Conn, now monotime.Time, base time.Duration) bool {
	const window = protocol.DefaultInitialMaxData
	f := c.connFlowController
	f.mutex.Lock()
	read, size := f.bytesRead, f.receiveWindowSize
	f.mutex.Unlock()
	if size != window || read >= window {
		return false
	}
	span, delta := now.Sub(u.at), read-u.read
	// Match QUIC's rate threshold of a quarter-window per round
	// trip. Count neither a single burst nor an old sample.
	if u.at != 0 && span > 0 && span <= base && delta >= window/8 &&
		float64(delta)*4*float64(base) >= float64(window)*float64(span) {
		// This checks the configured maximum and allocation callback.
		f.EnsureMinimumWindowSize(2*window, now)
		c.scheduleSending()
		return false
	}
	u.at, u.read = now, read
	return true
}

// NewBraidPathSampler reports packet counters since this admission and
// the window, minimum RTT and datagram capacity. It returns ACK queue time in µs.
func (c *Conn) NewBraidPathSampler(report func(sent, lost, cwnd, rttUS, datagramLimit uint64) uint64) func() {
	origin := c.ConnectionStats()
	var opening braidPathUpload
	measure := c.config.InitialConnectionReceiveWindow == protocol.DefaultInitialMaxData
	return func() {
		now := c.ConnectionStats()
		if measure && now.MinRTT > 50*time.Millisecond && now.BytesReceived-origin.BytesReceived >= 64<<10 {
			measure = opening.observe(c, monotime.Now(), now.MinRTT)
		}
		// A spurious loss can be undone even across admission.
		lost := max(now.PacketsLost, origin.PacketsLost) - origin.PacketsLost
		delay := report(now.PacketsSent-origin.PacketsSent, lost, now.CongestionWindow, uint64(now.MinRTT.Microseconds()), c.braidPathDatagramLimit())
		c.connStats.BraidPathReturnUS.Store(delay)
	}
}

const (
	braidPathStreamLimit = 256
	braidPathCreditBatch = 32
)

// The unissued increment is implicit in the stream map. Flush it as
// soon as the peer has half a window left, even if no more streams
// finish. Consecutive IDs of the same type are four apart.
func (m *incomingStreamsMap[T]) braidPathCreditLow() bool {
	return m.nextStreamToOpen+4*(braidPathStreamLimit/2) > m.maxStream
}

// A BraidPath record uses a unidirectional stream. Leave a second
// group of 128 slots for MAX_STREAMS travelling back to the sender.
// The connection and stream byte limits remain in force.
func (c *Conn) changeBraidPathSessions(delta int32) {
	m := c.streamsMap.incomingUniStreams
	m.mutex.Lock()
	defer m.mutex.Unlock()
	n := c.connStats.BraidPathSessions.Add(delta)
	if n == 0 {
		c.connStats.BraidPathOrderedEnd.Store(0)
		c.connStats.BraidPathShortOpening.Store(false)
		c.connStats.BraidPathBulkEnd.Store(0)
		c.connStats.BraidPathPaceEnd.Store(0)
		c.connStats.BraidPathReturnUS.Store(0)
		if c.bpAckSeq.Load()%2 != 0 {
			c.setBraidPathACKs(1, c.peerParams.Load().MaxAckDelay)
		}
	}
	if c.config.MaxIncomingUniStreams != protocol.DefaultMaxIncomingUniStreams {
		return
	}
	if n == 1 && delta > 0 {
		m.maxNumStreams = braidPathStreamLimit
		m.queueStreamCredit()
		m.bpBatchCredit = true
	} else if n == 0 {
		// Previously granted stream IDs remain valid. Only advertise
		// more as the number outstanding returns to the regular limit.
		m.bpBatchCredit = false
		m.maxNumStreams = protocol.DefaultMaxIncomingUniStreams
	}
}

// An authenticated upload may have a full flight waiting in the
// socket after a scheduler pause. Permit one MiB of full packets on
// the active path, including framing. Storage grows only on demand.
func (c *Conn) activeQueueLimit() int {
	if c.connStats.BraidPathSessions.Load() > 0 {
		return 4 * protocol.MaxConnUnprocessedPackets
	}
	return protocol.MaxConnUnprocessedPackets
}

// Let one more batch through if the first send held only one packet,
// e.g. a short reply or an ECN change split the batch. Count packets
// across the whole send turn. Pacing and send credit still apply.
func (c *Conn) shouldYieldGSO(packets int) bool {
	return !c.receivedPackets.Empty() && (packets >= 2 || c.connStats.BraidPathSessions.Load() == 0)
}
