package congestion

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
)

func TestBraidPathOpeningRequiresPromptDeliveryAndBulk(t *testing.T) {
	const mtu = 1200
	const base = 88 * time.Millisecond
	for _, tc := range []struct {
		name                                string
		gap, wait                           time.Duration
		sample                              protocol.ByteCount
		sent                                uint64
		ordinary, loss, closed, spent, want bool
	}{
		{name: "fresh train", sample: openingBytes / 2, gap: time.Millisecond, want: true},
		{name: "website", sample: openingBytes, ordinary: true},
		{name: "spent bulk budget", sample: openingBytes, spent: true},
		{name: "partial", sample: openingBytes/2 - 1},
		{name: "delayed", sample: openingBytes / 2, gap: base / 4},
		{name: "stale", sample: openingBytes, wait: 3 * time.Second},
		{name: "established", sample: openingBytes, sent: 32 << 10},
		{name: "cut", sample: openingBytes, loss: true},
		{name: "closed", sample: openingBytes, closed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stats utils.ConnectionStats
			if !tc.ordinary {
				stats.BraidPathSessions.Store(1)
			}
			var rtt utils.RTTStats
			rtt.UpdateRTT(base, 0)
			c := NewRenoSender(&rtt, &stats, mtu, nil)
			now := monotime.Now()
			initial := c.GetCongestionWindow()
			c.OnDelivery(now, tc.sample)
			now = now.Add(tc.gap)
			c.OnDelivery(now, tc.sample)
			c.OnPacketSent(now, 1, mtu, true)
			if c.GetCongestionWindow() != initial {
				t.Fatal("raised the window before a bulk write")
			}
			if tc.closed {
				stats.BraidPathSessions.Store(0)
			}
			if tc.loss {
				c.largestSentAtLastCutback = 1
			}
			stats.BytesSent.Store(tc.sent)
			stats.BraidPathBulkEnd.Store(128)
			if tc.spent {
				stats.PacketsSent.Store(128)
			}
			now = now.Add(tc.wait)
			// A control packet can be acknowledged after bulk scheduling.
			c.OnDelivery(now, mtu)
			c.OnPacketSent(now, 2, mtu, false)
			if c.GetCongestionWindow() != initial {
				t.Fatal("an ACK-only packet spent the sample")
			}
			c.OnPacketSent(now, 3, mtu, true)
			want := initial
			if tc.want {
				want *= 2
			}
			if got := c.GetCongestionWindow(); got != want {
				t.Fatalf("window %d, want %d", got, want)
			}
			if c.opening.acked >= openingBytes {
				t.Fatal("retained a consumed train")
			}
		})
	}
}

func TestBraidPathOpeningRejectsQueuedOrShortSamples(t *testing.T) {
	for _, base := range []time.Duration{16 * time.Millisecond, 90 * time.Millisecond} {
		var stats utils.ConnectionStats
		stats.BraidPathSessions.Store(1)
		var rtt utils.RTTStats
		rtt.UpdateRTT(base, 0)
		c := NewRenoSender(&rtt, &stats, 1200, nil)
		now := monotime.Now()
		c.OnDelivery(now, openingBytes/2)
		if base > 50*time.Millisecond {
			rtt.UpdateRTT(base+base/4, 0)
		}
		c.OnDelivery(now.Add(time.Millisecond), openingBytes)
		if c.opening.acked != 0 {
			t.Fatalf("accepted opening train at %v", base)
		}
	}
}

func TestOpeningFlightRequiresAFullPromptTrain(t *testing.T) {
	const mtu = 1200
	for _, tt := range []struct {
		name             string
		base, gap, extra time.Duration
		large            bool
		packets          protocol.ByteCount
	}{
		{"medium", 20 * time.Millisecond, 300 * time.Microsecond, 0, true, 64},
		{"medium delayed", 20 * time.Millisecond, time.Millisecond, 0, true, 32},
		{"small records", 100 * time.Millisecond, time.Millisecond, 0, false, 64},
		{"long", 100 * time.Millisecond, time.Millisecond, 0, true, 256},
		{"long queued", 100 * time.Millisecond, time.Millisecond, 8 * time.Millisecond, true, 64},
		{"long delayed", 100 * time.Millisecond, 2 * time.Millisecond, 0, true, 64},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var stats utils.ConnectionStats
			stats.BraidPathSessions.Store(1)
			var rtt utils.RTTStats
			rtt.UpdateRTT(tt.base, 0)
			c := NewRenoSender(&rtt, &stats, mtu, nil)
			now := monotime.Now()
			c.OnDelivery(now, 3*mtu)
			rtt.UpdateRTT(tt.base+tt.extra, 0)
			c.OnDelivery(now.Add(tt.gap), 2*mtu)
			stats.BraidPathBulkEnd.Store(256)
			if tt.large {
				stats.BraidPathPaceEnd.Store(int64(now.Add(2 * tt.base)))
			}
			c.OnPacketSent(now.Add(tt.gap+time.Millisecond), 1, mtu, true)
			if got := c.GetCongestionWindow(); got != tt.packets*mtu {
				t.Fatalf("window %d, want %d", got, tt.packets*mtu)
			}
		})
	}
}

func TestLongOpeningRequiresRecentClearDeliveryToStayLive(t *testing.T) {
	const mtu = 1200
	const base = 96 * time.Millisecond
	for _, tc := range []struct {
		name           string
		gap, extra, at time.Duration
		want           protocol.ByteCount
	}{
		{"prompt", time.Millisecond, 0, time.Second, 256},
		{"queued", time.Millisecond, 6 * time.Millisecond, time.Second, 32},
		{"stretched", 3 * time.Millisecond, 0, time.Second, 32},
		{"expired", time.Millisecond, 0, 2100 * time.Millisecond, 32},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stats utils.ConnectionStats
			var rtt utils.RTTStats
			stats.BraidPathSessions.Store(1)
			rtt.UpdateRTT(base, 0)
			c := NewRenoSender(&rtt, &stats, mtu, nil)
			start := monotime.Now()
			c.OnDelivery(start, 3*mtu)
			c.OnDelivery(start.Add(tc.gap), 2*mtu)
			rtt.UpdateRTT(base+tc.extra, 0)
			c.OnDelivery(start.Add(tc.at), 128)
			if c.opening.acked != 5*mtu || c.opening.span != tc.gap {
				t.Fatal("control reply changed the delivery estimate")
			}
			now := start.Add(2500 * time.Millisecond)
			stats.BraidPathBulkEnd.Store(256)
			stats.BraidPathPaceEnd.Store(int64(now.Add(2 * base)))
			c.OnPacketSent(now, 1, mtu, true)
			if got := c.GetCongestionWindow(); got != tc.want*mtu {
				t.Fatalf("window %d, want %d", got, tc.want*mtu)
			}
		})
	}
}

func TestBraidPathBusyStartup(t *testing.T) {
	const mtu = 1200
	var rtt utils.RTTStats
	var stats utils.ConnectionStats
	c := NewRenoSender(&rtt, &stats, mtu, nil)
	c.congestionWindow = 32 * mtu
	check := func(flight, packets protocol.ByteCount) {
		t.Helper()
		if inc := c.startupIncrement(flight * mtu); inc != packets*mtu {
			t.Fatalf("flight %d, cwnd %d: increment %d, want %d", flight, c.congestionWindow, inc, packets*mtu)
		}
	}
	rtt.UpdateRTT(96*time.Millisecond, 0)
	stats.BraidPathBulkEnd.Store(90)
	check(32, 1)
	stats.BraidPathSessions.Store(1)
	check(7, 1)
	check(23, 4)
	check(24, 64)
	stats.PacketsSent.Store(90)
	check(32, 1)
	stats.BraidPathBulkEnd.Store(110)
	rtt.UpdateRTT(100*time.Millisecond, 0)
	check(32, 1)
	rtt.ResetForPathMigration()
	rtt.UpdateRTT(50*time.Millisecond, 0)
	check(15, 1)
	check(16, 2)
	check(24, 32)
	stats.PacketsSent.Store(110)
	stats.BraidPathPaceEnd.Store(int64(monotime.Now().Add(time.Second)))
	check(24, 1)
	c.bulk.saturated = 4_000_000 * bytesPerSecond
	check(24, 2)
	c.bulk = bulkDelivery{}
	stats.BraidPathPaceEnd.Store(0)
	stats.PacketsSent.Store(90)
	rtt.UpdateRTT(61*time.Millisecond, 0)
	if got := c.startupIncrement(32 * mtu); got != mtu/32 {
		t.Fatalf("queued medium opening grew by %d", got)
	}
	rtt.ResetForPathMigration()
	rtt.UpdateRTT(16*time.Millisecond, 0)
	check(32, 1)
	rtt.UpdateRTT(18*time.Millisecond, 0)
	check(32, 1)
	rtt.UpdateRTT(19*time.Millisecond, 0)
	if got := c.startupIncrement(32 * mtu); got != mtu/32 {
		t.Fatalf("queued short opening grew by %d", got)
	}
	check(7, 1)
	stats.BraidPathSessions.Store(0)
	check(32, 1)
	stats.BraidPathSessions.Store(1)
	rtt.ResetForPathMigration()
	rtt.UpdateRTT(84*time.Millisecond, 0)
	check(32, 64)
	rtt.UpdateRTT(86500*time.Microsecond, 0)
	check(32, 4)
	c.congestionWindow = 382 * mtu
	check(382, 2)
	c.congestionWindow = 384 * mtu
	check(384, 1)
	c.congestionWindow = 64 * mtu
	c.largestSentAtLastCutback = 17
	check(64, 1)
	rtt.ResetForPathMigration()
	rtt.UpdateRTT(2*time.Millisecond, 0)
	check(32, 1)
	rtt.UpdateRTT(2600*time.Microsecond, 0)
	if got := c.startupIncrement(32 * mtu); got != mtu/64 {
		t.Fatalf("queued startup grew by %d bytes, want %d", got, mtu/64)
	}
	check(7, 1)
	stats.BraidPathSessions.Store(0)
	check(32, 1)
}

func TestBraidPathCongestionAvoidance(t *testing.T) {
	const mtu = 1400
	var rtt utils.RTTStats
	var stats utils.ConnectionStats
	c := NewRenoSender(&rtt, &stats, mtu, nil)
	c.slowStartThreshold = 32 * mtu
	check := func(packets, want uint64) {
		t.Helper()
		c.congestionWindow = protocol.ByteCount(packets * mtu)
		if got := c.acksPerIncrement(); got != want {
			t.Fatalf("window %d packets: got %d ACKs per increment, want %d", packets, got, want)
		}
	}
	rtt.UpdateRTT(2*time.Millisecond, 0)
	check(512, 512)
	stats.BraidPathSessions.Store(1)
	check(63, 63)
	check(64, 32)
	check(513, 65)
	check(512, 64)
	for i := protocol.PacketNumber(1); i <= 64; i++ {
		c.OnPacketAcked(i, 512*mtu)
	}
	if c.congestionWindow != 513*mtu {
		t.Fatal("expected exactly one increment")
	}
	c.largestSentPacketNumber = 256
	c.OnCongestionEvent(65)
	cut := c.congestionWindow
	for i := protocol.PacketNumber(66); i < 256; i++ {
		c.OnPacketAcked(i, cut)
	}
	if cut >= 513*mtu || c.congestionWindow != cut {
		t.Fatal("must cut on loss and hold during recovery")
	}
	c.undoState.Reset()
	stats.BraidPathSessions.Store(0)
	check(512, 512)
	stats.BraidPathSessions.Store(1)
	rtt.UpdateRTT(6*time.Millisecond, 0)
	check(512, 512)
	rtt.UpdateRTT(20*time.Millisecond, 0)
	rtt.UpdateRTT(2*time.Millisecond, 0)
	check(512, 512)
	rtt.ResetForPathMigration()
	rtt.UpdateRTT(10*time.Millisecond, 0)
	check(63, 63)
	check(64, 4)
	check(512, 4)
	check(513, 5)
	rtt.UpdateRTT(13*time.Millisecond, 0)
	check(512, 4)
	// A single slow ACK stops the probe. A fast one cannot
	// restart it while the smoothed delay is still elevated.
	rtt.UpdateRTT(14*time.Millisecond, 0)
	check(512, 512)
	rtt.UpdateRTT(60*time.Millisecond, 0)
	rtt.UpdateRTT(10*time.Millisecond, 0)
	check(512, 512)
	rtt.ResetForPathMigration()
	rtt.UpdateRTT(15*time.Millisecond, 0)
	rtt.UpdateRTT(19*time.Millisecond, 0)
	check(512, 512)
	rtt.ResetForPathMigration()
	rtt.UpdateRTT(30*time.Millisecond, 0)
	check(64, 3)
	check(512, 4)
	rtt.UpdateRTT(33*time.Millisecond, 0)
	check(512, 512)
	rtt.ResetForPathMigration()
	rtt.UpdateRTT(80*time.Millisecond, 0)
	check(513, 5)
	rtt.UpdateRTT(86*time.Millisecond, 0)
	check(512, 512)

	rtt.ResetForPathMigration()
	rtt.UpdateRTT(60*time.Millisecond, 0)
	check(32, 32)
	c.largestSentPacketNumber = 320
	c.OnCongestionEvent(257)
	check(11, 11)
	check(12, 6)
	check(63, 6)
	rtt.UpdateRTT(62*time.Millisecond, 0)
	check(32, 32)

	rtt.ResetForPathMigration()
	rtt.UpdateRTT(10*time.Millisecond, 0)
	check(11, 11)
	check(12, 6)
	check(63, 6)
	if c.batchLimited(3 * mtu) {
		t.Fatal("small flights cannot borrow extra batch slack")
	}
	rtt.UpdateRTT(12*time.Millisecond, 0)
	check(32, 6)
	rtt.UpdateRTT(12*time.Millisecond+time.Microsecond, 0)
	check(32, 32)
	rtt.ResetForPathMigration()
	rtt.UpdateRTT(5*time.Millisecond, 0)
	check(32, 6)
	rtt.UpdateRTT(6500*time.Microsecond, 0)
	check(32, 32)
	rtt.ResetForPathMigration()
	rtt.UpdateRTT(3*time.Millisecond, 0)
	check(32, 32)
}

func TestShortBulkBurstCredit(t *testing.T) {
	const mtu = 1200
	now := monotime.Now()
	var r utils.RTTStats
	var stats utils.ConnectionStats
	c := NewRenoSender(&r, &stats, mtu, nil)
	check := func(rtt time.Duration, credit, want protocol.ByteCount) {
		t.Helper()
		r.ResetForPathMigration()
		r.UpdateRTT(rtt, 0)
		c.pacer.budgetAtLastSent = credit
		c.boundBurst(now, mtu, 1)
		if got := c.pacer.budgetAtLastSent; got != want {
			t.Fatalf("RTT %v: credit %d, want %d", rtt, got, want)
		}
	}
	stats.BraidPathPaceEnd.Store(int64(now.Add(time.Second)))
	check(6*time.Millisecond, 10*mtu, 10*mtu)
	stats.BraidPathSessions.Store(1)
	check(3*time.Millisecond, 10*mtu, 10*mtu)
	check(6*time.Millisecond, 10*mtu, 5*mtu)
	check(16*time.Millisecond, 10*mtu, 5*mtu)
	check(17*time.Millisecond, 10*mtu, 10*mtu)
	check(6*time.Millisecond, mtu, mtu)
	stats.BraidPathPaceEnd.Store(int64(now))
	check(6*time.Millisecond, 10*mtu, 10*mtu)
}

func TestBulkLossKeepsRenoRecoveryAndSpuriousUndo(t *testing.T) {
	const mtu = 1200
	const base = 32 * time.Millisecond
	var r utils.RTTStats
	var stats utils.ConnectionStats
	r.UpdateRTT(base, 0)
	stats.BraidPathSessions.Store(1)
	stats.BraidPathPaceEnd.Store(int64(monotime.Now().Add(time.Second)))
	c := NewRenoSender(&r, &stats, mtu, nil)
	c.congestionWindow = 200 * mtu
	c.largestSentPacketNumber = 200
	c.bulk.resumeUntil = monotime.Now().Add(base)
	c.OnPacketLost(155)
	if c.bulk.resumeUntil != 0 {
		t.Fatal("kept a pause after loss")
	}
	cut := c.congestionWindow
	if cut != 140*mtu || !c.batchLimited(cut/3) || c.batchLimited(cut/3+1) {
		t.Fatalf("first cut or delivery batch changed: %d", cut)
	}
	c.OnPacketAcked(199, cut)
	if c.congestionWindow != cut {
		t.Fatal("grew during recovery")
	}
	c.largestSentPacketNumber = 270
	c.OnPacketAcked(210, cut)
	if c.congestionWindow != cut+mtu {
		t.Fatal("clear post-recovery ACK did not earn one packet")
	}
	previous := c.congestionWindow
	c.OnPacketLost(225)
	if got := c.congestionWindow; got != previous*95/100 {
		t.Fatalf("unexpected repeat cut %d", got)
	}
	c.OnPacketLost(226)
	c.OnSpuriousLoss(225)
	if c.congestionWindow >= previous {
		t.Fatal("undid a real loss")
	}
	c.OnSpuriousLoss(226)
	if c.congestionWindow != previous || c.clearRefill(base) {
		t.Fatal("undo did not restore the pre-loss state")
	}
}

func TestMediumBulkSpacedLossGroups(t *testing.T) {
	const mtu = 1200
	const base = 30 * time.Millisecond
	for _, tc := range []struct {
		lost, sent protocol.PacketNumber
		delay      time.Duration
		factor     float64
	}{
		{4, 400, 0, 0.85},
		{6, 600, 0, 0.85},
		{4, 399, 0, renoBeta},
		{7, 700, 0, renoBeta},
		{4, 500, 6 * time.Millisecond, renoBeta},
	} {
		var stats utils.ConnectionStats
		var rtt utils.RTTStats
		rtt.UpdateRTT(base, 0)
		stats.BraidPathSessions.Store(1)
		stats.BraidPathPaceEnd.Store(int64(monotime.Now().Add(time.Second)))
		c := NewRenoSender(&rtt, &stats, mtu, nil)
		c.congestionWindow = 400 * mtu
		c.largestSentPacketNumber = 400
		for pn := protocol.PacketNumber(100); pn < 100+tc.lost; pn++ {
			c.OnPacketLost(pn)
		}
		c.largestSentPacketNumber += tc.sent
		c.OnPacketAcked(430, c.congestionWindow)
		if c.clearRefill(base) {
			t.Fatal("a group of losses earned accelerated growth")
		}
		rtt.UpdateRTT(base+tc.delay, 0)
		want := protocol.ByteCount(float64(c.congestionWindow) * tc.factor)
		c.OnPacketLost(460)
		if c.congestionWindow != want {
			t.Fatalf("%+v: got %d, want %d", tc, c.congestionWindow, want)
		}
	}
}

func TestLongBulkSparseLoss(t *testing.T) {
	const base = 96 * time.Millisecond
	const mtu = 1200
	for _, queued := range []bool{false, true} {
		var stats utils.ConnectionStats
		var rtt utils.RTTStats
		rtt.UpdateRTT(base, 0)
		stats.BraidPathSessions.Store(1)
		stats.BraidPathPaceEnd.Store(int64(monotime.Now().Add(time.Second)))
		c := NewRenoSender(&rtt, &stats, mtu, nil)
		c.congestionWindow = 400 * mtu
		c.largestSentPacketNumber = 400
		c.OnPacketLost(130)
		if c.congestionWindow != 280*mtu || c.clearRefill(base) || c.lossEnd.Sub(monotime.Now()) > 800*time.Millisecond {
			t.Fatalf("unexpected first loss, window %d", c.congestionWindow)
		}
		c.largestSentPacketNumber = 710
		c.OnPacketAcked(430, c.congestionWindow)
		before := c.congestionWindow
		want := before * 95 / 100
		if queued {
			rtt.UpdateRTT(base+18*time.Millisecond, 0)
			want = protocol.ByteCount(float64(before) * renoBeta)
		}
		c.OnPacketLost(460)
		if c.congestionWindow != want {
			t.Fatalf("queued %v, got %d, want %d", queued, c.congestionWindow, want)
		}
	}
}

func TestLongBulkRefillNeedsClearFlight(t *testing.T) {
	const base = 96 * time.Millisecond
	const mtu = 1200
	for _, test := range []string{"clear", "delayed", "expired", "CE", "other-handler", "large"} {
		t.Run(test, func(t *testing.T) {
			var stats utils.ConnectionStats
			var rtt utils.RTTStats
			rtt.UpdateRTT(base, 0)
			stats.BraidPathSessions.Store(1)
			stats.BraidPathPaceEnd.Store(int64(monotime.Now().Add(time.Second)))
			c := NewRenoSender(&rtt, &stats, mtu, nil)
			c.congestionWindow = 1600 * mtu
			c.largestSentPacketNumber = 1600
			c.OnPacketLost(1500)
			c.OnPacketAcked(1599, c.congestionWindow)
			if c.congestionWindow != 1120*mtu || !c.inRecovery() {
				t.Fatalf("first loss or recovery changed, window %d", c.congestionWindow)
			}
			if c.acksPerIncrement() == 1 {
				t.Fatal("used fast refill before RTT stabilized")
			}
			for range 32 {
				rtt.UpdateRTT(base, 0)
			}
			switch test {
			case "delayed":
				rtt.UpdateRTT(base+3*time.Millisecond, 0)
			case "expired":
				c.lossEnd = monotime.Now().Add(-base)
			case "CE":
				c.OnCongestionEvent(1510)
			case "other-handler":
				stats.BraidPathSessions.Store(0)
			case "large":
				c.congestionWindow = 1800 * mtu
			}
			if (c.acksPerIncrement() == 1) != (test == "clear") {
				t.Fatal("unexpected refill speed")
			}
			c.largestSentPacketNumber = 2200
			c.OnPacketAcked(1650, c.congestionWindow)
			before := c.congestionWindow
			want := protocol.ByteCount(float64(before) * renoBeta)
			if test == "clear" {
				want = protocol.ByteCount(float64(before) * 0.95)
			}
			c.OnPacketLost(1700)
			if c.congestionWindow != want {
				t.Fatalf("repeat loss got %d, want %d", c.congestionWindow, want)
			}
		})
	}
}

func TestSparseLossExceptions(t *testing.T) {
	const mtu = 1200
	const base = 12 * time.Millisecond
	for _, test := range []string{"regular", "CE", "same-flight-CE", "burst", "queued", "expired", "idle", "close"} {
		t.Run(test, func(t *testing.T) {
			var r utils.RTTStats
			var stats utils.ConnectionStats
			r.UpdateRTT(base, 0)
			stats.BraidPathSessions.Store(1)
			stats.BraidPathPaceEnd.Store(int64(monotime.Now().Add(time.Second)))
			c := NewRenoSender(&r, &stats, mtu, nil)
			c.congestionWindow = 200 * mtu
			c.largestSentPacketNumber = 200
			c.OnPacketLost(140)
			switch test {
			case "regular":
				stats.BraidPathSessions.Store(0)
			case "same-flight-CE":
				c.OnCongestionEvent(150)
			case "burst":
				for i := protocol.PacketNumber(141); i <= 143; i++ {
					c.OnPacketLost(i)
				}
			case "queued":
				r.UpdateRTT(2*base, 0)
			case "expired":
				c.lossEnd = monotime.Now().Add(-base)
			case "idle":
				stats.BraidPathPaceEnd.Store(0)
			}
			if test != "CE" && test != "close" && c.clearRefill(base) {
				t.Fatal("unexpected refill")
			}
			before := c.congestionWindow
			c.largestSentPacketNumber = 270
			if test == "close" {
				c.largestSentPacketNumber = 263
			}
			if test == "CE" {
				c.OnCongestionEvent(232)
			} else {
				c.OnPacketLost(232)
			}
			if c.congestionWindow != protocol.ByteCount(float64(before)*renoBeta) {
				t.Fatal("weakened the Reno response")
			}
			if test == "CE" && c.lossEnd != 0 {
				t.Fatal("ECN must revoke loss recovery")
			}
		})
	}
}

func TestBulkRefillAfterLoss(t *testing.T) {
	const mtu = 1200
	var rtt utils.RTTStats
	var stats utils.ConnectionStats
	c := NewRenoSender(&rtt, &stats, mtu, nil)
	rtt.UpdateRTT(84*time.Millisecond, 0)
	for range 32 {
		rtt.UpdateRTT(92*time.Millisecond, 0)
	}
	stats.BraidPathSessions.Store(1)
	stats.BraidPathBulkEnd.Store(150)
	c.congestionWindow = 100 * mtu
	c.largestSentPacketNumber = 100
	if c.bulkRefill() {
		t.Fatal("accelerated without a loss")
	}
	c.OnCongestionEvent(80)
	cut := c.congestionWindow
	c.OnPacketAcked(90, cut)
	if cut >= 100*mtu || c.congestionWindow != cut {
		t.Fatal("must respect the original cut and recovery flight")
	}
	if c.acksPerIncrement() != 2 || !c.batchLimited(cut/3) || c.batchLimited(cut/3+1) {
		t.Fatal("busy download missing its bounded refill")
	}
	stats.PacketsSent.Store(150)
	if c.bulkRefill() {
		t.Fatal("continued after the initial bulk flight")
	}
	stats.BraidPathPaceEnd.Store(int64(monotime.Now().Add(time.Second)))
	if !c.bulkRefill() {
		t.Fatal("missing refill during ongoing transfer")
	}
	stats.BraidPathSessions.Store(0)
	if c.bulkRefill() {
		t.Fatal("affected an unrelated connection")
	}
	stats.BraidPathSessions.Store(1)
	rtt.UpdateRTT(106*time.Millisecond, 0)
	if c.bulkRefill() {
		t.Fatal("ignored growing queue")
	}
}

func TestBraidPathEarlyHyStartExit(t *testing.T) {
	const mtu = 1400
	var rtt utils.RTTStats
	var stats utils.ConnectionStats
	c := NewRenoSender(&rtt, &stats, mtu, nil)
	c.congestionWindow = 48 * mtu
	rtt.UpdateRTT(84*time.Millisecond, 0)
	// The handshake was faster than the first flight. Let HyStart
	// exit normally and wait for the new ACK timing to settle.
	for range hybridStartMinSamples {
		rtt.UpdateRTT(104*time.Millisecond, 0)
		c.MaybeExitSlowStart()
	}
	if c.inSlowStart() {
		t.Fatal("expected normal HyStart exit")
	}
	for range 48 {
		rtt.UpdateRTT(104*time.Millisecond, 0)
	}
	if c.acksPerIncrement() != 48 {
		t.Fatal("changed growth for an ordinary HTTP connection")
	}
	stats.BraidPathSessions.Store(1)
	if c.acksPerIncrement() != 3 || c.batchLimited(4*mtu) {
		t.Fatal("expected a busy flight probe without extra slack")
	}
	c.congestionWindow = 512 * mtu
	if c.acksPerIncrement() != 2 {
		t.Fatal("expected bounded refill after growing past the exit range")
	}
	c.congestionWindow = 1025 * mtu
	if c.acksPerIncrement() != 5 {
		t.Fatal("refill must not add more than 256 packets per window")
	}
	c.congestionWindow = 48 * mtu
	rtt.UpdateRTT(106*time.Millisecond, 0)
	if c.acksPerIncrement() != 48 {
		t.Fatal("a late ACK must stop the probe")
	}
	c.largestSentPacketNumber = 64
	c.OnCongestionEvent(1)
	for range 48 {
		rtt.UpdateRTT(104*time.Millisecond, 0)
	}
	if c.acksPerIncrement() != uint64(c.congestionWindow/mtu) {
		t.Fatal("a cutback must disable the early exit probe")
	}
}

func TestBulkWindowAfterDelayedOpeningFlight(t *testing.T) {
	const mtu = 1200
	var rtt utils.RTTStats
	var stats utils.ConnectionStats
	c := NewRenoSender(&rtt, &stats, mtu, nil)
	c.congestionWindow = 96 * mtu
	rtt.UpdateRTT(104*time.Millisecond, 0)
	for range hybridStartMinSamples {
		rtt.UpdateRTT(130*time.Millisecond, 0)
		c.MaybeExitSlowStart()
	}
	stats.BraidPathSessions.Store(1)
	stats.BraidPathPaceEnd.Store(int64(monotime.Now().Add(time.Second)))
	if c.inSlowStart() || c.bulkRefill() {
		t.Fatal("the delayed flight must stop growth")
	}
	for range 64 {
		rtt.UpdateRTT(114*time.Millisecond, 0)
	}
	// A batch can stop just short of filling a fresh window. Keep
	// growing after the first 320 packets, without another loss.
	for _, test := range []struct {
		packets protocol.ByteCount
		acks    uint64
	}{{96, 3}, {321, 2}, {768, 3}} {
		c.congestionWindow = test.packets * mtu
		if !c.batchLimited(c.congestionWindow / 4) {
			t.Fatalf("stalled after HyStart at %d packets", test.packets)
		}
		if got := c.acksPerIncrement(); got != test.acks {
			t.Fatalf("%d packets: got %d ACKs per increment, want %d", test.packets, got, test.acks)
		}
	}
	c.congestionWindow = 1<<20 + mtu
	if c.bulkRefill() {
		t.Fatal("the wider refill needs a shorter queue")
	}
	for range 64 {
		rtt.UpdateRTT(110*time.Millisecond, 0)
	}
	c.congestionWindow = 2 << 20
	if !c.batchLimited(c.congestionWindow/4) || c.acksPerIncrement() != 7 {
		t.Fatal("a busy flight should still be refilling at 2 MiB")
	}
	c.congestionWindow += mtu
	if c.bulkRefill() {
		t.Fatal("extra batch room beyond 2 MiB")
	}
	c.congestionWindow = 1<<20 + mtu
	stats.BraidPathPaceEnd.Store(0)
	stats.BraidPathBulkEnd.Store(stats.PacketsSent.Load() + 128)
	if c.bulkRefill() {
		t.Fatal("an opening burst must not qualify for the wider refill")
	}
	c.congestionWindow = 512 * mtu
	stats.BraidPathBulkEnd.Store(0)
	if c.batchLimited(c.congestionWindow / 4) {
		t.Fatal("extra batch room after the bulk transfer")
	}
}

func TestBraidPathOpeningFlight(t *testing.T) {
	const mtu = 1400
	var rtt utils.RTTStats
	var stats utils.ConnectionStats
	c := NewRenoSender(&rtt, &stats, mtu, nil)
	rtt.UpdateRTT(96*time.Millisecond, 0)
	stats.BraidPathBulkEnd.Store(110)
	c.congestionWindow = 96 * mtu
	if c.isCwndLimited(24 * mtu) {
		t.Fatal("ordinary stream acquired extra opening credit")
	}
	stats.BraidPathSessions.Store(1)
	if !c.isCwndLimited(24*mtu) || c.isCwndLimited(23*mtu) {
		t.Fatal("opening probe needs a full batch in flight")
	}
	rtt.UpdateRTT(100*time.Millisecond, 0)
	if c.isCwndLimited(24 * mtu) {
		t.Fatal("a rising queue must end the opening allowance")
	}
}

func TestBraidPathBatchLimited(t *testing.T) {
	const mtu = 1400
	var rtt utils.RTTStats
	var stats utils.ConnectionStats
	c := NewRenoSender(&rtt, &stats, mtu, nil)
	c.slowStartThreshold = 32 * mtu
	c.congestionWindow = 512 * mtu
	limited := func(space protocol.ByteCount) bool {
		return c.isCwndLimited(c.congestionWindow - space)
	}
	const batch = protocol.MaxLargePacketBufferSize
	rtt.UpdateRTT(10*time.Millisecond, 0)
	if limited(batch) || !limited(3*mtu) {
		t.Fatal("ordinary connection must retain Reno's flight test")
	}
	stats.BraidPathSessions.Store(1)
	if !limited(batch) || limited(batch+1) {
		t.Fatal("expected at most one batch of headroom")
	}
	for i := protocol.PacketNumber(1); i <= 4; i++ {
		c.OnPacketAcked(i, c.congestionWindow-batch)
	}
	if c.congestionWindow != 513*mtu {
		t.Fatal("expected one increase for four qualifying packets")
	}
	c.congestionWindow = 128 * mtu
	if !limited(8*mtu) || limited(8*mtu+1) {
		t.Fatal("headroom must also be capped at a sixteenth of the window")
	}
	c.congestionWindow = 63 * mtu
	if limited(3*mtu + 1) {
		t.Fatal("no extra headroom below 64 packets")
	}
	c.congestionWindow = 128 * mtu
	rtt.UpdateRTT(14*time.Millisecond, 0)
	if limited(4 * mtu) {
		t.Fatal("slow ACK must disable the allowance immediately")
	}
	for _, base := range []time.Duration{3 * time.Millisecond, 17 * time.Millisecond} {
		rtt.ResetForPathMigration()
		rtt.UpdateRTT(base, 0)
		if limited(4 * mtu) {
			t.Fatalf("no extra headroom at %s", base)
		}
	}
	rtt.ResetForPathMigration()
	rtt.UpdateRTT(16*time.Millisecond, 0)
	if !limited(4 * mtu) {
		t.Fatal("expected allowance at upper RTT boundary")
	}
	stats.BraidPathSessions.Store(0)
	if limited(4 * mtu) {
		t.Fatal("allowance must end with the session")
	}
}

func TestBraidPathRefillAfterCut(t *testing.T) {
	const mtu = 1400
	var rtt utils.RTTStats
	var stats utils.ConnectionStats
	rtt.UpdateRTT(80*time.Millisecond, 0)
	stats.BraidPathSessions.Store(1)
	c := NewRenoSender(&rtt, &stats, mtu, nil)
	c.slowStartThreshold = 64 * mtu
	c.congestionWindow = 512 * mtu
	c.largestSentPacketNumber = 256
	c.OnCongestionEvent(100)
	cut := c.congestionWindow
	for i := protocol.PacketNumber(101); i <= 256; i++ {
		c.OnPacketAcked(i, cut)
	}
	if cut >= 512*mtu || c.congestionWindow != cut || c.numAckedPackets != 0 {
		t.Fatal("must cut and hold until recovery ends")
	}
	if !c.batchLimited(cut/8) || c.batchLimited(cut/8+1) {
		t.Fatal("refill slack must stop at an eighth of a flight")
	}
	c.OnPacketAcked(257, cut-cut/8)
	c.OnPacketAcked(258, cut-cut/8)
	if c.congestionWindow != cut+mtu {
		t.Fatal("expected a faster refill after recovery")
	}
	rtt.UpdateRTT(84*time.Millisecond, 0)
	if c.acksPerIncrement() != 3 || c.batchLimited(cut/8) {
		t.Fatal("queue should restore the normal long-path probe")
	}
	rtt.UpdateRTT(80*time.Millisecond, 0)
	c.congestionWindow = 512 * mtu
	if c.acksPerIncrement() != 4 || c.batchLimited(cut/8) {
		t.Fatal("refill must stop at the pre-cut window")
	}
	c.congestionWindow = cut
	stats.BraidPathSessions.Store(0)
	if c.acksPerIncrement() != uint64(cut/mtu) || c.batchLimited(cut/8) {
		t.Fatal("no refill after the last session closes")
	}
	stats.BraidPathSessions.Store(1)
	c = NewRenoSender(&rtt, &stats, mtu, nil)
	c.congestionWindow = 2048 * mtu
	c.largestSentPacketNumber = 512
	c.OnCongestionEvent(500)
	if !c.batchLimited(128<<10) || c.batchLimited((128<<10)+1) {
		t.Fatal("refill slack must be capped at 128 KiB")
	}
}

func TestBulkPacingAgesOnlySustainedDelay(t *testing.T) {
	const base = 80 * time.Millisecond
	var stats utils.ConnectionStats
	var rtt utils.RTTStats
	rtt.UpdateRTT(base, 0)
	c := NewRenoSender(&rtt, &stats, 1200, nil)
	c.congestionWindow = 2 << 20
	c.slowStartThreshold = c.congestionWindow
	now := monotime.Now()
	stats.BraidPathSessions.Store(1)
	stats.BraidPathPaceEnd.Store(int64(now.Add(5 * time.Second)))
	c.OnDelivery(now, 1200)
	flight := func(extra time.Duration) bandwidth {
		for range 48 {
			rtt.UpdateRTT(base+extra, 0)
		}
		now = now.Add(base)
		c.OnDelivery(now, 800000)
		return c.bulk.limit
	}
	rate := bandwidthFromDelta(800000, base)
	for range 7 {
		if flight(16*time.Millisecond) != rate*15/16 {
			t.Fatal("learned a queue before observing eight rounds")
		}
	}
	if flight(16*time.Millisecond) != rate*9/8 {
		t.Fatal("still cutting on a consistently longer route")
	}
	if flight(0) != rate*9/8 || flight(16*time.Millisecond) != rate*9/8*15/16 {
		t.Fatal("ignored a fresh lower RTT")
	}
	// The fresh minimum from round nine expires at round 24. Even
	// then, at least a quarter RTT of this delay must be drained.
	for round := 11; round <= 26; round++ {
		want := rate * 7 / 8
		if round >= 24 {
			want = rate * 15 / 16
		}
		if got := flight(40 * time.Millisecond); got != want {
			t.Fatal("absorbed more than a quarter RTT of queueing")
		}
	}
	now = now.Add(3 * base)
	c.OnDelivery(now, 1200)
	if flight(16*time.Millisecond) != rate*15/16 {
		t.Fatal("learned a longer route across an idle interval")
	}
}

func TestBulkGrowthAfterPersistentRouteChange(t *testing.T) {
	const base = 100 * time.Millisecond
	const longer = base + 60*time.Millisecond
	const mtu = 1200
	var rtt utils.RTTStats
	var stats utils.ConnectionStats
	c := NewRenoSender(&rtt, &stats, mtu, nil)
	c.congestionWindow = 144 * mtu
	rtt.UpdateRTT(base, 0)
	for range hybridStartMinSamples {
		rtt.UpdateRTT(longer, 0)
		c.MaybeExitSlowStart()
	}
	for range 64 {
		rtt.UpdateRTT(longer, 0)
	}
	now := monotime.Now()
	stats.BraidPathSessions.Store(1)
	stats.BraidPathPaceEnd.Store(int64(now.Add(5 * time.Second)))
	for range 8 {
		c.OnDelivery(now, 144*mtu)
		if c.bulkRefill() || c.acksPerIncrement() != 144 {
			t.Fatal("learned delay from the opening flight")
		}
		now = now.Add(base)
	}
	c.OnDelivery(now, 144*mtu)
	if !c.batchLimited(c.congestionWindow/4) || c.acksPerIncrement() != 1 {
		t.Fatal("early exit left an underfilled window on a longer route")
	}
	stats.BraidPathBulkEnd.Store(1000)
	if c.acksPerIncrement() != 1 {
		t.Fatal("opening burst masked a confirmed route change")
	}
	rtt.UpdateRTT(longer+6*time.Millisecond, 0)
	if c.acksPerIncrement() != 144 {
		t.Fatal("ignored a new queue above the learned floor")
	}
	stats.BraidPathBulkEnd.Store(0)
	for range 48 {
		rtt.UpdateRTT(longer, 0)
	}
	c.congestionWindow = 2048 * mtu
	if c.bulkRefill() || c.acksPerIncrement() != 16 {
		t.Fatal("a full flight must keep probing past 2 MiB without extra batch room")
	}
	stats.BraidPathPaceEnd.Store(0)
	if c.acksPerIncrement() != 2048 {
		t.Fatal("used stale RTT evidence outside a bulk transfer")
	}
	stats.BraidPathPaceEnd.Store(int64(now.Add(5 * time.Second)))
	rtt.UpdateRTT(longer+8*time.Millisecond, 0)
	if c.acksPerIncrement() != 2048 {
		t.Fatal("hid a new queue")
	}
	for range 48 {
		rtt.UpdateRTT(longer, 0)
	}
	c.largestSentPacketNumber = 256
	c.OnCongestionEvent(1)
	if c.bulkRefill() || c.acksPerIncrement() != uint64(c.congestionWindow/mtu) {
		t.Fatal("accelerated growth after a congestion event")
	}
}

// A smaller window normally drains a queue. Keep the measured minimum
// unless a stable, large delay survives that reduction without loss.
func TestBulkDelayAfterWindowDrain(t *testing.T) {
	const base = 100 * time.Millisecond
	for _, tc := range []struct {
		name        string
		extra       time.Duration
		loss, learn bool
	}{
		{"persistent step", 60 * time.Millisecond, false, true},
		{"shallow queue", 20 * time.Millisecond, false, false},
		{"after loss", 60 * time.Millisecond, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stats utils.ConnectionStats
			var rtt utils.RTTStats
			rtt.UpdateRTT(base, 0)
			for range 64 {
				rtt.UpdateRTT(base+tc.extra, 0)
			}
			c := NewRenoSender(&rtt, &stats, 1200, nil)
			c.congestionWindow = 384000
			c.slowStartThreshold = c.congestionWindow
			c.hybridSlowStart.hystartFound = true
			if tc.loss {
				c.largestSentAtLastCutback = 1
			}
			now := monotime.Now()
			stats.BraidPathSessions.Store(1)
			stats.BraidPathPaceEnd.Store(int64(now.Add(4 * base)))
			c.OnDelivery(now, 1200)
			c.OnDelivery(now.Add(base), 210000)
			if c.congestionWindow > 336000 || c.routeFloor(base) != base {
				t.Fatal("first high sample must drain the window before learning")
			}
			c.OnDelivery(now.Add(2*base), 180000)
			if (c.routeFloor(base) > base) != tc.learn {
				t.Fatalf("unexpected route floor %v", c.routeFloor(base))
			}
			if fast := c.acksPerIncrement() == 1 && c.bulk.limit == 0; fast != tc.learn {
				t.Fatalf("unexpected refill: ack interval %d, limit %d", c.acksPerIncrement(), c.bulk.limit)
			}
			for range 64 {
				rtt.UpdateRTT(base, 0)
			}
			c.OnDelivery(now.Add(3*base), 180000)
			if c.routeFloor(base) != base {
				t.Fatal("new lower sample did not restore the floor")
			}
		})
	}
}

func TestBulkRecoveryUsesDeliveryAfterCapacityDrop(t *testing.T) {
	const mtu = 1200
	const base = 100 * time.Millisecond
	for _, tt := range []struct {
		name    string
		losses  int
		extra   time.Duration
		packets protocol.ByteCount
		want    protocol.ByteCount
	}{
		{"capacity drop", 32, 60 * time.Millisecond, 80, 180},
		{"isolated loss", 1, 60 * time.Millisecond, 80, 0},
		{"short queue", 32, 10 * time.Millisecond, 80, 0},
		{"small sample", 32, 60 * time.Millisecond, 16, 0},
		{"full rate", 32, 60 * time.Millisecond, 512, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var stats utils.ConnectionStats
			var rtt utils.RTTStats
			const initial = 2048 * mtu
			rtt.UpdateRTT(base, 0)
			for range 48 {
				rtt.UpdateRTT(base+tt.extra, 0)
			}
			c := NewRenoSender(&rtt, &stats, mtu, nil)
			c.slowStartThreshold, c.congestionWindow = initial, initial
			c.largestAckedPacketNumber, c.largestSentPacketNumber = 1, 2048
			now := monotime.Now()
			stats.BraidPathSessions.Store(1)
			stats.BraidPathPaceEnd.Store(int64(now.Add(2 * base)))
			c.OnDelivery(now, mtu)
			for i := range tt.losses {
				c.OnCongestionEvent(protocol.PacketNumber(2 + i))
			}
			want := c.congestionWindow
			if tt.want > 0 {
				want = tt.want * mtu
			}
			c.OnDelivery(now.Add(base/2), tt.packets*mtu)
			if c.congestionWindow != want || c.slowStartThreshold != want || !c.inRecovery() {
				t.Fatalf("recovery window %d, threshold %d, want %d", c.congestionWindow, c.slowStartThreshold, want)
			}
			for i := range tt.losses {
				c.OnSpuriousLoss(protocol.PacketNumber(2 + i))
			}
			if c.congestionWindow != initial || c.slowStartThreshold != initial {
				t.Fatal("spurious reports did not restore the original window")
			}
		})
	}
}

func TestPaceLargeOpeningFlight(t *testing.T) {
	var rtt utils.RTTStats
	var stats utils.ConnectionStats
	rtt.UpdateRTT(96*time.Millisecond, 0)
	c := NewRenoSender(&rtt, &stats, 1200, nil)
	c.congestionWindow = 512 << 10
	stats.BraidPathPaceEnd.Store(int64(monotime.Now().Add(time.Second)))
	check := func(expected bandwidth) {
		t.Helper()
		if rate := c.pacingRate(); rate != expected {
			t.Fatalf("got %d, want %d", rate, expected)
		}
	}
	check(2 * c.bandwidthEstimate())
	stats.BraidPathSessions.Store(1)
	check(c.bandwidthEstimate() * 5 / 4)
	rtt.UpdateRTT(18*time.Millisecond, 0)
	check(c.bandwidthEstimate() * 5 / 4)
	c.congestionWindow = mediumMinWindow
	check(c.bandwidthEstimate() * 5 / 4)
	c.congestionWindow--
	check(2 * c.bandwidthEstimate())
	c.congestionWindow = 512 << 10
	stats.BraidPathPaceEnd.Store(0)
	check(2 * c.bandwidthEstimate())
	stats.BraidPathPaceEnd.Store(int64(monotime.Now().Add(time.Second)))
	rtt.UpdateRTT(16*time.Millisecond, 0)
	check(c.bandwidthEstimate() * 5 / 4)
	c.congestionWindow = 127 * c.maxDatagramSize
	check(2 * c.bandwidthEstimate())
	c.congestionWindow += c.maxDatagramSize
	check(c.bandwidthEstimate() * 5 / 4)
	stats.BraidPathSessions.Store(0)
	check(2 * c.bandwidthEstimate())
	stats.BraidPathSessions.Store(1)
	rtt.UpdateRTT(8*time.Millisecond, 0)
	check(c.bandwidthEstimate() * 5 / 4)
	rtt.UpdateRTT(3*time.Millisecond, 0)
	check(2 * c.bandwidthEstimate())
}

func TestMediumProbeTracksBusyDeliveryOnlyBeforeACut(t *testing.T) {
	const base = 24 * time.Millisecond
	var rtt utils.RTTStats
	var stats utils.ConnectionStats
	rtt.UpdateRTT(base, 0)
	c := NewRenoSender(&rtt, &stats, 1200, nil)
	c.congestionWindow = 1 << 20
	stats.BraidPathSessions.Store(1)
	stats.BraidPathPaceEnd.Store(int64(monotime.Now().Add(time.Second)))
	opening := bandwidthFromDelta(768<<10, base)
	if rate := c.pacingRate(); rate != opening*3/4 {
		t.Fatalf("unmeasured opening: %d", rate)
	}
	c.bulk.saturated = opening
	if rate := c.pacingRate(); rate != opening*9/8 {
		t.Fatalf("measured opening: %d", rate)
	}
	c.bulk.saturated = 2 * opening
	if rate := c.pacingRate(); rate != c.bandwidthEstimate()*5/4 {
		t.Fatalf("exceeded ordinary pacing gain: %d", rate)
	}
	c.bulk.saturated = 0
	c.largestSentAtLastCutback = 1
	c.slowStartThreshold = c.congestionWindow
	if rate := c.openingPace(); rate != 0 {
		t.Fatalf("continued opening after a cut: %d", rate)
	}
}

func TestMediumOpeningSharesOnlyUnmeasuredService(t *testing.T) {
	const base = 26 * time.Millisecond
	var rtt utils.RTTStats
	var stats utils.ConnectionStats
	rtt.UpdateRTT(base, 0)
	c := NewRenoSender(&rtt, &stats, 1200, nil)
	c.congestionWindow = 1 << 20
	stats.BraidPathSessions.Store(1)
	now := monotime.Now()
	stats.BraidPathPaceEnd.Store(int64(now.Add(time.Second)))
	normal := c.pacingRate()
	stats.BraidPathSiteEnd.Store(int64(now.Add(2 * base)))
	if rate := c.pacingRate(); rate != normal/2 {
		t.Fatalf("opening used a full solo budget while serving a website: %d vs %d", rate, normal/2)
	}
	c.bulk.saturated = normal * 3 / 4
	if rate := c.pacingRate(); rate != c.bulk.saturated*9/8 {
		t.Fatalf("a busy round failed to raise the shared opening: %d", rate)
	}
	c.bulk.saturated = 0
	stats.BraidPathSiteEnd.Store(int64(now))
	if c.pacingRate() != normal {
		t.Fatal("expired website activity reduced the opening")
	}
}

func TestSharedOpeningKeepsItsPaceThroughOneClearBatch(t *testing.T) {
	const base = 20 * time.Millisecond
	const acked = 214_000
	var rtt utils.RTTStats
	var stats utils.ConnectionStats
	rtt.UpdateRTT(base, 0)
	now := monotime.Now()
	stats.BraidPathSessions.Store(1)
	stats.BraidPathPaceEnd.Store(int64(now.Add(time.Second)))
	stats.BraidPathSiteEnd.Store(int64(now.Add(time.Second)))
	stats.BytesSent.Store(512 << 10)
	c := NewRenoSender(&rtt, &stats, 1200, nil)
	c.congestionWindow = mediumOpening(base)
	c.OnDelivery(now, 1200)
	opening := c.pacingRate()
	c.OnDelivery(now.Add(base/2), acked)
	if pace := c.pacingRate(); pace != opening {
		t.Fatalf("first batch raised a shared opening from %d to %d", opening, pace)
	}
	c.OnDelivery(now.Add(base), acked)
	if pace := c.pacingRate(); pace <= opening || pace > opening*9/8 {
		t.Fatalf("unexpected first probe after a full round: %d", pace)
	}
}

func TestSharedOpeningWaitsForTwoDeliverySamplesOnAQueue(t *testing.T) {
	const base = 24 * time.Millisecond
	const acked = 240_000
	for _, previous := range []protocol.ByteCount{0, acked / 4, acked} {
		var rtt utils.RTTStats
		var stats utils.ConnectionStats
		rtt.UpdateRTT(base+4*time.Millisecond, 0)
		rtt.UpdateRTT(base, 0)
		now := monotime.Now()
		stats.BraidPathSessions.Store(1)
		stats.BraidPathPaceEnd.Store(int64(now.Add(4 * base)))
		stats.BraidPathSiteEnd.Store(int64(now.Add(2 * base)))
		stats.BytesSent.Store(512 << 10)
		c := NewRenoSender(&rtt, &stats, 1200, nil)
		c.congestionWindow = mediumOpening(base)
		c.OnDelivery(now, 1200)
		c.bulk.saturated = bandwidthFromDelta(previous, base/2)
		c.OnDelivery(now.Add(base/2), acked)
		want := bandwidthFromDelta(mediumOpening(base)*3/8, base)
		if previous == acked {
			want = bandwidthFromDelta(acked, base/2) * 9 / 8
		}
		if c.bulk.limit != want {
			t.Fatalf("previous %d, got %d, want %d", previous, c.bulk.limit, want)
		}
	}
}

func TestMediumOpeningPacesBusyFlightsWithQueue(t *testing.T) {
	const base = 36 * time.Millisecond
	const acked = 144_000 // exactly 8 MB/s per half-round
	service := bandwidthFromDelta(acked, base/2)
	steady := service * 9 / 8
	probe := service * 5 / 4
	for _, tt := range []struct {
		excess        time.Duration
		upload        uint64
		first, second protocol.ByteCount
		want          bandwidth
	}{
		{3 * time.Millisecond, 0, acked, acked, steady},
		{0, 0, acked, acked, 0},
		{time.Millisecond, 64 << 10, acked, acked, 0},
		{3 * time.Millisecond, 64 << 10, acked, acked, steady},
		{3 * time.Millisecond, 0, acked / 2, acked, 0},
		{5 * time.Millisecond, 64 << 10, acked / 2, acked, steady},
		{5 * time.Millisecond, 0, acked/2 - 1, acked, probe},
		{5 * time.Millisecond, 0, 0, acked, probe},
		{5 * time.Millisecond, 0, acked, acked / 4, 0},
		{5 * time.Millisecond, 64 << 10, 0, acked / 2, bandwidthFromDelta(256<<10, base) * 5 / 4},
	} {
		var rtt utils.RTTStats
		var stats utils.ConnectionStats
		rtt.UpdateRTT(base+tt.excess, 0)
		rtt.UpdateRTT(base, 0)
		now := monotime.Now()
		stats.BraidPathSessions.Store(1)
		stats.BraidPathPaceEnd.Store(int64(now.Add(4 * base)))
		stats.BytesSent.Store(512 << 10)
		c := NewRenoSender(&rtt, &stats, 1200, nil)
		c.congestionWindow = 400 << 10
		c.OnDelivery(now, 1200)
		c.bulk.saturated = bandwidthFromDelta(tt.first, base/2)
		stats.BytesReceived.Store(tt.upload)
		c.OnDelivery(now.Add(base/2), tt.second)
		if c.bulk.limit != tt.want {
			t.Errorf("%+v: limit %v, want %v", tt, c.bulk.limit, tt.want)
		}
	}
}

func TestMediumOpeningDrainsAtTargetBeforeProbing(t *testing.T) {
	const base = 36 * time.Millisecond
	const acked = 144_000
	var rtt utils.RTTStats
	var stats utils.ConnectionStats
	rtt.UpdateRTT(base, 0)
	for range 32 {
		rtt.UpdateRTT(base+4*time.Millisecond, 0)
	}
	now := monotime.Now()
	stats.BraidPathSessions.Store(1)
	stats.BraidPathPaceEnd.Store(int64(now.Add(4 * base)))
	c := NewRenoSender(&rtt, &stats, 1200, nil)
	c.congestionWindow = 400 << 10
	c.OnDelivery(now, 1200)
	c.OnDelivery(now.Add(base/2), acked)
	if want := bandwidthFromDelta(acked, base/2) * 31 / 32; c.bulk.limit != want {
		t.Fatalf("probed into a standing queue: %v, want %v", c.bulk.limit, want)
	}
}

func TestMediumOpeningKeepsPaceAcrossOneSlowHalfRound(t *testing.T) {
	const base = 36 * time.Millisecond
	var rtt utils.RTTStats
	var stats utils.ConnectionStats
	rtt.UpdateRTT(base+4*time.Millisecond, 0)
	rtt.UpdateRTT(base, 0)
	now := monotime.Now()
	stats.BraidPathSessions.Store(1)
	stats.BraidPathPaceEnd.Store(int64(now.Add(4 * base)))
	c := NewRenoSender(&rtt, &stats, 1200, nil)
	c.congestionWindow = 580 << 10
	c.OnDelivery(now, 1200)
	c.OnDelivery(now.Add(base/2), 164_000)
	const limit bandwidth = 77_000_000
	c.bulk.limit, c.bulk.busyRate = limit, 69_000_000
	c.OnDelivery(now.Add(base), 43_000)
	if c.bulk.limit != limit {
		t.Fatalf("a delayed ACK batch cleared a busy pace: %+v", c.bulk)
	}
	c.OnDelivery(now.Add(3*base/2), 43_000)
	if c.bulk.limit != 0 {
		t.Fatalf("kept the pace after two quiet half-rounds: %+v", c.bulk)
	}
}

func TestMediumOpeningReleasesATransientLimit(t *testing.T) {
	const base = 20 * time.Millisecond
	for _, tt := range []struct {
		cut, busy, large bool
		excess           time.Duration
		keep             bool
	}{
		{keep: false},
		{large: true, keep: true},
		{cut: true, keep: true},
		{busy: true, keep: true},
		{excess: 2 * time.Millisecond, keep: true},
	} {
		var rtt utils.RTTStats
		var stats utils.ConnectionStats
		rtt.UpdateRTT(base+tt.excess, 0)
		rtt.UpdateRTT(base, 0)
		stats.BraidPathSessions.Store(1)
		now := monotime.Now()
		stats.BraidPathPaceEnd.Store(int64(now.Add(4 * base)))
		c := NewRenoSender(&rtt, &stats, 1200, nil)
		c.congestionWindow = 280 << 10
		if tt.large {
			c.congestionWindow = 400 << 10
		}
		if tt.cut {
			c.largestSentAtLastCutback = 1
		}
		c.OnDelivery(now, 1200)
		c.OnDelivery(now.Add(base/2), 100_000)
		c.bulk.limit = bandwidthFromDelta(100_000, base/2)
		if tt.busy {
			c.bulk.busyRate = c.bulk.limit
		}
		c.OnDelivery(now.Add(base), 100_000)
		if (c.bulk.limit != 0) != tt.keep {
			t.Errorf("%+v: pace=%v", tt, c.bulk.limit)
		}
	}
}

func TestMediumRefillKeepsThePaceWhileWaitingForACKs(t *testing.T) {
	const mtu = 1200
	const base = 20 * time.Millisecond
	var rtt utils.RTTStats
	var stats utils.ConnectionStats
	rtt.UpdateRTT(base, 0)
	stats.BraidPathSessions.Store(1)
	stats.BraidPathPaceEnd.Store(int64(monotime.Now().Add(time.Second)))
	c := NewRenoSender(&rtt, &stats, mtu, nil)
	c.congestionWindow = 800 * mtu
	pace := c.bandwidthEstimate()
	c.bulk.limit = pace
	if c.startupIncrement(c.congestionWindow) <= 1 || c.pacingRate() != pace {
		t.Fatal("a delayed batch can stall a busy paced flight")
	}
	c.congestionWindow += c.congestionWindow / 8
	if c.startupIncrement(c.congestionWindow) != 1 || c.pacingRate() != pace {
		t.Fatal("renewal credit escaped its window or pacing limit")
	}
	c.congestionWindow = 800 * mtu
	c.largestSentAtLastCutback = 1
	if c.startupIncrement(c.congestionWindow) != 1 {
		t.Fatal("kept extra renewal credit after loss")
	}
}

func TestMediumPacingBoundsLateACKsAndExpires(t *testing.T) {
	const base = 20 * time.Millisecond
	var rtt utils.RTTStats
	var stats utils.ConnectionStats
	now := monotime.Now()
	stats.BraidPathSessions.Store(1)
	stats.BraidPathPaceEnd.Store(int64(now.Add(8 * base)))
	rtt.UpdateRTT(base, 0)
	c := NewRenoSender(&rtt, &stats, 1200, nil)
	c.congestionWindow = 1 << 20
	c.OnDelivery(now, 1200)
	c.OnDelivery(now.Add(base/2), 600_000)
	pace := bandwidthFromDelta(400_000, base/2)
	c.bulk.limit = pace
	// Delaying half a batch to the next ACK leaves the full round unchanged.
	stats.BraidPathReturnUS.Store(10_000)
	stats.BytesReceived.Add(64 << 10)
	c.OnDelivery(now.Add(base), 200_000)
	if c.bulk.limit < pace*15/16 || c.bulk.limit > pace*17/16 || c.bulk.reverse != base/6 {
		t.Fatalf("unbounded half-round: %+v", c.bulk)
	}
	// After two full, prompt intervals the old limit should no
	// longer hold a high-bandwidth path at its startup rate.
	c.OnDelivery(now.Add(3*base/2), 420_000)
	before := c.bulk.limit
	c.OnDelivery(now.Add(2*base), 440_000)
	if c.bulk.limit <= before*17/16 || c.bulk.limit > before*9/8 {
		t.Fatalf("unexpected refill after two clear intervals: %v -> %v", before, c.bulk.limit)
	}
	c.OnDelivery(now.Add(5*base), 1200)
	if c.bulk.limit != 0 || c.bulk.reverse != 0 || c.bulk.saturated != 0 {
		t.Fatalf("carried a busy sample over an idle interval: %+v", c.bulk)
	}
}

func TestMediumDownloadLeavesRoomForASecondProbe(t *testing.T) {
	const base = 30 * time.Millisecond
	const acked = 720_000
	now := monotime.Now()
	pace := bandwidthFromDelta(acked, base/2)
	probe := func(queued time.Duration, inbound uint64) (bandwidth, time.Duration) {
		var rtt utils.RTTStats
		var stats utils.ConnectionStats
		stats.BraidPathSessions.Store(1)
		stats.BraidPathPaceEnd.Store(int64(now.Add(8 * base)))
		rtt.UpdateRTT(base, 0)
		for range 64 {
			rtt.UpdateRTT(base+queued, 0)
		}
		c := NewRenoSender(&rtt, &stats, 1200, nil)
		c.congestionWindow = 2 << 20
		c.bulk = bulkDelivery{start: now, limit: pace, saturated: pace}
		stats.BytesReceived.Add(inbound)
		c.OnDelivery(now.Add(base/2), acked)
		return c.bulk.limit, rtt.SmoothedRTT() - base
	}
	// Use the observed delay, including the RTT filter's rounding.
	limited, delay := probe(1100*time.Microsecond, 0)
	// Two such increases must fit the remaining queue budget.
	if limited <= pace || 2*(limited-pace)*bandwidth(base) > pace*bandwidth(base/10-delay) {
		t.Fatalf("queued probe %v from %v", limited, pace)
	}
	if clear, _ := probe(time.Millisecond/2, 0); clear <= limited {
		t.Fatalf("held back a clear flight: %v", clear)
	}
	if duplex, _ := probe(1100*time.Microsecond, 64<<10); duplex <= limited {
		t.Fatalf("limited a concurrent upload: %v", duplex)
	}
}

func TestMediumOpeningToleratesOnlyHistoricalACKDelay(t *testing.T) {
	const base = 40 * time.Millisecond
	const mtu = 1200
	for _, delay := range []time.Duration{0, base / 8} {
		var stats utils.ConnectionStats
		var rtt utils.RTTStats
		rtt.UpdateRTT(base+7*time.Millisecond, 0)
		rtt.UpdateRTT(base, 0)
		rtt.UpdateRTT(base+delay, 0)
		if rtt.SmoothedRTT() < base+base/8 {
			t.Fatal("expected remaining admission delay")
		}
		now := monotime.Now()
		stats.BraidPathSessions.Store(1)
		stats.BraidPathPaceEnd.Store(int64(now.Add(4 * base)))
		stats.BytesSent.Store(96 << 10)
		c := NewRenoSender(&rtt, &stats, mtu, nil)
		want := c.congestionWindow
		c.OnDelivery(now, 3*mtu)
		c.OnDelivery(now.Add(time.Millisecond), 12*mtu)
		if delay == 0 {
			want = mediumOpening(base) / 4
		}
		if c.congestionWindow != want {
			t.Fatalf("latest delay %v, window %d want %d", delay, c.congestionWindow, want)
		}
	}
}

func TestMediumOpeningUsesOnlyAnInitialPromptDataTrain(t *testing.T) {
	const base = 32 * time.Millisecond
	const mtu = 1200
	const initial = 32 * mtu
	now := monotime.Now()
	for _, tc := range []struct {
		name                string
		gap                 time.Duration
		acked               protocol.ByteCount
		short, cut, delayed bool
		want                protocol.ByteCount
	}{
		{name: "prompt", gap: time.Millisecond, acked: 10 * mtu, want: mediumOpening(base) / 4},
		{name: "scaled", gap: 6 * time.Millisecond, acked: 10 * mtu, want: 128000},
		{name: "partial", gap: 100 * time.Microsecond, acked: 3 * mtu},
		{name: "slow", gap: 15 * time.Millisecond, acked: 10 * mtu, want: 51200},
		{name: "short", gap: time.Millisecond, acked: 10 * mtu, short: true},
		{name: "after loss", gap: time.Millisecond, acked: 10 * mtu, cut: true},
		{name: "interrupted train", gap: 3 * time.Millisecond, acked: 3 * mtu, delayed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stats utils.ConnectionStats
			var rtt utils.RTTStats
			rtt.UpdateRTT(base, 0)
			stats.BraidPathSessions.Store(1)
			stats.BraidPathPaceEnd.Store(int64(now.Add(4 * base)))
			stats.BytesSent.Store(64 << 10)
			stats.BraidPathShortOpening.Store(tc.short)
			c := NewRenoSender(&rtt, &stats, mtu, nil)
			c.congestionWindow = initial
			if tc.cut {
				c.largestSentAtLastCutback = 1
			}
			c.OnDelivery(now, 4*mtu)
			if tc.delayed {
				c.OnDelivery(now.Add(time.Millisecond), 6*mtu)
				rtt.UpdateRTT(base+base/10, 0)
				c.OnDelivery(now.Add(2*time.Millisecond), mtu)
				rtt.UpdateRTT(base, 0)
			}
			c.OnDelivery(now.Add(tc.gap), tc.acked)
			want := protocol.ByteCount(initial)
			if tc.want > 0 {
				want = tc.want
			}
			if got := c.GetCongestionWindow(); got != want {
				t.Fatalf("window %v, want %v", got, want)
			}
		})
	}
}

func TestPromptACKRequiresMeasuredDeliveryForTheBulkJump(t *testing.T) {
	const base = 30 * time.Millisecond
	const mtu = 1200
	var stats utils.ConnectionStats
	var rtt utils.RTTStats
	rtt.UpdateRTT(base, 0)
	stats.BraidPathSessions.Store(1)
	stats.BraidPathBulkEnd.Store(128)
	stats.BraidPathPaceEnd.Store(int64(monotime.Now().Add(4 * base)))
	c := NewRenoSender(&rtt, &stats, mtu, nil)
	c.congestionWindow = 32 * mtu
	for _, rate := range []bandwidth{0, fastDelivery / 2, fastDelivery, 2 * fastDelivery} {
		c.bulk.saturated = rate
		got := c.mediumIncrement(30*mtu, base, 0)
		if (got > mtu) != (rate > fastDelivery) {
			t.Fatalf("delivery %d grew by %d bytes", rate, got)
		}
	}
}

func TestMediumRangeKeepsTheOpeningBoundWhileSlowACKsDrain(t *testing.T) {
	const base = 32 * time.Millisecond
	const mtu = 1200
	var stats utils.ConnectionStats
	var rtt utils.RTTStats
	rtt.UpdateRTT(base, 0)
	stats.BraidPathSessions.Store(1)
	stats.BraidPathPaceEnd.Store(int64(monotime.Now().Add(4 * base)))
	stats.BraidPathBulkEnd.Store(96)
	stats.PacketsSent.Store(128)
	c := NewRenoSender(&rtt, &stats, mtu, nil)
	c.congestionWindow = 64 * mtu
	rtt.UpdateRTT(base+base/5, 0)
	c.bulk.saturated = fastDelivery / 2
	if got := c.mediumIncrement(60*mtu, base, base/5); got != mtu/64 {
		t.Fatalf("late ACK grew the next range by %d", got)
	}
	rtt.UpdateRTT(base, 0)
	if got := c.mediumIncrement(60*mtu, base, 0); got != mtu {
		t.Fatalf("prompt ACK kept a drained range at %d", got)
	}
}

func TestMediumPacingDrainsTransientAndPersistentQueues(t *testing.T) {
	const base = 36 * time.Millisecond
	var rtt utils.RTTStats
	var stats utils.ConnectionStats
	rtt.UpdateRTT(base, 0)
	now := monotime.Now()
	stats.BraidPathSessions.Store(1)
	stats.BraidPathPaceEnd.Store(int64(now.Add(4 * base)))
	c := NewRenoSender(&rtt, &stats, 1200, nil)
	c.congestionWindow = 3 << 20
	const acked = 340_000
	pace := bandwidthFromDelta(1_080_000, base/2)
	c.OnDelivery(now, 1200)
	c.OnDelivery(now.Add(base/2), acked)
	c.bulk.limit = pace
	for range 32 {
		rtt.UpdateRTT(base+base/2, 0)
	}
	c.OnDelivery(now.Add(base), acked)
	if c.bulk.limit != pace*3/4 {
		t.Fatalf("cut straight to delayed ACK rate: %v", c.bulk.limit)
	}
	c.OnDelivery(now.Add(3*base/2), acked)
	if want := bandwidthFromDelta(acked, base/2) * 7 / 8; c.bulk.limit != want {
		t.Fatalf("did not follow sustained capacity drop: %v, want %v", c.bulk.limit, want)
	}
}

func TestMediumPaceOutlivesDispatchOnlyDuringDelivery(t *testing.T) {
	const base = 32 * time.Millisecond
	var rtt utils.RTTStats
	var stats utils.ConnectionStats
	rtt.UpdateRTT(base, 0)
	now := monotime.Now()
	c := NewRenoSender(&rtt, &stats, 1200, nil)
	stats.BraidPathSessions.Store(1)
	stats.BraidPathPaceEnd.Store(int64(now.Add(-base)))
	stats.BraidPathBulkWrites.Store(1)
	c.bulk.start = now.Add(-base / 2)
	if !c.bulkActive(now) || c.bulkActive(now.Add(2*base)) {
		t.Fatal("expected fresh delivery to extend the pace until idle")
	}
	stats.BraidPathSessions.Store(0)
	if c.bulkActive(now) {
		t.Fatal("detached path kept pacing")
	}
	stats.BraidPathSessions.Store(1)
	stats.BraidPathBulkWrites.Store(0)
	if c.bulkActive(now) {
		t.Fatal("ordinary HTTP/3 traffic extended an expired transfer")
	}
}

func TestSharedServiceCanRiseAfterTwoPromptBatches(t *testing.T) {
	const base = 30 * time.Millisecond
	const limit bandwidth = 64_000_000
	const acked = 120_000
	for _, overlap := range []bool{false, true} {
		var rtt utils.RTTStats
		var stats utils.ConnectionStats
		rtt.UpdateRTT(base, 0)
		now := monotime.Now()
		stats.BraidPathSessions.Store(1)
		stats.BraidPathPaceEnd.Store(int64(now.Add(5 * base)))
		stats.BraidPathSiteEnd.Store(int64(now.Add(4 * base)))
		c := NewRenoSender(&rtt, &stats, 1200, nil)
		c.congestionWindow = mediumOpening(base)
		for range 64 {
			rtt.UpdateRTT(base+5*time.Millisecond, 0)
		}
		c.bulk = bulkDelivery{start: now, limit: limit, saturated: limit}
		c.OnDelivery(now.Add(base/2), acked)
		if c.bulk.busyRate != limit {
			t.Fatalf("no standing queue: %+v", c.bulk)
		}
		if !overlap {
			stats.BraidPathSiteEnd.Store(int64(now.Add(base)))
		}
		for range 64 {
			rtt.UpdateRTT(base, 0)
		}
		c.OnDelivery(now.Add(base), acked)
		if c.bulk.busyRate == 0 {
			t.Fatal("one prompt batch released the service bound")
		}
		c.OnDelivery(now.Add(3*base/2), acked)
		if (c.bulk.busyRate != 0) != overlap {
			t.Fatalf("shared estimate expired incorrectly with overlap=%t: %+v", overlap, c.bulk)
		}
	}
}

func TestMediumPacingReleasesStaleServiceAfterOneClearRound(t *testing.T) {
	const base = 32 * time.Millisecond
	var rtt utils.RTTStats
	var stats utils.ConnectionStats
	rtt.UpdateRTT(base, 0)
	now := monotime.Now()
	c := NewRenoSender(&rtt, &stats, 1200, nil)
	stats.BraidPathSessions.Store(1)
	stats.BraidPathPaceEnd.Store(int64(now.Add(4 * base)))
	c.congestionWindow = 2 << 20
	c.largestSentAtLastCutback = 20
	c.largestAckedPacketNumber = 50
	const service bandwidth = 80_000_000
	c.bulk = bulkDelivery{start: now, limit: 120_000_000, saturated: service, busyRate: service, previousLow: base + base/4}
	c.OnDelivery(now.Add(base/2), 260_000)
	if c.bulk.busyRate == 0 || c.bulk.limit > 120_000_000*65/64 {
		t.Fatal("one prompt sample released the service bound")
	}
	prev := c.bulk.limit
	c.OnDelivery(now.Add(base), 250_000)
	if c.bulk.busyRate != 0 || c.bulk.limit <= prev*65/64 || c.bulk.limit > prev*5/4 {
		t.Fatalf("stale service limited a clear round: %+v", c.bulk)
	}
}

func TestBulkPacingDuringReceiverLimitedStartup(t *testing.T) {
	const base = 96 * time.Millisecond
	var rtt utils.RTTStats
	var stats utils.ConnectionStats
	now := monotime.Now()
	stats.BraidPathSessions.Store(1)
	stats.BraidPathPaceEnd.Store(int64(now.Add(6 * base)))
	rtt.UpdateRTT(base, 0)
	for range 48 {
		rtt.UpdateRTT(base+15*time.Millisecond, 0)
	}
	c := NewRenoSender(&rtt, &stats, 1200, nil)
	c.congestionWindow = 2 << 20
	stats.BytesSent.Store((1 << 20) - 1)
	c.OnDelivery(now, 1200)
	if c.bulk != (bulkDelivery{}) {
		t.Fatal("paced before the first MiB of a large opening")
	}
	stats.BytesSent.Add(1)
	c.OnDelivery(now, 1200)
	c.OnDelivery(now.Add(base), 1200000)
	want := bandwidthFromDelta(1200000, base) * 15 / 16
	if !c.inSlowStart() || c.bulk.limit != want {
		t.Fatalf("expected a metered slow start, got %d", c.bulk.limit)
	}
	c.OnDelivery(now.Add(2*base), 500000)
	if c.bulk.limit != want*15/16 {
		t.Fatal("compounded a pacing cut on partial delivery")
	}
	stats.BytesReceived.Add(32 << 10)
	prior := c.bulk.limit
	c.OnDelivery(now.Add(3*base), 500000)
	if c.bulk.limit != prior*31/32 {
		t.Fatal("missed an upload during a partial flight")
	}
	for range 48 {
		rtt.UpdateRTT(base+36*time.Millisecond, 0)
	}
	stats.BytesReceived.Add(32 << 10)
	c.OnDelivery(now.Add(4*base), 500000)
	if c.bulk.limit != bandwidthFromDelta(500000, base)*7/8 {
		t.Fatal("did not drain a deep queue to measured service")
	}
	// Once the queue drains, an ACK delayed by the upload must not
	// keep a clean download at the last cut for many more flights.
	for range 48 {
		rtt.UpdateRTT(base+2*time.Millisecond, 0)
	}
	stats.BytesReceived.Add(32 << 10)
	c.OnDelivery(now.Add(5*base), 650000)
	if c.bulk.limit != bandwidthFromDelta(650000, base)*5/4 {
		t.Fatal("did not resume pacing from fresh duplex delivery")
	}
}

func TestBulkPacingFollowsDeliveredBytes(t *testing.T) {
	const base = 80 * time.Millisecond
	var stats utils.ConnectionStats
	var rtt utils.RTTStats
	rtt.UpdateRTT(base, 0)
	for range 48 {
		rtt.UpdateRTT(base+14*time.Millisecond, 0)
	}
	c := NewRenoSender(&rtt, &stats, 1200, nil)
	c.congestionWindow = 2 << 20
	now := monotime.Now()
	stats.BraidPathSessions.Store(1)
	stats.BraidPathPaceEnd.Store(int64(now.Add(2 * time.Second)))
	feed := func(bytes protocol.ByteCount) {
		t.Helper()
		c.OnDelivery(now, 1200)
		c.OnDelivery(now.Add(base/2), bytes/2)
		if c.bulk.limit != 0 {
			t.Fatal("partial flight changed the pacing rate")
		}
		c.OnDelivery(now.Add(base), bytes/2)
	}
	feed(800000)
	if c.bulk.limit != 0 {
		t.Fatal("paced a slow-start flight")
	}
	c.slowStartThreshold = c.congestionWindow
	feed(800000)
	want := bandwidthFromDelta(800000, base) * 15 / 16
	if c.bulk.limit != want || c.pacingRate() != want {
		t.Fatalf("got limit %d and pace %d, want %d", c.bulk.limit, c.pacingRate(), want)
	}
	for range 48 {
		rtt.UpdateRTT(base+time.Millisecond, 0)
	}
	c.OnDelivery(now.Add(2*base), 400000)
	if c.bulk.limit != want {
		t.Fatal("a smaller delivery sample cut the rate again after the queue drained")
	}
	normal := c.bandwidthEstimate() * 5 / 4
	stats.BraidPathSessions.Store(0)
	if c.pacingRate() != normal {
		t.Fatal("paced a connection with no active session")
	}
	stats.BraidPathSessions.Store(1)
	stats.BraidPathPaceEnd.Store(int64(now))
	if c.pacingRate() != normal {
		t.Fatal("paced an unrelated transfer after the last bulk write")
	}
	c.OnDelivery(now.Add(3*base), 100)
	if c.bulk != (bulkDelivery{}) {
		t.Fatal("kept a stale rate")
	}
	for range 48 {
		rtt.UpdateRTT(base+14*time.Millisecond, 0)
	}
	stats.BraidPathPaceEnd.Store(int64(now.Add(2 * time.Second)))
	feed(120000)
	if c.bulk.limit != 0 {
		t.Fatal("paced a narrow flight twice")
	}
}

func TestClearOpeningPaceNeedsFullDelivery(t *testing.T) {
	const base = 78 * time.Millisecond
	const bytes = 800 << 10
	pace := bandwidthFromDelta(bytes, base)
	for _, test := range []string{"clean", "postStartup", "large", "partial", "late", "measured", "upload", "loss"} {
		t.Run(test, func(t *testing.T) {
			var stats utils.ConnectionStats
			var rtt utils.RTTStats
			now := monotime.Now()
			rtt.UpdateRTT(base, 0)
			c := NewRenoSender(&rtt, &stats, 1200, nil)
			stats.BraidPathSessions.Store(1)
			stats.BraidPathPaceEnd.Store(int64(now.Add(time.Second)))
			stats.BytesSent.Store(2 << 20)
			c.congestionWindow = bytes
			c.bulk = bulkDelivery{start: now, epoch: now, limit: pace, low: base, previousLow: base, initialWindow: bytes}
			n := protocol.ByteCount(bytes)
			switch test {
			case "postStartup":
				c.slowStartThreshold = bytes
			case "large":
				c.congestionWindow = 2 << 20
			case "partial":
				n /= 2
			case "late":
				rtt.UpdateRTT(base+4*time.Millisecond, 0)
			case "measured":
				c.bulk.saturated = pace
			case "upload":
				stats.BytesReceived.Store(128 << 10)
			case "loss":
				c.largestSentAtLastCutback = 1
				c.largestAckedPacketNumber = 2
			}
			c.OnDelivery(now.Add(base/2), n/2)
			c.OnDelivery(now.Add(base), n/2)
			strong := test == "clean" || test == "postStartup"
			if (strong && c.bulk.limit != pace*11/8) || (!strong && c.bulk.limit > pace*5/4) ||
				(test == "large" && c.bulk.limit != pace*5/4) {
				t.Fatalf("unexpected probe gain %.3f", float64(c.bulk.limit)/float64(pace))
			}
		})
	}
}

func TestLargeOpeningNeedsPromptDeliveryOfTheWindow(t *testing.T) {
	const base = 100 * time.Millisecond
	const window = 4 << 20
	const flight = window * 7 / 8
	pace := bandwidthFromDelta(flight, base)
	for _, early := range []protocol.ByteCount{flight / 2, window * 3 / 4} {
		var stats utils.ConnectionStats
		var rtt utils.RTTStats
		now := monotime.Now()
		rtt.UpdateRTT(base, 0)
		c := NewRenoSender(&rtt, &stats, 1200, nil)
		stats.BraidPathSessions.Store(1)
		stats.BraidPathPaceEnd.Store(int64(now.Add(time.Second)))
		stats.BytesSent.Store(12 << 20)
		c.congestionWindow = window
		c.bulk = bulkDelivery{start: now, epoch: now, limit: pace, low: base, previousLow: base}
		c.OnDelivery(now.Add(7*base/8), early)
		c.OnDelivery(now.Add(base), flight-early)
		want := pace * 5 / 4
		if early >= window*3/4 {
			want = pace * 11 / 8
		}
		if c.bulk.limit != want {
			t.Fatalf("early=%d, pace=%d, want %d", early, c.bulk.limit, want)
		}
	}
}

func TestBusyOpeningLeavesRoomForDelayedACKs(t *testing.T) {
	const mtu = 1200
	var rtt utils.RTTStats
	var stats utils.ConnectionStats
	c := NewRenoSender(&rtt, &stats, mtu, nil)
	stats.BraidPathSessions.Store(1)
	stats.BraidPathBulkEnd.Store(120)
	c.congestionWindow = 128 * mtu
	rtt.UpdateRTT(100*time.Millisecond, 0)
	rtt.UpdateRTT(112*time.Millisecond, 0)
	if inc := c.startupIncrement(c.congestionWindow); inc != mtu/128 {
		t.Fatalf("queued opening grew by %d bytes", inc)
	}
	c.hybridSlowStart.hystartFound = true
	if n := c.acksPerIncrement(); n != 128 {
		t.Fatalf("grew in an early queue after %d ACKs", n)
	}
	for range 48 {
		rtt.UpdateRTT(101*time.Millisecond, 0)
	}
	if n := c.acksPerIncrement(); n != 6 {
		t.Fatalf("clear opening grew after %d ACKs", n)
	}
	stats.PacketsSent.Store(120)
	stats.BraidPathPaceEnd.Store(int64(monotime.Now().Add(time.Second)))
	if n := c.acksPerIncrement(); n != 2 {
		t.Fatalf("opening guard kept after bulk startup: %d ACKs", n)
	}
}

// A slow access path can remain saturated well below 3 MB/s. Short
// returns must not trigger a 50% rate probe on every drain.
func TestBulkQueueDrainsBeforeCapacityProbe(t *testing.T) {
	const base = 100 * time.Millisecond
	var stats utils.ConnectionStats
	var rtt utils.RTTStats
	rtt.UpdateRTT(base, 0)
	for range 48 {
		rtt.UpdateRTT(base+22*time.Millisecond, 0)
	}
	now := monotime.Now()
	stats.BraidPathSessions.Store(1)
	stats.BraidPathPaceEnd.Store(int64(now.Add(4 * base)))
	c := NewRenoSender(&rtt, &stats, 1200, nil)
	c.congestionWindow = 384 << 10
	c.slowStartThreshold = c.congestionWindow
	c.OnDelivery(now, 1200)
	c.OnDelivery(now.Add(base), 150000)
	rate := bandwidthFromDelta(150000, base)
	if c.bulk.limit == 0 || c.bulk.limit >= rate || c.congestionWindow != 288<<10 || c.inSlowStart() {
		t.Fatalf("queue did not drain: pace %d, cwnd %d", c.bulk.limit, c.congestionWindow)
	}
	// A faster ACK batch alone is insufficient. Confirm a sustained
	// change before allowing the next large increase.
	if c.bulk.probe(rate, rate, 2*time.Millisecond) > rate*17/16 ||
		c.bulk.probe(rate, 2*rate, 2*time.Millisecond) >= 3*rate ||
		c.bulk.probe(2*rate, 2*rate, 2*time.Millisecond) != 3*rate {
		t.Fatal("capacity probe did not require both samples")
	}
}

func TestDownloadPacingWithConcurrentUpload(t *testing.T) {
	const base = 100 * time.Millisecond
	const delivered = 2_000_000
	for _, tt := range []struct {
		name       string
		up         uint64
		queue      time.Duration
		wantSample bool
	}{
		{"download dominates", delivered / 4, 9 * time.Millisecond, true},
		{"symmetric traffic", delivered, 9 * time.Millisecond, false},
		{"interrupted flight", delivered / 4, 30 * time.Millisecond, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			now := monotime.Now()
			var stats utils.ConnectionStats
			stats.BraidPathSessions.Store(1)
			stats.BraidPathPaceEnd.Store(int64(now.Add(5 * base)))
			var rtt utils.RTTStats
			rtt.UpdateRTT(base, 0)
			for range 48 {
				rtt.UpdateRTT(base+tt.queue, 0)
			}
			c := NewRenoSender(&rtt, &stats, 1200, nil)
			c.congestionWindow = 3 << 20
			c.slowStartThreshold = c.congestionWindow
			c.OnDelivery(now, 1200)
			stats.BytesReceived.Add(tt.up)
			c.OnDelivery(now.Add(base), delivered)
			if (c.bulk.saturated != 0) != tt.wantSample {
				t.Fatalf("unexpected downstream estimate %d", c.bulk.saturated)
			}
			if !tt.wantSample {
				return
			}
			before := c.bulk.limit
			for range 48 {
				rtt.UpdateRTT(base+time.Millisecond, 0)
			}
			stats.BytesReceived.Add(tt.up)
			c.OnDelivery(now.Add(2*base), delivered)
			if before != bandwidthFromDelta(delivered, base)*33/32 || c.bulk.limit != before {
				t.Fatalf("pace jumped from %d to %d after one low sample", before, c.bulk.limit)
			}
			stats.BytesReceived.Add(tt.up)
			c.OnDelivery(now.Add(2*base+base/2), delivered/4)
			c.OnDelivery(now.Add(3*base), delivered*3/4)
			if c.bulk.limit != before+before/16 {
				t.Fatalf("a full round with prompt ACKs could not advance: %d to %d", before, c.bulk.limit)
			}
			before = c.bulk.limit
			stats.BytesReceived.Add(tt.up)
			c.OnDelivery(now.Add(4*base), delivered*3/2)
			if c.bulk.limit != before+before/16 {
				t.Fatalf("one compressed flight changed the duplex pace from %d to %d", before, c.bulk.limit)
			}
			c.OnDelivery(now.Add(5*base), delivered)
			if c.bulk != (bulkDelivery{}) {
				t.Fatal("stale delivery samples survived an idle period")
			}
		})
	}
}

func TestLongDuplexProbeNeedsEarlyACKsAndAQuietRound(t *testing.T) {
	const base = 100 * time.Millisecond
	const flight = 1_000_000
	pace := bandwidthFromDelta(flight, base)
	for _, tc := range []struct {
		early     protocol.ByteCount
		delay     time.Duration
		saturated bandwidth
		bonus     bool
	}{
		{flight / 2, time.Millisecond, 0, true},
		{0, time.Millisecond, 0, false},
		{flight / 2, 4 * time.Millisecond, 0, false},
		{flight / 2, time.Millisecond, pace, false},
	} {
		now := monotime.Now()
		var stats utils.ConnectionStats
		var rtt utils.RTTStats
		stats.BraidPathSessions.Store(1)
		stats.BraidPathPaceEnd.Store(int64(now.Add(5 * base)))
		stats.BytesSent.Store(5 << 20)
		rtt.UpdateRTT(base, 0)
		for range 48 {
			rtt.UpdateRTT(base+tc.delay, 0)
		}
		c := NewRenoSender(&rtt, &stats, 1200, nil)
		c.congestionWindow = flight * 9 / 8
		c.bulk.limit = pace
		c.OnDelivery(now, 1200)
		c.bulk.saturated = tc.saturated
		stats.BytesReceived.Add(flight / 4)
		if tc.early > 0 {
			c.OnDelivery(now.Add(base/2), tc.early)
		}
		c.OnDelivery(now.Add(base), flight-tc.early)
		if got := c.bulk.limit; (tc.bonus && got != pace+pace/8) || (!tc.bonus && got > pace+pace/16) {
			t.Fatalf("probe %+v: pace changed from %d to %d", tc, pace, got)
		}
	}
}

func TestLongDuplexPacesTheFirstFullFlightAfterSharedPressure(t *testing.T) {
	const base = 84 * time.Millisecond
	const flight = 640000
	const delay = 8 * time.Millisecond
	pace := bandwidthFromDelta(flight, base)
	for _, tc := range []struct {
		hint    time.Duration
		prior   time.Duration
		lost    uint64
		recent  bool
		inbound uint64
		watch   bool
	}{
		{delay, delay, 0, false, 140000, true},
		{delay, 0, 0, false, 140000, false},
		{delay, delay, 0, false, 0, false},
		{delay, 0, 10, true, 140000, true},
		{delay, 0, 10, false, 140000, false},
		{delay, 0, 1, true, 140000, false},
	} {
		now := monotime.Now()
		var stats utils.ConnectionStats
		var rtt utils.RTTStats
		stats.BraidPathSessions.Store(1)
		stats.BraidPathPaceEnd.Store(int64(now.Add(5 * base)))
		stats.BytesSent.Store(5 << 20)
		stats.BraidPathReturnUS.Store(uint64(tc.hint.Microseconds()))
		rtt.UpdateRTT(base, 0)
		for range 48 {
			rtt.UpdateRTT(base+delay, 0)
		}
		c := NewRenoSender(&rtt, &stats, 1200, nil)
		c.congestionWindow = flight * 3 / 2
		c.OnDelivery(now, 1200)
		c.bulk.reverse = tc.prior
		if tc.lost > 0 {
			c.largestSentAtLastCutback = 1
			c.largestAckedPacketNumber = 10
			c.undoState.numCongestionEvents = tc.lost
		}
		if tc.recent {
			c.lossEnd = now.Add(4 * base)
		}
		stats.BytesReceived.Add(tc.inbound)
		c.OnDelivery(now.Add(base), flight)
		if got := c.bulk.limit; (tc.watch && got != pace*9/8) || (!tc.watch && got != 0) {
			t.Fatalf("test %+v: pace %d got %d", tc, pace, got)
		}
	}
}

func TestOnlyFirstDelayedDuplexFlightCanRetainPace(t *testing.T) {
	const base = 80 * time.Millisecond
	const sent = 640000
	now := monotime.Now()
	var stats utils.ConnectionStats
	stats.BraidPathSessions.Store(1)
	stats.BraidPathPaceEnd.Store(int64(now.Add(5 * base)))
	stats.BraidPathReturnUS.Store(4000)
	var rtt utils.RTTStats
	rtt.UpdateRTT(base, 0)
	c := NewRenoSender(&rtt, &stats, 1200, nil)
	c.congestionWindow = 1 << 20
	c.slowStartThreshold = c.congestionWindow
	c.OnDelivery(now, 1200)
	c.bulk.limit = bandwidthFromDelta(sent, base)
	deliver := func(delay time.Duration, n protocol.ByteCount) {
		now = now.Add(base)
		for range 48 {
			rtt.UpdateRTT(base+delay, 0)
		}
		stats.BytesReceived.Add(sent / 6)
		c.OnDelivery(now, n)
	}
	deliver(6*time.Millisecond, sent)
	prev := c.bulk.limit
	if c.bulk.reverse == 0 || prev == 0 {
		t.Fatal("no active reverse path")
	}
	deliver(30*time.Millisecond, sent/2)
	if c.bulk.limit != prev*3/4 || c.bulk.reverse != 0 {
		t.Fatalf("first delayed pace %d after %d", c.bulk.limit, prev)
	}
	deliver(30*time.Millisecond, sent/2)
	if want := bandwidthFromDelta(sent/2, base) * 7 / 8; c.bulk.limit != want {
		t.Fatalf("second delayed pace %d, want %d", c.bulk.limit, want)
	}
}

func TestDuplexDrainsAnEstablishedQueue(t *testing.T) {
	const base = 60 * time.Millisecond
	const sent = 600000
	now := monotime.Now()
	var stats utils.ConnectionStats
	stats.BraidPathSessions.Store(1)
	stats.BraidPathPaceEnd.Store(int64(now.Add(4 * base)))
	var rtt utils.RTTStats
	rtt.UpdateRTT(base, 0)
	for range 48 {
		rtt.UpdateRTT(base+6*time.Millisecond, 0)
	}
	c := NewRenoSender(&rtt, &stats, 1200, nil)
	c.congestionWindow = 1 << 20
	c.slowStartThreshold = c.congestionWindow
	c.OnDelivery(now, 1200)
	stats.BytesReceived.Add(sent / 5)
	c.OnDelivery(now.Add(base), sent)
	rate := bandwidthFromDelta(sent, base)
	before := c.bulk.limit
	if before <= rate {
		t.Fatal("missing initial probe")
	}
	// Every ACK is still late even after the first busy flight.
	for range 48 {
		rtt.UpdateRTT(base+3900*time.Microsecond, 0)
	}
	stats.BytesReceived.Add(sent / 5)
	c.OnDelivery(now.Add(2*base), sent)
	if c.bulk.limit >= rate || c.bulk.limit < before*15/16 {
		t.Fatalf("pace %d, previous %d, service %d", c.bulk.limit, before, rate)
	}
}

func TestBulkProbeBelowFirstEstimate(t *testing.T) {
	const service = 10_000_000 * bytesPerSecond
	b := bulkDelivery{saturated: service}
	if next := b.probe(service, service*15/16, time.Millisecond); next <= service || next > service*17/16 {
		t.Fatalf("clean busy flight stayed capped or overshot: %d", next)
	}
	if next := b.probe(service, service/2, time.Millisecond); next > service {
		t.Fatalf("partial delivery raised rate to %d", next)
	}
}

func TestBulkReturnQueueAllowance(t *testing.T) {
	const base = 100 * time.Millisecond
	firstLimit := func(queue time.Duration, hint uint64) bandwidth {
		var stats utils.ConnectionStats
		var rtt utils.RTTStats
		rtt.UpdateRTT(base, 0)
		for range 48 {
			rtt.UpdateRTT(base+queue, 0)
		}
		c := NewRenoSender(&rtt, &stats, 1200, nil)
		c.congestionWindow = 2 << 20
		c.slowStartThreshold = c.congestionWindow
		now := monotime.Now()
		stats.BraidPathSessions.Store(1)
		stats.BraidPathPaceEnd.Store(int64(now.Add(2 * base)))
		stats.BraidPathReturnUS.Store(hint)
		c.OnDelivery(now, 1200)
		c.OnDelivery(now.Add(base), 900_000)
		return c.bulk.limit
	}
	if firstLimit(10*time.Millisecond, 0) == 0 || firstLimit(10*time.Millisecond, 8_000) != 0 {
		t.Fatal("ignored the measured return queue")
	}
	if firstLimit(18*time.Millisecond, ^uint64(0)) == 0 {
		t.Fatal("unbounded peer timestamp suppressed a real queue")
	}
	const deep = 36 * time.Millisecond
	if firstLimit(deep, ^uint64(0)) != firstLimit(deep, 0) {
		t.Fatal("discounted a deep queue")
	}
}

// A paced slow start can stay shallow for many flights while ACKs
// keep arriving. Do not rebuild a second queue behind the pacer.
func TestBulkMeteredStartup(t *testing.T) {
	var stats utils.ConnectionStats
	var rtt utils.RTTStats
	const base = 70 * time.Millisecond
	const mtu = 1200
	rtt.UpdateRTT(base, 0)
	c := NewRenoSender(&rtt, &stats, mtu, nil)
	stats.BraidPathSessions.Store(1)
	stats.BraidPathPaceEnd.Store(int64(monotime.Now().Add(time.Second)))
	c.congestionWindow = 1 << 20
	stats.BytesSent.Store(2 << 20)
	if c.startupIncrement(c.congestionWindow) != mtu/4 {
		t.Fatal("full opening flight outran the pacing gain")
	}
	rtt.UpdateRTT(base+2*time.Millisecond, 0)
	if c.startupIncrement(c.congestionWindow) != 1 {
		t.Fatal("ignored an early queue on a large opening")
	}
	rtt.UpdateRTT(base, 0)
	c.congestionWindow = 4 << 20
	c.bulk.limit = bandwidthFromDelta(3<<20, base)
	if !c.inSlowStart() || c.startupIncrement(c.congestionWindow) != 1 {
		t.Fatal("window grew faster than the delivery limit")
	}
	c.bulk.limit = bandwidthFromDelta(6<<20, base)
	if c.startupIncrement(c.congestionWindow) != mtu/2 {
		t.Fatal("suppressed growth below the delivery limit")
	}
	stats.BraidPathSessions.Store(0)
	if c.startupIncrement(c.congestionWindow) != mtu {
		t.Fatal("changed the growth of a regular HTTP/3 connection")
	}
}

func TestShortBulkStartup(t *testing.T) {
	const mtu = 1200
	for _, base := range []time.Duration{3 * time.Millisecond, 4 * time.Millisecond, 8 * time.Millisecond, 16 * time.Millisecond} {
		var stats utils.ConnectionStats
		var rtt utils.RTTStats
		rtt.UpdateRTT(base, 0)
		c := NewRenoSender(&rtt, &stats, mtu, nil)
		c.congestionWindow = 256 * mtu
		stats.BraidPathSessions.Store(1)
		if c.largeBulkFlight() || c.startupIncrement(c.congestionWindow) != mtu {
			t.Fatal("paced an idle session")
		}
		stats.BraidPathPaceEnd.Store(int64(monotime.Now().Add(time.Second)))
		want := protocol.ByteCount(mtu)
		if base > 3*time.Millisecond {
			want = mtu / 4
		}
		if c.largeBulkFlight() != (base > 3*time.Millisecond) || c.startupIncrement(c.congestionWindow) != want {
			t.Fatalf("unexpected growth or pacing at %v", base)
		}
		c.congestionWindow -= mtu
		if c.startupIncrement(c.congestionWindow) != mtu {
			t.Fatal("slowed down a smaller flight")
		}
		c.congestionWindow += mtu
		stats.BraidPathSessions.Store(0)
		if c.largeBulkFlight() || c.startupIncrement(c.congestionWindow) != mtu {
			t.Fatal("altered a detached connection")
		}
	}
}

func TestShortRecoveryEndsAtPreLossWindow(t *testing.T) {
	const mtu = 1200
	const base = 12 * time.Millisecond
	var rtt utils.RTTStats
	var stats utils.ConnectionStats
	rtt.UpdateRTT(base, 0)
	stats.BraidPathSessions.Store(1)
	stats.BraidPathPaceEnd.Store(int64(monotime.Now().Add(time.Second)))
	stats.BraidPathReturnUS.Store(4000)
	c := NewRenoSender(&rtt, &stats, mtu, nil)
	c.congestionWindow = 120 * mtu
	c.largestSentPacketNumber = 120
	c.OnPacketLost(50)
	c.OnPacketAcked(115, c.congestionWindow)
	if c.congestionWindow != 84*mtu || c.shortReturnDelay(base) != 0 {
		t.Fatal("small flight must hold the cut and count the full queue")
	}
	c.largestSentPacketNumber = 180
	c.OnPacketAcked(130, c.congestionWindow)
	if !c.clearRefill(base) {
		t.Fatal("isolated loss did not permit recovery")
	}
	c.congestionWindow = 120 * mtu
	if c.clearRefill(base) {
		t.Fatal("refilling past the previous window")
	}
	c.congestionWindow = 128 * mtu
	for pn := protocol.PacketNumber(51); pn <= 53; pn++ {
		c.OnPacketLost(pn)
	}
	if c.shortReturnDelay(base) != 0 {
		t.Fatal("discounted queue after a burst of losses")
	}
	c.OnSpuriousLoss(53)
	if c.shortReturnDelay(base) != base/4 {
		t.Fatal("spurious loss counted against the return path")
	}
	c.OnCongestionEvent(150)
	if c.openingPace() != 0 || c.clearRefill(base) {
		t.Fatal("ECN should revoke the recent loss allowance")
	}
}

func TestShortBulkOnlyDiscountsLimitedReturnDelayAwayFromTheWebsite(t *testing.T) {
	const base = 12 * time.Millisecond
	const window = 256 << 10
	for _, test := range []string{"return", "clear", "deep", "site"} {
		t.Run(test, func(t *testing.T) {
			var stats utils.ConnectionStats
			var rtt utils.RTTStats
			now := monotime.Now()
			rtt.UpdateRTT(base, 0)
			c := NewRenoSender(&rtt, &stats, 1200, nil)
			c.congestionWindow = window
			stats.BraidPathSessions.Store(1)
			stats.BraidPathPaceEnd.Store(int64(now.Add(time.Second)))
			delay := 3 * time.Millisecond
			if test != "clear" {
				stats.BraidPathReturnUS.Store(3000)
			}
			if test == "deep" {
				stats.BraidPathReturnUS.Store(10000)
				delay = 6 * time.Millisecond
			}
			if test == "site" {
				stats.BraidPathSiteEnd.Store(int64(now.Add(time.Second)))
			}
			for range 64 {
				rtt.UpdateRTT(base+delay, 0)
			}
			c.OnDelivery(now, 1200)
			c.OnDelivery(now.Add(2*base), window)
			if (c.congestionWindow == window) != (test == "return") {
				t.Fatalf("unexpected window %d", c.congestionWindow)
			}
			if (c.acksPerIncrement() == 2) != (test == "return") {
				t.Fatalf("unexpected refill %d", c.acksPerIncrement())
			}
		})
	}
}

// High-rate short links need several busy flights to distinguish a
// standing queue from a late ACK and must stop adjusting at detach.
func TestShortBulkNeedsSustainedQueue(t *testing.T) {
	t.Run("local", func(t *testing.T) {
		checkShortBulkQueue(t, 2*time.Millisecond, 6*time.Millisecond)
	})
	t.Run("short", func(t *testing.T) {
		checkShortBulkQueue(t, 10*time.Millisecond, 20*time.Millisecond)
	})
}

func checkShortBulkQueue(t *testing.T, base, interval time.Duration) {
	var stats utils.ConnectionStats
	var rtt utils.RTTStats
	const window = 800 << 10
	now := monotime.Now()
	rtt.UpdateRTT(base, 0)
	c := NewRenoSender(&rtt, &stats, 1200, nil)
	c.congestionWindow = window
	stats.BraidPathSessions.Store(1)
	stats.BraidPathPaceEnd.Store(int64(now.Add(time.Second)))
	c.OnDelivery(now, 1200)
	for range 48 {
		rtt.UpdateRTT(base+3*time.Millisecond, 0)
	}
	// The initial low still belongs to this interval.
	now = now.Add(interval)
	c.OnDelivery(now, window)
	if c.congestionWindow != window {
		t.Fatal("cut on one slow sample")
	}
	now = now.Add(interval)
	c.OnDelivery(now, window)
	reduced := c.congestionWindow
	if reduced != window*15/16 || c.inSlowStart() || c.bulk.limit != 0 {
		t.Fatalf("unexpected short-path response %d", reduced)
	}
	// Latency alone on an idle connection is not congestion.
	now = now.Add(interval)
	c.OnDelivery(now, 1200)
	if c.congestionWindow != reduced {
		t.Fatal("cut an idle flight")
	}
	stats.BraidPathSessions.Store(0)
	now = now.Add(interval)
	c.OnDelivery(now, window)
	if c.congestionWindow != reduced || !c.bulk.start.IsZero() {
		t.Fatal("modified a regular HTTP/3 connection")
	}
}

func TestShortBulkDoesNotYieldAnEntireFlightToAnotherTransfer(t *testing.T) {
	const base = 10 * time.Millisecond
	const window = 300 * 1200
	for _, tc := range []struct {
		name  string
		acked protocol.ByteCount
		ecn   bool
	}{
		{"delivery bound and loss", window, false},
		{"window bound and ECN", 2 * window, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stats utils.ConnectionStats
			var rtt utils.RTTStats
			rtt.UpdateRTT(base, 0)
			for range 160 {
				rtt.UpdateRTT(base*3/2, 0)
			}
			c := NewRenoSender(&rtt, &stats, 1200, nil)
			c.congestionWindow = window
			now := monotime.Now()
			stats.BraidPathSessions.Store(1)
			stats.BraidPathPaceEnd.Store(int64(now.Add(time.Second)))
			c.OnDelivery(now, 1200)
			for range 16 {
				now = now.Add(2 * base)
				c.OnDelivery(now, tc.acked)
			}
			// One window delivered over two rounds permits half a
			// window. At twice that rate the smoothed RTT is binding.
			want := protocol.ByteCount(window / 2)
			if tc.acked > window {
				want = protocol.ByteCount(window * base / rtt.SmoothedRTT())
			}
			if c.congestionWindow != want {
				t.Fatalf("got %d, want %d", c.congestionWindow, want)
			}
			c.largestSentPacketNumber = 300
			if tc.ecn {
				c.OnCongestionEvent(250)
			} else {
				c.OnPacketLost(250)
			}
			reduced := c.congestionWindow
			c.largestAckedPacketNumber = 301
			now = now.Add(2 * base)
			c.OnDelivery(now, tc.acked)
			if reduced >= want || c.congestionWindow != reduced {
				t.Fatal("undid a congestion cut")
			}
			for range 48 {
				rtt.UpdateRTT(base, 0)
			}
			c.OnDelivery(now.Add(2*base), tc.acked)
			if c.bulk.initialWindow != 0 {
				t.Fatal("retained the previous flight on a clear link")
			}
		})
	}
}

func TestMediumRangePauseTracksSendsBeforeDelayedACKs(t *testing.T) {
	const base = 20 * time.Millisecond
	const mtu = 1200
	const window = 300 * mtu
	now := monotime.Now()
	limit := bandwidthFromDelta(window, base)
	for _, tc := range []struct {
		name      string
		progress  protocol.PacketNumber
		ecn, hold bool
	}{
		{"clean", 0, false, true},
		{"one packet short", 599, false, false},
		{"two windows", 600, false, true},
		{"ECN", 600, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var rtt utils.RTTStats
			var stats utils.ConnectionStats
			rtt.UpdateRTT(base, 0)
			c := NewRenoSender(&rtt, &stats, mtu, nil)
			c.congestionWindow = window
			stats.BytesSent.Store(1 << 20)
			stats.BraidPathSessions.Store(1)
			stats.BraidPathPaceEnd.Store(int64(now.Add(8 * base)))
			c.OnDelivery(now, mtu)
			c.bulk.limit, c.bulk.saturated = limit, limit
			if tc.progress != 0 {
				c.largestSentAtLastCutback = 10
				c.largestAckedPacketNumber = 10 + tc.progress
				if !tc.ecn {
					c.lossEnd = now.Add(16 * base)
				}
			}
			// The receiver is still acknowledging the last busy flight.
			stats.BytesReceived.Add(48 << 10)
			stats.BytesSent.Add(32 << 10)
			c.OnDelivery(now.Add(base/2), window/2)
			if (c.bulk.resumeUntil != 0) != tc.hold {
				t.Fatalf("unexpected hold: %+v", c.bulk)
			}
			if !tc.hold {
				return
			}
			stats.BraidPathBulkWrites.Store(1)
			c.OnDelivery(now.Add(base), window/2)
			c.OnDelivery(now.Add(3*base/2), 16*mtu)
			if c.bulk.saturated != 0 || c.bulk.limit != limit {
				t.Fatalf("used delayed or partial ACKs: %+v", c.bulk)
			}
			c.OnDelivery(now.Add(2*base), window/2)
			if c.bulk.resumeUntil != 0 || c.bulk.saturated != limit || c.bulk.limit != limit {
				t.Fatalf("failed to resume a full flight: %+v", c.bulk)
			}
		})
	}
}

func TestMediumFullRoundBelowTheSendRate(t *testing.T) {
	const base = 32 * time.Millisecond
	const acked = 360_000
	service := bandwidthFromDelta(acked, base/2)
	for _, sent := range []uint64{acked, 2 * acked} {
		var rtt utils.RTTStats
		var stats utils.ConnectionStats
		now := monotime.Now()
		stats.BraidPathSessions.Store(1)
		stats.BraidPathPaceEnd.Store(int64(now.Add(4 * base)))
		stats.BraidPathBulkWrites.Store(3)
		rtt.UpdateRTT(base, 0)
		for range 32 {
			rtt.UpdateRTT(base+4*time.Millisecond, 0)
		}
		c := NewRenoSender(&rtt, &stats, 1200, nil)
		c.congestionWindow = 1 << 20
		c.bulk = bulkDelivery{start: now, limit: service * 3 / 2, saturated: service}
		stats.BytesSent.Store(sent)
		c.OnDelivery(now.Add(base/2), acked)
		if (c.bulk.limit == service*9/8) != (sent == 2*acked) {
			t.Fatalf("sent=%d unexpected limit: %v", sent, c.bulk.limit)
		}
	}
}

func TestMediumRecoveredIdleTailKeepsOnlyAMeasuredCap(t *testing.T) {
	const base = 28 * time.Millisecond
	const mtu = 1200
	now := monotime.Now()
	for _, tc := range []struct {
		name                               string
		recovery, writing, ecn, unmeasured bool
	}{
		{name: "quiet"},
		{name: "in recovery", recovery: true},
		{name: "busy", writing: true},
		{name: "ECN", ecn: true},
		{name: "no service sample", unmeasured: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var rtt utils.RTTStats
			var stats utils.ConnectionStats
			rtt.UpdateRTT(base, 0)
			c := NewRenoSender(&rtt, &stats, mtu, nil)
			c.congestionWindow = 384 << 10
			c.largestSentAtLastCutback = 100
			c.largestAckedPacketNumber = 104
			if tc.recovery {
				c.largestAckedPacketNumber = 100
			}
			if !tc.ecn {
				c.lossEnd = now.Add(16 * base)
			}
			if tc.writing {
				stats.BraidPathBulkWrites.Store(1)
			}
			stats.BytesSent.Store(1 << 20)
			stats.BraidPathSessions.Store(1)
			stats.BraidPathPaceEnd.Store(int64(now.Add(2 * base)))
			c.OnDelivery(now, mtu)
			rate := bandwidthFromDelta(224<<10, base)
			c.bulk.limit = rate * 9 / 8
			if !tc.unmeasured {
				c.bulk.saturated = rate
			}
			c.OnDelivery(now.Add(base/2), mtu)
			if tc.recovery || tc.writing || tc.ecn || tc.unmeasured {
				if c.bulk.resumeUntil != 0 || c.bulk.limit != 0 {
					t.Fatalf("retained a stale cap: %+v", c.bulk)
				}
				return
			}
			end := c.bulk.resumeUntil
			c.OnDelivery(now.Add(base), mtu)
			if c.bulk.resumeUntil != end || c.bulk.limit != rate || c.bulk.saturated != 0 {
				t.Fatalf("extended or inflated a pause: %+v", c.bulk)
			}
			stats.BraidPathPaceEnd.Store(int64(now.Add(7 * base)))
			stats.BraidPathBulkWrites.Store(1)
			c.OnDelivery(now.Add(4*base), mtu)
			if c.bulk.limit != rate || c.bulk.bytes != 0 {
				t.Fatalf("lost cap across pause: %+v", c.bulk)
			}
		})
	}
}

func TestDownloadOnlyPauseKeepsOneMeasuredPace(t *testing.T) {
	const base = 30 * time.Millisecond
	const mtu = 1200
	const window = 768 << 10
	limit := bandwidthFromDelta(window, base)
	for _, tc := range []struct {
		name        string
		acked, sent protocol.ByteCount
		span        time.Duration
		want        bool
	}{
		{"sparse tail", mtu, mtu, base / 2, true},
		{"late batch", window / 4, mtu, base, true},
		{"flowing", window / 4, mtu, base / 2, false},
		{"new sends", mtu, 10 * mtu, base, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var rtt utils.RTTStats
			var stats utils.ConnectionStats
			rtt.UpdateRTT(base, 0)
			c := NewRenoSender(&rtt, &stats, mtu, nil)
			c.congestionWindow = window
			now := monotime.Now()
			stats.BraidPathSessions.Store(1)
			stats.BraidPathPaceEnd.Store(int64(now.Add(4 * base)))
			stats.BytesSent.Store(1 << 20)
			c.OnDelivery(now, mtu)
			c.bulk.limit, c.bulk.saturated = limit, limit
			now = now.Add(tc.span)
			stats.BytesSent.Add(uint64(tc.sent))
			c.OnDelivery(now, tc.acked)
			deadline := c.bulk.resumeUntil
			if (deadline != 0) != tc.want {
				t.Fatalf("unexpected hold: %+v", c.bulk)
			}
			if !tc.want {
				return
			}
			c.OnDelivery(now.Add(base/2), mtu)
			if c.bulk.limit != limit || c.bulk.resumeUntil != deadline {
				t.Fatal("sparse ACK extended or cleared the pause")
			}
			stats.BraidPathPaceEnd.Store(int64(now.Add(6 * base)))
			c.OnDelivery(now.Add(3*base), mtu)
			if c.bulk.limit != limit || c.bulk.saturated != 0 {
				t.Fatal("restart lost the limit or used old ACKs")
			}
		})
	}
}

func TestMediumPauseRetainsOnlyRecentRate(t *testing.T) {
	const base = 20 * time.Millisecond
	const mtu = 1200
	limit := bandwidthFromDelta(mediumMinWindow, base)
	for _, tc := range []struct {
		name           string
		idle           time.Duration
		detached, keep bool
	}{
		{"range gap", 6 * base, false, true},
		{"session closed", 6 * base, true, false},
		{"expired", mediumPauseRTTs * base, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var rtt utils.RTTStats
			var stats utils.ConnectionStats
			rtt.UpdateRTT(base, 0)
			c := NewRenoSender(&rtt, &stats, mtu, nil)
			c.congestionWindow = mediumMinWindow
			now := monotime.Now()
			stats.BraidPathSessions.Store(1)
			stats.BraidPathPaceEnd.Store(int64(now.Add(4 * base)))
			c.OnDelivery(now, mtu)
			c.bulk.limit, c.bulk.busyRate = limit, limit
			stats.BytesReceived.Add(32 << 10)
			now = now.Add(base / 2)
			c.OnDelivery(now, mtu)
			if tc.detached {
				stats.BraidPathSessions.Store(0)
				stats.BraidPathPaceEnd.Store(0)
			}
			if c.bulkActive(now.Add(5 * base)) {
				t.Fatal("paced an idle session")
			}
			c.OnDelivery(now.Add(5*base), mtu)
			// A new write starts a new measurement interval.
			now = now.Add(tc.idle)
			stats.BraidPathSessions.Store(1)
			stats.BraidPathPaceEnd.Store(int64(now.Add(4 * base)))
			stats.BytesSent.Add(1 << 20)
			stats.BytesReceived.Add(256 << 10)
			c.OnDelivery(now, mtu)
			var want bandwidth
			if tc.keep {
				want = limit
			}
			if c.bulk.limit != want ||
				c.bulk.start != now || c.bulk.busyRate != 0 || c.bulk.bytes != 0 ||
				c.bulk.sent != stats.BytesSent.Load() || c.bulk.received != stats.BytesReceived.Load() {
				t.Fatalf("unexpected restart state: %+v", c.bulk)
			}
		})
	}
}

func TestMediumDrainedOpeningWithUpload(t *testing.T) {
	const base = 32 * time.Millisecond
	const window = 400 * 1200
	for _, uploading := range []bool{false, true} {
		var rtt utils.RTTStats
		var stats utils.ConnectionStats
		rtt.UpdateRTT(base, 0)
		c := NewRenoSender(&rtt, &stats, 1200, nil)
		now := monotime.Now()
		stats.BraidPathSessions.Store(1)
		stats.BraidPathPaceEnd.Store(int64(now.Add(4 * base)))
		stats.BraidPathBulkWrites.Store(1)
		c.congestionWindow = window
		limit := bandwidthFromDelta(window*4/5, base)
		c.bulk = bulkDelivery{start: now, limit: limit, saturated: limit}
		var want bandwidth
		if uploading {
			stats.BytesReceived.Add(64 << 10)
			want = c.bandwidthEstimate()
		}
		c.OnDelivery(now.Add(base/2), window*2/5)
		if c.bulk.limit != want {
			t.Fatalf("upload=%t: got %d, want %d", uploading, c.bulk.limit, want)
		}
	}
}

func TestMediumBulkUploadDuringRangePause(t *testing.T) {
	const base = 20 * time.Millisecond
	for _, tc := range []struct {
		name               string
		active, loss, hold bool
	}{
		{"range pause", false, false, true},
		{"active writer", true, false, false},
		{"after loss", false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var rtt utils.RTTStats
			var stats utils.ConnectionStats
			rtt.UpdateRTT(base, 0)
			c := NewRenoSender(&rtt, &stats, 1200, nil)
			c.congestionWindow = mediumMinWindow
			now := monotime.Now()
			stats.BraidPathSessions.Store(1)
			stats.BraidPathPaceEnd.Store(int64(now.Add(time.Second)))
			if tc.active {
				stats.BraidPathBulkWrites.Store(1)
			}
			if tc.loss {
				c.largestSentAtLastCutback = 9
			}
			c.OnDelivery(now, 1200)
			limit := bandwidthFromDelta(mediumMinWindow, base)
			c.bulk.limit, c.bulk.saturated = limit, limit
			stats.BytesReceived.Add(32 << 10)
			now = now.Add(base / 2)
			c.OnDelivery(now, 1200)
			if (c.bulk.limit == limit) != tc.hold || c.bulk.saturated != 0 {
				t.Fatalf("unexpected pause state: %+v", c.bulk)
			}
			if !tc.hold {
				return
			}
			c.OnDelivery(now.Add(base/2), 1200)
			if c.bulk.limit != limit {
				t.Fatal("discarded a current pace on restart")
			}
			for i := 1; i <= mediumPauseRTTs; i++ {
				c.OnDelivery(now.Add(time.Duration(i)*base), 1200)
			}
			if c.bulk.limit != 0 {
				t.Fatal("kept an expired pace")
			}
		})
	}
}

func TestMediumBulkPacesOnlyAcknowledgedBusyFlights(t *testing.T) {
	const base = 32 * time.Millisecond
	var rtt utils.RTTStats
	var stats utils.ConnectionStats
	rtt.UpdateRTT(base, 0)
	c := NewRenoSender(&rtt, &stats, 1200, nil)
	c.congestionWindow = 640 << 10
	now := monotime.Now()
	stats.BraidPathPaceEnd.Store(int64(now.Add(time.Second)))
	for range 32 {
		rtt.UpdateRTT(base+9*time.Millisecond, 0)
	}
	const flight = 160_000
	c.OnDelivery(now, flight)
	if c.bulk != (bulkDelivery{}) {
		t.Fatal("unrelated H3 traffic started sampling")
	}
	stats.BraidPathSessions.Store(1)
	c.OnDelivery(now, 1200)
	c.OnDelivery(now.Add(base/4), flight/2)
	if c.bulk.limit != 0 {
		t.Fatal("paced an incomplete interval")
	}
	now = now.Add(base / 2)
	c.OnDelivery(now, flight/2)
	rate := bandwidthFromDelta(flight, base/2)
	if c.bulk.limit != rate*7/8 || c.pacingRate() != c.bulk.limit || c.congestionWindow != 640<<10 {
		t.Fatalf("unexpected busy flight: %+v, window %d", c.bulk, c.congestionWindow)
	}
	// A single late ACK batch must not halve the pacing estimate.
	now = now.Add(base / 2)
	c.OnDelivery(now, flight/2)
	if c.bulk.limit != (rate+rate/2)*7/16 {
		t.Fatalf("one delayed batch: %v", c.bulk.limit)
	}
	now = now.Add(base / 2)
	c.OnDelivery(now, 1200)
	if c.bulk.limit != 0 || c.bulk.saturated != 0 {
		t.Fatal("paced sparse ACKs")
	}
	c.OnDelivery(now.Add(base/2), flight)
	if c.bulk.limit == 0 {
		t.Fatal("lost busy sample")
	}
	now = now.Add(3 * base)
	c.OnDelivery(now, flight)
	if c.bulk.limit != 0 {
		t.Fatal("retained an idle sample")
	}
	stats.BraidPathPaceEnd.Store(0)
	c.OnDelivery(now.Add(base/2), flight)
	if c.bulk != (bulkDelivery{}) {
		t.Fatal("inactive bulk transfer retained a sample")
	}
}

func TestReverseRefillRequiresSparePaceAndNoLoss(t *testing.T) {
	const base = 96 * time.Millisecond
	const mtu = 1200
	var stats utils.ConnectionStats
	stats.BraidPathSessions.Store(1)
	stats.BraidPathPaceEnd.Store(int64(monotime.Now().Add(time.Second)))
	var rtt utils.RTTStats
	rtt.UpdateRTT(base, 0)
	rtt.UpdateRTT(base+9*time.Millisecond, 0)
	c := NewRenoSender(&rtt, &stats, mtu, nil)
	c.congestionWindow = 180 * mtu
	c.bulk.reverse = 6 * time.Millisecond
	c.bulk.limit = 2 * c.bandwidthEstimate()
	if c.startupIncrement(c.congestionWindow) != mtu/16 {
		t.Fatal("did not refill below the pace during startup")
	}
	c.slowStartThreshold = c.congestionWindow
	if got := c.acksPerIncrement(); got != 16 {
		t.Fatalf("reverse refill took %d ACKs", got)
	}
	c.bulk.limit = c.bandwidthEstimate()
	if c.acksPerIncrement() != 180 {
		t.Fatal("refilled a window that already sustained the pace")
	}
	c.bulk.limit *= 2
	c.largestSentAtLastCutback = 5
	if c.acksPerIncrement() != 180 {
		t.Fatal("refilled after a loss")
	}
	c.largestSentAtLastCutback = protocol.InvalidPacketNumber
	rtt.UpdateRTT(base+17*time.Millisecond, 0)
	if c.acksPerIncrement() != 180 {
		t.Fatal("refilled a queued flight")
	}
}

func TestMediumPaceReopensOnlyWithPromptDelivery(t *testing.T) {
	const base = 32 * time.Millisecond
	const pace bandwidth = 320_000_000
	var stats utils.ConnectionStats
	var rtt utils.RTTStats
	rtt.UpdateRTT(base, 0)
	c := NewRenoSender(&rtt, &stats, 1200, nil)
	c.congestionWindow = 1350 << 10
	c.bulk.low = base
	c.bulk.limit = pace
	if got := c.mediumPace(base, 0, pace*3/4, pace); got != pace*35/32 {
		t.Fatalf("prompt, uneven ACK batches gave %d", got)
	}
	if got := c.mediumPace(base, 0, pace/2, pace*3/2); got > pace*17/16 {
		t.Fatalf("compressed ACKs reopened the pace to %d", got)
	}
	if got := c.mediumPace(base, base/6, pace, pace); got >= pace {
		t.Fatalf("standing delay left the pace at %d", got)
	}
	c.largestSentAtLastCutback = 5
	if got := c.mediumPace(base, 0, pace, pace); got > pace*17/16 {
		t.Fatalf("reopened the pace after a loss at %d", got)
	}
}

func TestMediumOpeningWaitsForDataAfterCompressedAdmission(t *testing.T) {
	const base = 24 * time.Millisecond
	for _, narrow := range []bool{false, true} {
		var stats utils.ConnectionStats
		stats.BraidPathSessions.Store(1)
		var rtt utils.RTTStats
		rtt.UpdateRTT(base, 0)
		c := NewRenoSender(&rtt, &stats, 1200, nil)
		now := monotime.Now()
		rtt.UpdateRTT(base+base/12, 0)
		c.OnDelivery(now, 6000)
		stats.BraidPathShortOpening.Store(narrow)
		stats.BraidPathBulkEnd.Store(128)
		stats.BraidPathPaceEnd.Store(int64(now.Add(4 * base)))
		want := 2 * c.congestionWindow
		c.startOpening(now.Add(base))
		if got := c.GetCongestionWindow(); got != want {
			t.Fatalf("admission, short %t got %d want %d", narrow, got, want)
		}
		rtt.UpdateRTT(base, 0)
		c.OnDelivery(now.Add(base+time.Millisecond), 3*1200)
		c.OnDelivery(now.Add(base+2*time.Millisecond), 10*1200)
		if !narrow {
			want = mediumOpening(base) / 4
		}
		if got := c.GetCongestionWindow(); got != want {
			t.Fatalf("data, short %t got %d want %d", narrow, got, want)
		}
	}
}

func TestShortOpeningCapsCompressedACKsUntilDelivery(t *testing.T) {
	const base = 100 * time.Millisecond
	const mtu = 1200
	for _, gap := range []time.Duration{time.Microsecond, 4 * time.Millisecond} {
		var stats utils.ConnectionStats
		stats.BraidPathSessions.Store(1)
		var rtt utils.RTTStats
		rtt.UpdateRTT(base, 0)
		c := NewRenoSender(&rtt, &stats, mtu, nil)
		now := monotime.Now()
		c.OnDelivery(now.Add(-6*time.Millisecond), 70)
		c.OnDelivery(now, 2*mtu)
		rtt.UpdateRTT(base+gap, 0)
		c.OnDelivery(now.Add(gap), 3*mtu)
		stats.BraidPathBulkEnd.Store(256)
		stats.BraidPathShortOpening.Store(true)
		stats.BraidPathPaceEnd.Store(int64(now.Add(8 * base)))
		c.startOpening(now.Add(base))
		want := min(bandwidthFromDelta(12<<10, 8*time.Millisecond), bandwidthFromDelta(3*mtu, gap))
		if c.bulk.limit != want || c.congestionWindow > 128*mtu {
			t.Fatalf("gap %s started with pace %d and window %d", gap, c.bulk.limit, c.congestionWindow)
		}
		c.OnDelivery(now.Add(2*base), mtu)
		if c.bulk.limit != want {
			t.Fatal("lost the opening cap before a delivery sample")
		}
		c.OnDelivery(now.Add(5*base), mtu)
		if c.bulk.limit != 0 {
			t.Fatal("carried the cap across an idle period")
		}
	}
}

func TestOpeningNeedsMultipleSlowBatchesWithoutAShortRecord(t *testing.T) {
	const base = 100 * time.Millisecond
	for _, gap := range []time.Duration{0, 1600 * time.Microsecond} {
		var stats utils.ConnectionStats
		stats.BraidPathSessions.Store(1)
		var rtt utils.RTTStats
		rtt.UpdateRTT(base, 0)
		c := NewRenoSender(&rtt, &stats, 1200, nil)
		now := monotime.Now()
		// The second ACK qualifies for doubling but the train
		// still needs the next one to measure serialization.
		c.OnDelivery(now, 2591)
		rtt.UpdateRTT(base+gap, 0)
		c.OnDelivery(now.Add(gap), 2314)
		rtt.UpdateRTT(base+2*time.Millisecond, 0)
		span := 3200 * time.Microsecond
		c.OnDelivery(now.Add(span), 2314)
		stats.BraidPathBulkEnd.Store(256)
		stats.BraidPathPaceEnd.Store(int64(now.Add(8 * base)))
		c.startOpening(now.Add(base))
		var want bandwidth
		if gap > 0 {
			want = bandwidthFromDelta(4628, span)
		}
		if c.bulk.limit != want {
			t.Fatalf("second ACK at %s gave %d, want %d", gap, c.bulk.limit, want)
		}
	}
}

func TestPromptOpeningRetainsItsPaceUntilBulkDelivery(t *testing.T) {
	const mtu = 1200
	for _, base := range []time.Duration{55 * time.Millisecond, 80 * time.Millisecond, 110 * time.Millisecond} {
		var stats utils.ConnectionStats
		now := monotime.Now()
		stats.BraidPathSessions.Store(1)
		stats.BytesSent.Store(256 << 10)
		stats.BraidPathPaceEnd.Store(int64(now.Add(8 * base)))
		var rtt utils.RTTStats
		rtt.UpdateRTT(base, 0)
		c := NewRenoSender(&rtt, &stats, mtu, nil)
		c.congestionWindow = 512 * mtu
		rtt.UpdateRTT(base+4*time.Millisecond, 0)
		c.OnDelivery(now, 32<<10)
		rtt.UpdateRTT(base, 0)
		c.OnDelivery(now.Add(time.Millisecond), 48<<10)
		if got := c.openingWindow(); got != 512*mtu {
			t.Fatalf("too few prompt bytes gave %d", got)
		}
		c.OnDelivery(now.Add(2*time.Millisecond), 16<<10)
		want := map[time.Duration]protocol.ByteCount{55 * time.Millisecond: 512 * mtu, 80 * time.Millisecond: 800 << 10, 110 * time.Millisecond: 768 * mtu}[base]
		if got := c.openingWindow(); got != want {
			t.Fatalf("opening at %s = %d, want %d", base, got, want)
		}
		if want == 512*mtu {
			continue
		}
		c.congestionWindow = want
		pace := c.bandwidthEstimate()
		if c.pacingRate() != pace {
			t.Fatal("paced faster than the first flight")
		}
		stats.BytesSent.Store(1 << 20)
		c.OnDelivery(now.Add(base), mtu)
		if c.bulk.limit != pace || c.openingWindow() != 512*mtu {
			t.Fatalf("lost pace %d at transition %+v", pace, c.bulk)
		}
		c.OnDelivery(now.Add(4*base), mtu)
		if c.bulk.limit != 0 {
			t.Fatal("kept a pre-idle estimate")
		}
	}
}

func TestSharedSiteUsesOnlyRecentAcknowledgedService(t *testing.T) {
	const base = 12 * time.Millisecond
	const window = 400 << 10
	now := monotime.Now()
	for _, tc := range []struct {
		tunnel int64
		delay  time.Duration
		idle   bool
		pace   bool
	}{
		{window / 2, 2 * time.Millisecond, false, true},
		{window / 2, time.Millisecond, false, false},
		{window, 2 * time.Millisecond, false, false},
		{2 * window, 5 * time.Millisecond, false, false},
		{1024, 2 * time.Millisecond, false, false},
		{window / 2, 2 * time.Millisecond, true, false},
	} {
		var d utils.SiteDelivery
		var stats utils.ConnectionStats
		var rtt utils.RTTStats
		rtt.UpdateRTT(base, 0)
		for range 64 {
			rtt.UpdateRTT(base+tc.delay, 0)
		}
		c := NewRenoSender(&rtt, &stats, 1200, nil)
		c.congestionWindow = window
		stats.BraidPathDelivery.Store(&d)
		stats.BraidPathSiteEnd.Store(int64(now.Add(16 * base)))
		d.Observe(now, base, false, tc.tunnel)
		c.OnDelivery(now, window)
		at := now.Add(3 * base)
		if tc.idle {
			at = now.Add(8 * base)
		}
		d.Observe(at, base, false, tc.tunnel)
		c.OnDelivery(at, 1200)
		c.OnDelivery(at.Add(2*base), window)
		if c.congestionWindow != window || (c.pacingRate() < c.bandwidthEstimate()*5/4) != tc.pace {
			t.Fatalf("service %+v: window=%d pace=%d", tc, c.congestionWindow, c.pacingRate())
		}
		stats.BraidPathSiteEnd.Store(0)
		if c.pacingRate() != 2*c.bandwidthEstimate() {
			t.Fatal("website pace outlived shared traffic")
		}
	}
}

func TestSharedSiteOnlyRespondsToSustainedDelay(t *testing.T) {
	const base = 12 * time.Millisecond
	const window = 400 << 10
	var stats utils.ConnectionStats
	var rtt utils.RTTStats
	now := monotime.Now()
	rtt.UpdateRTT(base, 0)
	c := NewRenoSender(&rtt, &stats, 1200, nil)
	c.congestionWindow = window
	stats.BraidPathSiteEnd.Store(int64(now.Add(5 * base)))
	c.OnDelivery(now, 1200)
	if !c.largeBulkFlight() || c.bulkActive(now) {
		t.Fatal("website used tunnel admission or missed the burst limit")
	}
	for range 48 {
		rtt.UpdateRTT(base+4*time.Millisecond, 0)
	}
	c.OnDelivery(now.Add(2*base), window)
	if c.congestionWindow != window {
		t.Fatal("one slow sample changed the window")
	}
	c.OnDelivery(now.Add(4*base), window)
	if c.congestionWindow != window*15/16 || stats.BraidPathSessions.Load() != 0 || stats.BraidPathPaceEnd.Load() != 0 {
		t.Fatal("unexpected website pressure response")
	}
	c.OnDelivery(now.Add(6*base), window)
	if stats.BraidPathSiteEnd.Load() != 0 || !c.bulk.start.IsZero() || c.largeBulkFlight() || c.congestionWindow != window*15/16 {
		t.Fatal("website response persisted beyond bulk activity")
	}
}

func TestSharedSiteWaitsForAWholeFlightInADeepQueue(t *testing.T) {
	const base = 12 * time.Millisecond
	const mtu = 1200
	const window = 256 * mtu
	var stats utils.ConnectionStats
	var rtt utils.RTTStats
	rtt.UpdateRTT(base, 0)
	for range 128 {
		rtt.UpdateRTT(30*time.Millisecond, 0)
	}
	c := NewRenoSender(&rtt, &stats, mtu, nil)
	c.congestionWindow = window
	now := monotime.Now()
	if c.startupIncrement(window) != mtu {
		t.Fatal("ordinary startup changed")
	}
	stats.BraidPathSiteEnd.Store(int64(now.Add(4 * base)))
	if c.startupIncrement(window) != mtu/4 || c.startupIncrement(64*mtu) != mtu {
		t.Fatal("queued startup was not confined to large flights")
	}
	c.OnDelivery(now, 1200)
	c.OnDelivery(now.Add(2*base), window*4/5)
	if c.congestionWindow != window {
		t.Fatal("cut before a full flight")
	}
	c.OnDelivery(now.Add(30*time.Millisecond), window/5)
	if c.congestionWindow != window*7/8 {
		t.Fatalf("missed the rest of the flight: %v", c.congestionWindow)
	}
}

func TestSharedSiteLeavesSmallWindowsAndRecoveryToReno(t *testing.T) {
	const mtu = 1200
	const base = 12 * time.Millisecond
	var stats utils.ConnectionStats
	var rtt utils.RTTStats
	rtt.UpdateRTT(base, 0)
	now := monotime.Now()
	stats.BraidPathSiteEnd.Store(int64(now.Add(4 * base)))
	c := NewRenoSender(&rtt, &stats, mtu, nil)
	c.congestionWindow = 256 * mtu
	if c.startupIncrement(c.congestionWindow) != mtu/4 {
		t.Fatal("large opening would double on the busy route")
	}
	for range 64 {
		rtt.UpdateRTT(2*base, 0)
	}
	c.congestionWindow = 96 * mtu
	c.OnDelivery(now, mtu)
	c.OnDelivery(now.Add(2*base), 192*mtu)
	if c.congestionWindow != 96*mtu || !c.bulk.start.IsZero() || c.largeBulkFlight() || c.startupIncrement(96*mtu) != mtu {
		t.Fatal("small website window changed")
	}
}

func TestSharedSiteCongestionAffectsBothSendersOnAShortRoute(t *testing.T) {
	const mtu = 1200
	const base = 6 * time.Millisecond

	now := monotime.Now()
	for _, window := range []protocol.ByteCount{120 * mtu, 192 * mtu} {
		for _, overlap := range []bool{false, true} {
			var rtt utils.RTTStats
			var stats utils.ConnectionStats
			stats.BraidPathSessions.Store(1)
			stats.BraidPathPaceEnd.Store(int64(now.Add(12 * base)))
			if overlap {
				stats.BraidPathSiteEnd.Store(int64(now.Add(4 * base)))
			}
			rtt.UpdateRTT(base, 0)
			for range 100 {
				rtt.UpdateRTT(base+3*time.Millisecond, 0)
			}
			c := NewRenoSender(&rtt, &stats, mtu, nil)
			c.congestionWindow = window
			c.OnDelivery(now, mtu)
			c.OnDelivery(now.Add(3*base), window)
			if (c.congestionWindow < window) != (overlap && window >= 128*mtu) {
				t.Fatal("only one sender responds while both are queued")
			}
			after := c.congestionWindow
			c.OnDelivery(now.Add(6*base), window)
			c.OnDelivery(now.Add(9*base), window)
			if c.congestionWindow != after || !c.bulk.start.IsZero() {
				t.Fatal("retained pressure after competing writes stopped")
			}
		}
	}
}

func TestVeryShortSiteLeavesShallowQueueToTheActiveTunnel(t *testing.T) {
	const mtu = 1200
	const base = 6 * time.Millisecond
	const window = 192 * mtu
	now := monotime.Now()
	for _, tunnel := range []bool{false, true} {
		for _, delay := range []time.Duration{2 * time.Millisecond, 2600 * time.Microsecond, 4 * time.Millisecond} {
			var rtt utils.RTTStats
			var stats utils.ConnectionStats
			if tunnel {
				stats.BraidPathSessions.Store(1)
				stats.BraidPathPaceEnd.Store(int64(now.Add(8 * base)))
			}
			stats.BraidPathSiteEnd.Store(int64(now.Add(4 * base)))
			rtt.UpdateRTT(base, 0)
			for range 100 {
				rtt.UpdateRTT(base+delay, 0)
			}
			c := NewRenoSender(&rtt, &stats, mtu, nil)
			c.congestionWindow = window
			c.OnDelivery(now, mtu)
			c.OnDelivery(now.Add(3*base), window)
			if (c.congestionWindow < window) != (tunnel || delay > base/2) {
				t.Fatalf("competing senders reacted together with tunnel=%t delay=%s", tunnel, delay)
			}
		}
	}
}

func TestSharedSiteBoundsTunnelRefillOnlyWhileQueued(t *testing.T) {
	const mtu = 1200
	const base = 12 * time.Millisecond
	var stats utils.ConnectionStats
	var rtt utils.RTTStats
	rtt.UpdateRTT(base, 0)
	stats.BraidPathSessions.Store(1)
	now := monotime.Now()
	stats.BraidPathPaceEnd.Store(int64(now.Add(4 * base)))
	c := NewRenoSender(&rtt, &stats, mtu, nil)
	c.congestionWindow = 96 * mtu
	normal := c.startupIncrement(c.congestionWindow)
	stats.BraidPathSiteEnd.Store(int64(now.Add(4 * base)))
	if c.startupIncrement(c.congestionWindow) != mtu/4 || c.siteTransfer(now) {
		t.Fatal("the startup adjustment must precede the usual queue check")
	}
	c.congestionWindow = 160 * mtu
	if normal != mtu || c.startupIncrement(c.congestionWindow) != mtu/4 || c.acksPerIncrement() >= 160 {
		t.Fatal("unexpected opening or refill on a clear shared path")
	}
	rtt.UpdateRTT(base+time.Millisecond, 0)
	if c.startupIncrement(c.congestionWindow) != mtu/160 {
		t.Fatal("doubled into the first shared queue")
	}
	rtt.UpdateRTT(base+2*time.Millisecond, 0)
	if c.acksPerIncrement() != 160 {
		t.Fatal("a competing download cannot keep up with rapid tunnel refill")
	}
	c.OnDelivery(now.Add(5*base), mtu)
	if stats.BraidPathSiteEnd.Load() != 0 || c.acksPerIncrement() >= 160 {
		t.Fatal("stale website activity")
	}
}

func TestOrderedRefillNeedsClearACKsAfterLoss(t *testing.T) {
	const mtu = 1200
	const base = 32 * time.Millisecond
	for _, test := range []string{"active", "idle", "bulk", "queue", "ecn", "many", "expired", "full"} {
		var r utils.RTTStats
		var stats utils.ConnectionStats
		r.UpdateRTT(base, 0)
		stats.BraidPathSessions.Store(1)
		stats.BraidPathOrderedEnd.Store(int64(monotime.Now().Add(time.Second)))
		c := NewRenoSender(&r, &stats, mtu, nil)
		c.congestionWindow = 20 * mtu
		c.largestSentPacketNumber = 32
		c.OnPacketLost(25)
		if c.congestionWindow != 14*mtu {
			t.Fatal("ordered write changed loss response")
		}
		c.OnPacketAcked(29, c.congestionWindow)
		if c.acksPerIncrement() == 3 || c.congestionWindow != 14*mtu {
			t.Fatal("premature refill during recovery")
		}
		switch test {
		case "idle":
			stats.BraidPathOrderedEnd.Store(0)
		case "bulk":
			c.congestionWindow = 32 * mtu
			c.undoState.congestionWindow = 44 * mtu
		case "queue":
			r.UpdateRTT(base+6*time.Millisecond, 0)
		case "ecn":
			c.OnCongestionEvent(26)
		case "many":
			for pn := protocol.PacketNumber(26); pn <= 28; pn++ {
				c.OnPacketLost(pn)
			}
		case "expired":
			c.lossEnd = monotime.Now().Add(-time.Second)
		case "full":
			c.congestionWindow = c.undoState.congestionWindow
		}
		before := c.congestionWindow
		c.largestSentPacketNumber = 48
		for pn := protocol.PacketNumber(33); pn <= 35; pn++ {
			c.OnPacketAcked(pn, before)
		}
		if (c.congestionWindow == before+mtu) != (test == "active") {
			t.Fatalf("%s: window %d to %d", test, before, c.congestionWindow)
		}
	}
}

func TestLargeWindowFollowsOnlyFreshUnqueuedPace(t *testing.T) {
	const base = 88 * time.Millisecond
	var stats utils.ConnectionStats
	var rtt utils.RTTStats
	rtt.UpdateRTT(base, 0)
	c := NewRenoSender(&rtt, &stats, 1200, nil)
	now := monotime.Now()
	stats.BraidPathSessions.Store(1)
	stats.BraidPathPaceEnd.Store(int64(now.Add(4 * base)))
	c.hybridSlowStart.hystartFound = true
	c.congestionWindow = 3 << 20
	c.slowStartThreshold = 2 << 20
	c.bulk.start = now
	c.bulk.limit = c.bandwidthEstimate() * 9 / 8
	if c.acksPerIncrement() != 6 || !c.batchLimited(64<<10) {
		t.Fatal("pace exceeds flight but cannot be used")
	}
	for _, k := range []string{"loss", "busy", "old", "reached", "queue"} {
		prev := c.bulk
		switch k {
		case "loss":
			c.largestSentAtLastCutback = 1
		case "busy":
			c.bulk.saturated = c.bulk.limit
		case "old":
			c.bulk.start = now.Add(-2 * base)
		case "reached":
			c.bulk.limit = c.bandwidthEstimate()
		case "queue":
			rtt.UpdateRTT(base+4*time.Millisecond, 0)
		}
		if c.pacedRefill(base) {
			t.Fatalf("refill after %s", k)
		}
		c.bulk = prev
		c.largestSentAtLastCutback = protocol.InvalidPacketNumber
	}
}

func TestMediumBusyReturnAcrossTwoHalfRounds(t *testing.T) {
	const base = 24 * time.Millisecond
	const acked = 80 << 10
	for _, tc := range []struct {
		first, second uint64
		delay, want   time.Duration
	}{
		{12 << 10, 12 << 10, 4 * time.Millisecond, base / 6},
		{0, 12 << 10, 4 * time.Millisecond, 500 * time.Microsecond},
		{12 << 10, 0, 4 * time.Millisecond, 500 * time.Microsecond},
		{12 << 10, 12 << 10, 7 * time.Millisecond, 0},
		{1024, 1024, 4 * time.Millisecond, 500 * time.Microsecond},
	} {
		now := monotime.Now()
		var stats utils.ConnectionStats
		stats.BraidPathSessions.Store(1)
		stats.BraidPathPaceEnd.Store(int64(now.Add(4 * base)))
		var rtt utils.RTTStats
		rtt.UpdateRTT(base, 0)
		c := NewRenoSender(&rtt, &stats, 1200, nil)
		c.congestionWindow = 320 << 10
		c.OnDelivery(now, 1200)
		for range 32 {
			rtt.UpdateRTT(base+tc.delay, 0)
		}
		stats.BraidPathReturnUS.Store(5000)
		stats.BytesReceived.Add(tc.first)
		c.OnDelivery(now.Add(base/2), acked)
		stats.BytesReceived.Add(tc.second)
		c.OnDelivery(now.Add(base), acked)
		if c.bulk.reverse != tc.want {
			t.Errorf("return samples %+v gave %v", tc, c.bulk.reverse)
		}
	}
}
