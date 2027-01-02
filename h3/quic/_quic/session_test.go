package quic

import (
	"context"
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/internal/wire"
)

func testBraidPathServer(limit uint64, grant func(uint64)) *Conn {
	m := newIncomingStreamsMap(protocol.StreamTypeUni,
		func(protocol.StreamID) *ReceiveStream { return &ReceiveStream{} },
		limit, false, func(f wire.Frame) { grant(uint64(f.(*wire.MaxStreamsFrame).MaxStreamNum)) },
		protocol.PerspectiveServer)
	return &Conn{perspective: protocol.PerspectiveServer, config: &Config{MaxIncomingUniStreams: int64(limit)}, streamsMap: &streamsMap{incomingUniStreams: m}}
}

func testBulkServer(t *testing.T) *Conn {
	t.Helper()
	const side = protocol.PerspectiveServer
	c := testBraidPathServer(23, func(uint64) { t.Fatal("changed custom limit") })
	c.rttStats = utils.NewRTTStats()
	c.framer = newFramer(nil)
	m := newOutgoingStreamsMap(protocol.StreamTypeUni, func(id protocol.StreamID) *SendStream {
		return newSendStream(context.Background(), id, c, nil, false)
	}, func(wire.Frame) { t.Fatal("unexpected control frame") }, side)
	c.streamsMap.outgoingUniStreams = m
	m.SetMaxStream(protocol.StreamNum(7).StreamID(protocol.StreamTypeUni, side))
	return c
}

func TestBraidPathSiteTiming(t *testing.T) {
	for _, ms := range []time.Duration{3, 12, 24, 48, 50, 73} {
		c := testBulkServer(t)
		c.rttStats.UpdateRTT(ms*time.Millisecond, 0)
		var share utils.SiteDelivery
		c.NoteBraidPathSite(&share)
		if marked := c.connStats.BraidPathSiteEnd.Load() != 0; marked != (ms > 3 && ms <= 50) {
			t.Fatalf("website at %d ms: marked=%v", ms, marked)
		} else if marked != (c.connStats.BraidPathDelivery.Load() == &share) {
			t.Fatal("unexpected shared delivery sample")
		}
		if c.connStats.BraidPathSessions.Load() != 0 || c.connStats.BraidPathPaceEnd.Load() != 0 {
			t.Fatal("website gained tunnel state")
		}
	}
}

func TestBraidPathBulkAckFrequency(t *testing.T) {
	c := testBulkServer(t)
	c.rttStats.UpdateRTT(500*time.Microsecond, 0)
	const id StreamID = 3
	delay := time.Millisecond
	c.peerParams.Store(&wire.TransportParameters{MinAckDelay: &delay, MaxAckDelay: 25 * time.Millisecond})
	c.scheduleBraidPathBulk(id, false, false)
	if len(c.framer.controlFrames) != 0 {
		t.Fatal("requested ACKs without an active session")
	}
	c.changeBraidPathSessions(1)
	c.peerParams.Store(&wire.TransportParameters{MaxAckDelay: 25 * time.Millisecond})
	c.scheduleBraidPathBulk(id, false, false)
	long := 3 * time.Millisecond
	c.peerParams.Store(&wire.TransportParameters{MinAckDelay: &long, MaxAckDelay: 25 * time.Millisecond})
	c.scheduleBraidPathBulk(id, false, false)
	if len(c.framer.controlFrames) != 0 {
		t.Fatal("requested an unsupported ACK frequency")
	}
	c.peerParams.Store(&wire.TransportParameters{MinAckDelay: &delay, MaxAckDelay: 25 * time.Millisecond})
	c.scheduleBraidPathBulk(id, false, false)
	c.changeBraidPathSessions(1)
	c.scheduleBraidPathBulk(id, false, false)
	c.changeBraidPathSessions(-1)
	if len(c.framer.controlFrames) != 1 {
		t.Fatal("expected one ACK request while still active")
	}
	c.changeBraidPathSessions(-1)
	c.changeBraidPathSessions(1)
	c.scheduleBraidPathBulk(id, false, false)
	c.changeBraidPathSessions(-1)
	if len(c.framer.controlFrames) != 4 {
		t.Fatal("each bulk session must restore the original ACK behavior")
	}
	for n, frame := range c.framer.controlFrames {
		f := frame.(*wire.AckFrequencyFrame)
		batch, wait := uint64(6), 2*time.Millisecond
		if n%2 != 0 {
			batch, wait = 1, 25*time.Millisecond
		}
		if f.SequenceNumber != uint64(n+1) || f.AckElicitingThreshold != batch ||
			f.RequestMaxAckDelay != wait || f.ReorderingThreshold != 1 {
			t.Fatalf("unexpected ACK request at %d: %+v", n, f)
		}
	}
}

func TestBraidPathBulkScheduling(t *testing.T) {
	c := testBulkServer(t)
	m := c.streamsMap.outgoingUniStreams
	open := func() *SendStream {
		s, err := m.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	small, bulk := open(), open()
	opening, later := open(), open()
	c.rttStats.UpdateRTT(84*time.Millisecond, 0)
	minDelay := 4 * time.Millisecond
	c.peerParams.Store(&wire.TransportParameters{MinAckDelay: &minDelay, MaxAckDelay: 25 * time.Millisecond})
	c.connStats.PacketsSent.Store(21)
	c.scheduleBraidPathBulk(opening.StreamID(), false, false)
	if c.connStats.BraidPathBulkEnd.Load() != 0 {
		t.Fatal("probe without an active session")
	}
	c.changeBraidPathSessions(1)
	c.scheduleBraidPathBulk(opening.StreamID(), false, false)
	if u, inc, _ := opening.priority(); inc || u != defaultUrgency+1 || c.connStats.BraidPathBulkEnd.Load() != 21+256 {
		t.Fatal("expected lower bulk priority and a bounded opening probe")
	}
	if len(c.framer.controlFrames) != 0 {
		t.Fatal("batched ACKs on a long path before the first MiB")
	}
	if c.connStats.BraidPathPaceEnd.Load() == 0 || c.connStats.BraidPathShortOpening.Load() {
		t.Fatal("ordinary bulk needs sampling without the short-record cap")
	}
	c.changeBraidPathSessions(-1)
	c.changeBraidPathSessions(1)
	c.scheduleBraidPathBulk(opening.StreamID(), true, false)
	if !c.connStats.BraidPathShortOpening.Load() || c.connStats.BraidPathPaceEnd.Load() == 0 || len(c.framer.controlFrames) != 0 {
		t.Fatal("a short paced opening needs sampling without batching ACKs")
	}
	c.changeBraidPathSessions(-1)
	if c.connStats.BraidPathShortOpening.Load() {
		t.Fatal("detaching retained the short opening hint")
	}
	c.changeBraidPathSessions(1)
	c.connStats.BraidPathPaceEnd.Store(0)
	c.connStats.BytesSent.Store(128 << 10)
	c.scheduleBraidPathBulk(opening.StreamID(), false, false)
	if c.connStats.BraidPathPaceEnd.Load() == 0 || len(c.framer.controlFrames) != 0 {
		t.Fatal("the next large flight needs delivery sampling but still needs prompt ACKs")
	}
	c.connStats.BraidPathPaceEnd.Store(0)
	c.connStats.BytesSent.Store(0)
	c.rttStats.UpdateRTT(100*time.Millisecond, 0)
	for range 64 {
		c.rttStats.UpdateRTT(160*time.Millisecond, 0)
	}
	c.scheduleBraidPathBulk(opening.StreamID(), false, false)
	if c.connStats.BraidPathPaceEnd.Load() == 0 || len(c.framer.controlFrames) != 0 {
		t.Fatal("a stable opening step needs delivery samples without batching ACKs")
	}
	c.connStats.BraidPathPaceEnd.Store(0)
	c.connStats.PacketsLost.Store(5)
	c.connStats.CongestionWindow.Store(32 << 10)
	sample := c.NewBraidPathSampler(func(sent, lost, cwnd, rttUS, datagramLimit uint64) uint64 {
		if datagramLimit != 0 {
			t.Fatal("reported datagram space before negotiation")
		}
		if rttUS != 84_000 {
			t.Fatalf("expected the minimum measured RTT, got %d us", rttUS)
		}
		if sent != 860-21 || lost != 0 || cwnd != 128<<10 {
			t.Fatalf("unexpected sample: sent %d, lost %d, cwnd %d", sent, lost, cwnd)
		}
		return 3200
	})
	c.connStats.CongestionWindow.Store(128 << 10)
	c.connStats.BytesSent.Store(1 << 20)
	c.connStats.PacketsSent.Store(860)
	c.connStats.PacketsLost.Store(4) // a spurious loss before admission
	sample()
	if c.connStats.BraidPathReturnUS.Load() != 3200 {
		t.Fatal("missing return queue sample")
	}
	c.scheduleBraidPathBulk(later.StreamID(), false, false)
	if u, inc, _ := later.priority(); inc || u != defaultUrgency+1 || c.connStats.BraidPathBulkEnd.Load() != 21+256 {
		t.Fatal("expected lower bulk priority without another startup probe")
	}
	if u, inc, _ := small.priority(); u != defaultUrgency || !inc {
		t.Fatal("scheduling bulk data changed another stream")
	}
	if c.connStats.BraidPathPaceEnd.Load() == 0 {
		t.Fatal("missing delivery interval on a long bulk stream")
	}
	c.scheduleBraidPathBulk(later.StreamID(), false, false)
	if len(c.framer.controlFrames) != 1 {
		t.Fatal("expected exactly one ACK request for long bulk transfers")
	}
	req := c.framer.controlFrames[0].(*wire.AckFrequencyFrame)
	if req.AckElicitingThreshold != 6 || req.RequestMaxAckDelay != 8*time.Millisecond || req.ReorderingThreshold != 1 {
		t.Fatalf("wrong long path ACK request: %+v", req)
	}
	c.changeBraidPathSessions(-1)
	if len(c.framer.controlFrames) != 2 || c.bpAckSeq.Load() != 2 {
		t.Fatal("ACK policy not restored after long bulk transfer")
	}
	if c.connStats.BraidPathBulkEnd.Load() != 0 || c.connStats.BraidPathPaceEnd.Load() != 0 || c.connStats.BraidPathReturnUS.Load() != 0 {
		t.Fatal("bulk pacing or probe survived the last session")
	}
	distant := open()
	c.rttStats.UpdateRTT(16*time.Millisecond+time.Microsecond, 0)
	c.scheduleBraidPathBulk(distant.StreamID(), false, false)
	if c.connStats.BraidPathPaceEnd.Load() != 0 {
		t.Fatal("unauthenticated bulk write enabled pacing")
	}
	c.changeBraidPathSessions(1)
	prefix := open()
	c.connStats.BytesSent.Store(128<<10 - 1)
	c.scheduleBraidPathBulk(prefix.StreamID(), false, false)
	if u, inc, _ := prefix.priority(); inc || u != defaultUrgency ||
		c.connStats.BraidPathBulkEnd.Load() != c.connStats.PacketsSent.Load()+128 ||
		c.connStats.BraidPathPaceEnd.Load() == 0 {
		t.Fatal("expected delivery sampling during a bounded medium opening")
	}
	c.connStats.BytesSent.Store(128 << 10)
	c.scheduleBraidPathBulk(distant.StreamID(), false, false)
	if c.connStats.BraidPathPaceEnd.Load() == 0 {
		t.Fatal("medium path missing bulk pace")
	}
	if u, inc, _ := distant.priority(); inc || u != defaultUrgency+1 || len(c.framer.controlFrames) != 2 {
		t.Fatal("expected ordered medium bulk behind small replies without an ACK policy change")
	}
	c.changeBraidPathSessions(-1)
	c.rttStats.UpdateRTT(750*time.Microsecond, 0)
	c.scheduleBraidPathBulk(bulk.StreamID(), false, false)
	if u, inc, _ := bulk.priority(); u != defaultUrgency || inc {
		t.Fatal("expected non-incremental bulk stream at normal urgency")
	}
	if u, inc, _ := small.priority(); u != defaultUrgency || !inc {
		t.Fatal("another stream changed priority")
	}
	c.rttStats.UpdateRTT(749*time.Microsecond, 0)
	local := open()
	c.scheduleBraidPathBulk(local.StreamID(), false, false)
	if u, inc, _ := local.priority(); u != defaultUrgency || !inc {
		t.Fatal("unauthenticated sub-millisecond stream changed priority")
	}
	c.changeBraidPathSessions(1)
	c.scheduleBraidPathBulk(local.StreamID(), false, false)
	if u, inc, _ := local.priority(); u != defaultUrgency || inc || c.connStats.BraidPathPaceEnd.Load() != 0 {
		t.Fatal("expected contiguous local records without pacing")
	}
	if u, inc, _ := small.priority(); u != defaultUrgency || !inc {
		t.Fatal("local bulk write changed a different stream")
	}
	c.changeBraidPathSessions(-1)
}

func TestShortBulkPacingRequiresAnActiveSession(t *testing.T) {
	c := testBulkServer(t)
	s, err := c.streamsMap.outgoingUniStreams.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	c.rttStats.UpdateRTT(16*time.Millisecond, 0)
	c.scheduleBraidPathBulk(s.StreamID(), false, false)
	if c.connStats.BraidPathPaceEnd.Load() != 0 {
		t.Fatal("ordinary streams enabled short-path pacing")
	}
	c.changeBraidPathSessions(1)
	c.scheduleBraidPathBulk(s.StreamID(), false, false)
	if c.connStats.BraidPathPaceEnd.Load() == 0 || c.connStats.BraidPathBulkEnd.Load() != 0 {
		t.Fatal("short bulk should enable delivery sampling without an opening grant")
	}
	c.changeBraidPathSessions(-1)
	if c.connStats.BraidPathPaceEnd.Load() != 0 {
		t.Fatal("pacing survived session close")
	}
	c.changeBraidPathSessions(1)
	c.rttStats.UpdateRTT(6*time.Millisecond, 0)
	c.scheduleBraidPathBulk(s.StreamID(), false, false)
	if c.connStats.BraidPathPaceEnd.Load() == 0 || len(c.framer.controlFrames) != 0 {
		t.Fatal("short bulk needs pacing without changing the ACK policy")
	}
}

func TestBraidPathBulkWriterTracksOverlappingRecords(t *testing.T) {
	c := testBulkServer(t)
	c.rttStats.UpdateRTT(30*time.Millisecond, 0)
	c.changeBraidPathSessions(1)
	c.connStats.BytesSent.Store(1 << 20)
	begin := c.NewBraidPathWriter()
	a, b := begin(3, true, false, false), begin(7, true, false, false)
	b()
	if c.connStats.BraidPathBulkWrites.Load() != 1 || c.connStats.BraidPathPaceEnd.Load() == 0 {
		t.Fatal("lost the remaining writer")
	}
	c.changeBraidPathSessions(-1)
	a()
	if c.connStats.BraidPathBulkWrites.Load() != 0 || c.connStats.BraidPathPaceEnd.Load() != 0 {
		t.Fatal("late completion reactivated a closed session")
	}
}

func TestBraidPathOrderedPriority(t *testing.T) {
	c := testBulkServer(t)
	c.rttStats.UpdateRTT(84*time.Millisecond, 0)
	c.changeBraidPathSessions(1)
	begin := c.NewBraidPathWriter()
	for _, bulk := range []bool{false, true} {
		s, err := c.streamsMap.outgoingUniStreams.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		done := begin(s.StreamID(), bulk, false, true)
		if u, inc, _ := s.priority(); inc || u != defaultUrgency {
			t.Fatalf("ordered priority changed at bulk=%t: %d %t", bulk, u, inc)
		}
		if (done != nil) != bulk || (c.connStats.BraidPathPaceEnd.Load() != 0) != bulk ||
			(c.connStats.BraidPathBulkWrites.Load() != 0) != bulk {
			t.Fatalf("incorrect bulk pacing at bulk=%t", bulk)
		}
		if done != nil {
			done()
		}
	}
	if c.connStats.BraidPathBulkWrites.Load() != 0 {
		t.Fatal("ordered writer leaked")
	}
}

func TestBraidPathLossReader(t *testing.T) {
	c := new(Conn)
	c.connStats.PacketsLost.Store(12)
	first := c.NewBraidPathLossReader()
	if first() {
		t.Fatal("loss before the session must not count")
	}
	c.connStats.PacketsLost.Add(2)
	second := c.NewBraidPathLossReader()
	if !first() || first() || second() {
		t.Fatal("a new loss should be reported once per active reader")
	}
	c.connStats.PacketsLost.Add(1)
	if !first() || !second() {
		t.Fatal("readers must not consume each other's observations")
	}
}

func TestBraidPathStreamCredit(t *testing.T) {
	const usual = protocol.DefaultMaxIncomingUniStreams
	var grants []uint64
	c := testBraidPathServer(usual, func(n uint64) { grants = append(grants, n) })
	m := c.streamsMap.incomingUniStreams
	c.changeBraidPathSessions(1)
	c.changeBraidPathSessions(1)
	c.changeBraidPathSessions(-1)
	if len(grants) != 1 || grants[0] != 256 || m.maxNumStreams != 256 {
		t.Fatalf("overlapping sessions changed stream credit: %v", grants)
	}
	c.changeBraidPathSessions(-1)
	c.changeBraidPathSessions(1)
	c.changeBraidPathSessions(-1)
	if len(grants) != 1 || m.maxNumStreams != usual || m.bpBatchCredit {
		t.Fatal("reopening a session manufactured additional credit")
	}

	// MAX_STREAMS cannot be revoked. All previously issued IDs remain
	// valid, and the next grant should arrive at the ordinary limit.
	last := protocol.StreamNum(256).StreamID(protocol.StreamTypeUni, protocol.PerspectiveClient)
	if _, err := m.GetOrOpenStream(last); err != nil {
		t.Fatal(err)
	}
	for i := 0; i <= 256-usual; i++ {
		if i == 256-usual && (len(grants) != 1 || m.maxStream != last) {
			t.Fatalf("stream limit moved before old credit drained: %v", grants)
		}
		id := m.nextStreamToAccept
		if _, err := m.AcceptStream(context.Background()); err != nil {
			t.Fatal(err)
		}
		if err := m.DeleteStream(id); err != nil {
			t.Fatal(err)
		}
	}
	if len(grants) != 2 || grants[1] != 257 {
		t.Fatalf("expected normal credit renewal: %v", grants)
	}
}

func TestBraidPathCreditBatchAndLowWatermark(t *testing.T) {
	var grants []uint64
	c := testBraidPathServer(protocol.DefaultMaxIncomingUniStreams, func(n uint64) { grants = append(grants, n) })
	m := c.streamsMap.incomingUniStreams
	c.changeBraidPathSessions(1)
	open := func(n protocol.StreamNum) {
		t.Helper()
		if _, err := m.GetOrOpenStream(n.StreamID(protocol.StreamTypeUni, protocol.PerspectiveClient)); err != nil {
			t.Fatal(err)
		}
	}
	release := func() {
		t.Helper()
		id := m.nextStreamToAccept
		if _, err := m.AcceptStream(context.Background()); err != nil {
			t.Fatal(err)
		}
		if err := m.DeleteStream(id); err != nil {
			t.Fatal(err)
		}
	}

	open(33)
	for range 31 {
		release()
	}
	if len(grants) != 1 || grants[0] != 256 {
		t.Fatalf("sent a partial batch with ample credit: %v", grants)
	}
	release()
	release()
	open(159)
	if len(grants) != 2 || grants[1] != 288 {
		t.Fatalf("expected one complete batch: %v", grants)
	}
	// The 33rd release was held back. The peer may keep all other
	// streams open, so opening stream 160 must itself trigger the grant.
	open(160)
	if len(grants) != 3 || grants[2] != 289 {
		t.Fatalf("pending credit stranded at half window: %v", grants)
	}
	open(289)
	release()
	if len(grants) != 4 || grants[3] != 290 {
		t.Fatalf("waiting for a batch at the stream limit: %v", grants)
	}
	c.changeBraidPathSessions(-1)
}

func TestBraidPathKeepsConfiguredStreamLimit(t *testing.T) {
	for _, n := range []uint64{8, 512} {
		c := testBraidPathServer(n, func(uint64) { t.Fatal("unexpected stream grant") })
		c.changeBraidPathSessions(1)
		if m := c.streamsMap.incomingUniStreams; m.maxNumStreams != n || m.bpBatchCredit {
			t.Fatal("configured credit policy changed during admission")
		}
		c.changeBraidPathSessions(-1)
		if c.streamsMap.incomingUniStreams.maxNumStreams != n {
			t.Fatal("configured limit changed")
		}
	}
}

func TestBraidPathReceiveBurst(t *testing.T) {
	c := testBraidPathServer(23, func(uint64) { t.Fatal("changed custom stream limit") })
	q := &c.receivedPackets
	q.Init(nil)
	const regular = protocol.MaxConnUnprocessedPackets
	const busy = 4 * regular
	fill := func(source *pathReceiver) {
		t.Helper()
		for range busy + 1 {
			c.queuePacket(receivedPacket{}, source)
		}
	}
	fill(nil)
	if q.main.Len() != regular {
		t.Fatal("changed ordinary queue limit")
	}
	c.changeBraidPathSessions(1)
	c.changeBraidPathSessions(1)
	fill(nil)
	fill(new(pathReceiver))
	if q.main.Len() != busy || q.side.Len() != regular {
		t.Fatalf("unexpected pending packets: active=%d side=%d", q.main.Len(), q.side.Len())
	}
	c.changeBraidPathSessions(-1)
	if c.activeQueueLimit() != busy {
		t.Fatal("one active session remains")
	}
	c.changeBraidPathSessions(-1)
	if c.activeQueueLimit() != regular || q.main.Len() != busy {
		t.Fatal("restore ordinary admission without discarding queued packets")
	}
	for !q.Empty() {
		q.Pop()
	}
	fill(nil)
	if q.main.Len() != regular {
		t.Fatal("last session did not restore queue limit")
	}
}

func TestBraidPathGSOTurn(t *testing.T) {
	c := testBraidPathServer(protocol.DefaultMaxIncomingUniStreams, func(uint64) {})
	q := &c.receivedPackets
	q.Init(nil)
	if c.shouldYieldGSO(2) {
		t.Fatal("yielded without queued input")
	}
	if !q.Push(receivedPacket{}, nil, c.activeQueueLimit()) || !c.shouldYieldGSO(1) {
		t.Fatal("ordinary connection must yield on the first batch")
	}
	c.changeBraidPathSessions(1)
	if c.shouldYieldGSO(1) || !c.shouldYieldGSO(2) || !c.shouldYieldGSO(13) {
		t.Fatal("active session must yield after sending two or more packets")
	}
	c.changeBraidPathSessions(-1)
	if !c.shouldYieldGSO(1) {
		t.Fatal("last session did not restore the ordinary send turn")
	}
}

func TestOnlyAdmittedSmallOrderedWritesMarkFlight(t *testing.T) {
	c := testBulkServer(t)
	c.rttStats.UpdateRTT(30*time.Millisecond, 0)
	begin := c.NewBraidPathWriter()
	begin(3, false, false, true)
	if c.connStats.BraidPathOrderedEnd.Load() != 0 {
		t.Fatal("marked before admission")
	}
	c.changeBraidPathSessions(1)
	begin(3, false, false, false)
	if c.connStats.BraidPathOrderedEnd.Load() != 0 {
		t.Fatal("regular write marked an ordered flight")
	}
	begin(3, false, false, true)
	if c.connStats.BraidPathOrderedEnd.Load() == 0 || c.connStats.BraidPathPaceEnd.Load() != 0 {
		t.Fatal("ordered and bulk activity not distinguished")
	}
	c.changeBraidPathSessions(-1)
	if c.connStats.BraidPathOrderedEnd.Load() != 0 {
		t.Fatal("mark survived end of session")
	}
}

func TestBraidPathUploadUsesOnlyRecentApplicationReads(t *testing.T) {
	const base = 100 * time.Millisecond
	const window = protocol.DefaultInitialMaxData
	now := monotime.Now()
	for _, tc := range []struct {
		delta, limit protocol.ByteCount
		elapsed      time.Duration
		allow, grow  bool
	}{
		{window / 6, 2 * window, base / 2, true, true},
		{window / 6, 2 * window, base, true, false},
		{window / 3, 2 * window, base, true, true},
		{window / 3, 2 * window, 2 * base, true, false},
		{window / 3, 2 * window, base, false, false},
		{window / 3, window, base, true, false},
	} {
		c := testBulkServer(t)
		f := newConnectionFlowController(window, tc.limit, func(protocol.ByteCount) bool { return tc.allow }, c.rttStats, utils.DefaultLogger)
		c.connFlowController = f
		var u braidPathUpload
		f.AddBytesRead(window / 4)
		if !u.observe(c, now, base) || f.receiveWindowSize != window {
			t.Fatal("granted credit on a single read")
		}
		f.AddBytesRead(tc.delta)
		more := u.observe(c, now.Add(tc.elapsed), base)
		if (f.receiveWindowSize > window) != tc.grow || tc.grow && more {
			t.Errorf("unexpected window %d for %+v", f.receiveWindowSize, tc)
		}
	}
}
