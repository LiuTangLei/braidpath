package http3

import (
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/quicvarint"
)

func (w *responseWriter) BeginBraidPath(report func(sent, lost, cwnd, rttUS, datagramLimit uint64) uint64, input func([]byte) bool) (release func(), newLoss func() bool, beginRecord func(id quic.StreamID, bulk, shortRecord, ordered bool) func(), sample func()) {
	conn := w.conn.conn
	end := conn.BeginBraidPath()
	release = end
	// Upgrade has already checked both SETTINGS and the CONNECT request.
	// Keep the usual parser for qlog and all other streams on the connection.
	if s, ok := w.str.datagramStream.(*stateTrackingStream); ok && w.conn.qlogger == nil {
		receive := s.braidPathInput(uint64(s.StreamID()/4), input)
		detach := conn.RegisterBraidPathInput(receive)
		release = func() {
			detach()
			end()
		}
	}
	beginRecord = conn.NewBraidPathWriter()
	if route, ok := w.conn.siteRoute(); ok {
		traffic := w.conn.bpTraffic
		demand := traffic.join(route)
		closeSession := release
		release = func() {
			traffic.leave(route)
			closeSession()
		}
		write := beginRecord
		beginRecord = func(id quic.StreamID, bulk, shortRecord, ordered bool) func() {
			if bulk && !ordered && demand.tunnelWrite() {
				conn.NoteBraidPathSite(&demand.delivery)
			}
			return write(id, bulk, shortRecord, ordered)
		}
	}
	return release, conn.NewBraidPathLossReader(), beginRecord, conn.NewBraidPathSampler(report)
}

func (s *stateTrackingStream) braidPathInput(id uint64, input func([]byte) bool) func([]byte) bool {
	return func(b []byte) bool {
		quarter, n, err := quicvarint.Parse(b)
		if err != nil || quarter != id || !s.mx.TryLock() {
			return false
		}
		active := s.recvErr == nil && !s.datagramsRejected && len(s.queue) == 0
		s.mx.Unlock()
		return active && input(b[n:])
	}
}
