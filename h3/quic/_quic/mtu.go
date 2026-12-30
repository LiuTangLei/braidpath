package quic

import (
	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
)

// The peer learns the receive limit at handshake time, before any HTTP
// request. Keep ordinary listeners and outbound connections at 1452.
func (c *Conn) receiveLimit() protocol.ByteCount {
	if c.config.EnableDatagrams && c.config.EnableStreamResetPartialDelivery {
		return protocol.MaxPacketBufferSize
	}
	return protocol.StandardPacketSize
}

// Called on the connection run loop. Only extend a completed, enabled
// search which reached the original ceiling. Keep the acknowledged size
// until a padded probe succeeds and respect the peer's limit.
func (c *Conn) extendBraidPathMTU(now monotime.Time) {
	if c.bpProbed || !c.handshakeConfirmed || c.connStats.BraidPathSessions.Load() == 0 {
		return
	}
	f := c.mtuDiscoverer
	if f == nil || f.lastProbeTime.IsZero() || !f.done() ||
		f.CurrentSize() < protocol.StandardPacketSize-maxMTUDiff {
		return
	}
	c.bpProbed = true
	if limit := c.maxMTU(); limit > protocol.StandardPacketSize {
		f.Reset(f.CurrentSize(), limit)
		f.Start(now)
	}
}
