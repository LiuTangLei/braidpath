package quic

import (
	"testing"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/wire"
)

func TestBraidPathPayloadLimit(t *testing.T) {
	const standard = protocol.StandardPacketSize
	c := &Conn{config: &Config{EnableDatagrams: true}}
	if c.receiveLimit() != standard {
		t.Fatal("ordinary HTTP/3 receive limit changed")
	}
	c.config.EnableStreamResetPartialDelivery = true
	if c.receiveLimit() != protocol.MaxPacketBufferSize || c.maxMTU() != standard {
		t.Fatal("WebTransport must not raise the initial transmit limit")
	}
	const now monotime.Time = 1
	const current = standard - 12
	c.handshakeConfirmed = true
	c.peerParams.Store(&wire.TransportParameters{MaxUDPPayloadSize: 1620})
	f := newMTUDiscoverer(nil, current, standard, nil)
	c.mtuDiscoverer = f
	c.connStats.BraidPathSessions.Add(1)
	c.extendBraidPathMTU(now)
	if f.max() != standard || !f.lastProbeTime.IsZero() {
		t.Fatal("started a disabled probe")
	}
	c.connStats.BraidPathSessions.Add(-1)
	f.Start(now)
	c.extendBraidPathMTU(now)
	if f.max() != standard {
		t.Fatal("started a probe without an authenticated session")
	}
	c.connStats.BraidPathSessions.Add(1)
	c.extendBraidPathMTU(now)
	if f.max() != 1620 || f.CurrentSize() != current {
		t.Fatal("ignored peer limit or promoted unconfirmed MTU")
	}
	ping, size := f.GetPing(now)
	if size <= standard || size > 1620 || f.CurrentSize() != current {
		t.Fatalf("unexpected probe size %d", size)
	}
	ping.Handler.OnAcked(ping.Frame)
	if f.CurrentSize() != size {
		t.Fatal("acknowledged size not applied")
	}
}
