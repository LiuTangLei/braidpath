package quic

import (
	"testing"

	"github.com/quic-go/quic-go/internal/protocol"
)

func TestBraidPathSessionScope(t *testing.T) {
	client := &Conn{perspective: protocol.PerspectiveClient}
	release := client.BeginBraidPath()
	if client.connStats.BraidPathSessions.Load() != 0 {
		t.Fatal("client connection opted into server probes")
	}
	release()

	server := testBraidPathServer(protocol.DefaultMaxIncomingUniStreams, func(uint64) {})
	server.bpProbed = true
	first, second := server.BeginBraidPath(), server.BeginBraidPath()
	first()
	if server.maxMTU() != protocol.MaxPacketBufferSize {
		t.Fatal("another authenticated session is still open")
	}
	second()
	if server.maxMTU() != protocol.StandardPacketSize {
		t.Fatal("extended probes enabled after the last session closed")
	}
}
