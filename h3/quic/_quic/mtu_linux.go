package quic

import "github.com/quic-go/quic-go/internal/protocol"

// BeginBraidPath enables the server connection's WebTransport settings
// while a session is authenticated. Linux keeps quic-go's own GSO path.
func (c *Conn) BeginBraidPath() func() {
	if c.perspective != protocol.PerspectiveServer {
		return func() {}
	}
	c.changeBraidPathSessions(1)
	return func() { c.changeBraidPathSessions(-1) }
}
