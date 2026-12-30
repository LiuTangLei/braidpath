package quic

import (
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/udp"
)

// BeginBraidPath reserves the native send path for a server connection
// and the read path for its shared UDP socket. Only clients can switch
// their sendConn during migration. An HTTP/3 connection can carry more
// than one authenticated session.
func (c *Conn) BeginBraidPath() func() {
	if c.perspective == protocol.PerspectiveServer {
		if sender, ok := c.conn.(*sconn); ok {
			if stop := udp.StartBatch(sender.Conn); stop != nil {
				c.changeBraidPathSessions(1)
				return func() {
					c.changeBraidPathSessions(-1)
					stop()
				}
			}
		}
	}
	return func() {}
}
