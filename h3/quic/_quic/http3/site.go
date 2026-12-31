package http3

import (
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/utils"
)

// Only authenticated sessions create entries. Each HTTP/3 server keeps
// its own table, scoped to the local listener, TLS name and return IP.
// A peer address is a scheduling hint, never a connection identity.
type siteRoute struct {
	local netip.AddrPort
	peer  netip.Addr
	host  string
}

type siteDemand struct {
	sessions int
	tunnel   atomic.Int64
	website  atomic.Int64
	delivery utils.SiteDelivery
}

type siteTraffic struct {
	mu     sync.RWMutex
	active map[siteRoute]*siteDemand
}

func (c *rawConn) siteRoute() (siteRoute, bool) {
	if c == nil || c.bpTraffic == nil {
		return siteRoute{}, false
	}
	local, ok := c.conn.LocalAddr().(*net.UDPAddr)
	remote, valid := c.conn.RemoteAddr().(*net.UDPAddr)
	if !ok || !valid {
		return siteRoute{}, false
	}
	host := c.conn.ConnectionState().TLS.ServerName
	return siteRoute{local.AddrPort(), remote.AddrPort().Addr().Unmap(), host}, host != ""
}

func (t *siteTraffic) join(r siteRoute) *siteDemand {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.active == nil {
		t.active = make(map[siteRoute]*siteDemand)
	}
	d := t.active[r]
	if d == nil {
		d = new(siteDemand)
		t.active[r] = d
	}
	d.sessions++
	return d
}

func (t *siteTraffic) leave(r siteRoute) {
	t.mu.Lock()
	defer t.mu.Unlock()
	d := t.active[r]
	d.sessions--
	if d.sessions == 0 {
		delete(t.active, r)
	}
}

// Measure delivery only on recent overlapping writes. The
// connections keep independent congestion windows and flow control.
func activeWrite(last int64, now monotime.Time) bool {
	return last != 0 && now.Sub(monotime.Time(last)) <= 16*time.Millisecond
}

func (d *siteDemand) tunnelWrite() bool {
	now := monotime.Now()
	d.tunnel.Store(int64(now))
	return activeWrite(d.website.Load(), now)
}

func (t *siteTraffic) websiteWrite(r siteRoute, now monotime.Time) *siteDemand {
	t.mu.RLock()
	d := t.active[r]
	t.mu.RUnlock()
	if d == nil {
		return nil
	}
	d.website.Store(int64(now))
	if activeWrite(d.tunnel.Load(), now) {
		return d
	}
	return nil
}

func (w *responseWriter) noteSiteTransfer() {
	traffic := w.conn.bpTraffic
	if traffic == nil {
		return
	}
	traffic.mu.RLock()
	active := len(traffic.active) > 0
	traffic.mu.RUnlock()
	if !active {
		return
	}
	if route, ok := w.conn.siteRoute(); ok {
		if d := traffic.websiteWrite(route, monotime.Now()); d != nil {
			w.conn.conn.NoteBraidPathSite(&d.delivery)
		}
	}
}
