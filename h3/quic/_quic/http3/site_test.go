package http3

import (
	"net/netip"
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
)

func TestSharedWebsiteRequiresActiveBulkOnTheSameRoute(t *testing.T) {
	var traffic, other siteTraffic
	r := siteRoute{netip.MustParseAddrPort("192.0.2.1:443"), netip.MustParseAddr("192.0.2.2"), "one.test"}
	if traffic.websiteWrite(r, monotime.Now()) {
		t.Fatal("inactive server")
	}
	d := traffic.join(r)
	if traffic.websiteWrite(r, monotime.Now()) {
		t.Fatal("idle session")
	}
	if traffic.join(r) != d {
		t.Fatal("sessions on one route weren't combined")
	}
	if !d.tunnelWrite() {
		t.Fatal("tunnel missed simultaneous site demand")
	}
	now := monotime.Now()
	if !traffic.websiteWrite(r, now) || activeWrite(d.tunnel.Load(), now.Add(65*time.Millisecond)) || activeWrite(d.website.Load(), now.Add(65*time.Millisecond)) {
		t.Fatal("unbounded or missing demand")
	}
	name, peer, listener := r, r, r
	name.host = "two.test"
	peer.peer = netip.MustParseAddr("192.0.2.3")
	listener.local = netip.MustParseAddrPort("192.0.2.1:8443")
	if traffic.websiteWrite(name, now) || traffic.websiteWrite(peer, now) || traffic.websiteWrite(listener, now) || other.websiteWrite(r, now) {
		t.Fatal("shared pressure outside the route")
	}
	traffic.leave(r)
	if !traffic.websiteWrite(r, now) {
		t.Fatal("removed a live session")
	}
	traffic.leave(r)
	d.tunnelWrite()
	if traffic.websiteWrite(r, monotime.Now()) || len(traffic.active) != 0 {
		t.Fatal("retained a closed route")
	}
}
