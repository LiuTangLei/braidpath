package utils

import (
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
)

type SiteLeader uint32

const (
	NoLeader SiteLeader = iota
	WebsiteAhead
	TunnelAhead
)

// SiteDelivery compares acknowledged volume only while both types of
// transfer are active. It contains no connection, stream or peer identity.
type SiteDelivery struct {
	start   atomic.Int64
	site    atomic.Int64
	tunnel  atomic.Int64
	leading atomic.Uint32
}

func (d *SiteDelivery) Observe(now monotime.Time, base time.Duration, website bool, bytes int64) SiteLeader {
	start := d.start.Load()
	span := max(3*base, 32*time.Millisecond)
	elapsed := now.Sub(monotime.Time(start))
	if (start == 0 || elapsed >= span) && d.start.CompareAndSwap(start, int64(now)) {
		site, tunnel := d.site.Swap(0), d.tunnel.Swap(0)
		// Require actual service to both senders. Neither a first
		// burst nor counters from an earlier overlap qualify.
		leader := NoLeader
		if start != 0 && elapsed < 2*span && min(site, tunnel) >= 64<<10 {
			switch {
			case site > tunnel*5/4:
				leader = WebsiteAhead
			case tunnel > site*5/4:
				leader = TunnelAhead
			}
		}
		d.leading.Store(uint32(leader))
	}
	if website {
		d.site.Add(bytes)
	} else {
		d.tunnel.Add(bytes)
	}
	return SiteLeader(d.leading.Load())
}
