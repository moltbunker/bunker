//go:build darwin || linux

package appclient

import (
	"time"

	"bunker.local/node/internal/routing"
)

func (c *readerGuard) observe(g routing.Grant) (clockReading, bool) {
	now, ok := c.sample(g, 0)
	return now, ok && g.ValidAt(now.wall) && g.ValidAt(now.estimate)
}

// Keep clock trust separate from the authorization window. A diagnostic
// still needs both readings after expiry. Serialize samples so concurrent
// requests cannot mistake another reader's later sample for a rollback.
func (c *readerGuard) sample(g routing.Grant, completedMS int64) (clockReading, bool) {
	if c == nil {
		// Standalone discovery and query have no enrolled reader history.
		now := time.Now()
		return clockReading{now, now}, now.UnixMilli() >= completedMS
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lost {
		return clockReading{}, false
	}
	now := time.Now()
	// The fixed profile uses wall time for both fields. Its zero uncertainty
	// is not an assertion that two independent clocks have nanosecond parity.
	estimate, ok := now, true
	if skew := g.Uncertainty(); skew != 0 {
		estimate, ok = routing.ClockEstimate(c.anchor, now, skew)
	}
	if !ok || now.Before(c.last) || now.Round(0).Before(c.last.Round(0)) || now.UnixMilli() < completedMS {
		c.lost = true
		return clockReading{}, false
	}
	c.last = now
	return clockReading{now, estimate}, true
}

func (t clockReading) permits(g routing.Grant, m routing.Member) bool {
	return g.Check(m, t.wall) == nil && g.Check(m, t.estimate) == nil
}

func (c *readerGuard) permits(now clockReading, g routing.Grant, m routing.Member) bool {
	if !now.permits(g, m) {
		return false
	}
	if c == nil || c.excluded.Load() == 0 {
		return true
	}
	ordinal := memberOrdinal(g, m)
	return ordinal != 0 && c.excluded.Load()&(1<<(ordinal-1)) == 0
}

func (c *readerGuard) check(g routing.Grant, m routing.Member) error {
	now, ok := c.observe(g)
	if !ok || !c.permits(now, g, m) {
		return routing.ErrInvalid
	}
	return nil
}

// Use the smaller of the remaining windows. Keep the monotonic deadline
// so a wall adjustment cannot silently extend an in-flight request.
func (t clockReading) deadline(ms int64, skew time.Duration) time.Time {
	end := time.UnixMilli(ms).Add(-skew)
	return t.wall.Add(min(end.Sub(t.wall), end.Sub(t.estimate)))
}
