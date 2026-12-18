//go:build darwin || linux

package routing

import (
	"time"

	"bunker.local/node/internal/scheduler"
)

// DescribeAvailability requires the same enrolled grant and clock samples
// used for dispatch. A clock fault takes precedence over all timestamps.
// During the uncertainty interval around expiry, routing stops but expiry
// cannot yet be established. This report never authorizes a request.
func DescribeAvailability(g Grant, wall, estimate time.Time, clockOK bool) Availability {
	members := g.Members()
	if len(members) == 0 {
		return Availability{}
	}
	out := Availability{
		Release: g.Release().Digest, Activation: g.Digest(),
		IssuedMS: g.IssuedMS(), ExpiresMS: g.ExpiresMS(), ClockErrorMS: g.Uncertainty().Milliseconds(),
		Window: WindowClockLost,
	}
	if len(members) == 4 {
		out.HandoverMS = members[3].Slot.StartsMS
	}
	if !clockOK || wall.IsZero() || estimate.IsZero() || wall.UnixMilli() <= 0 || estimate.UnixMilli() <= 0 ||
		wall.Round(0).Sub(estimate.Round(0)).Abs() > min(g.Uncertainty(), scheduler.WakeThreshold) {
		return out
	}
	out.ObservedMS, out.EstimateMS = wall.UnixMilli(), estimate.UnixMilli()
	end := time.UnixMilli(g.ExpiresMS())
	skew := g.Uncertainty()
	switch {
	case !wall.Add(-skew).Before(end) && !estimate.Add(-skew).Before(end):
		out.Window = WindowExpired
	case !wall.Add(skew).Before(end) || !estimate.Add(skew).Before(end):
		out.Window = WindowCutoff
	case !g.ValidAt(wall) || !g.ValidAt(estimate):
		out.Window = WindowBeforeStart
	default:
		out.Window = WindowEligible
		for i, m := range members {
			if g.Check(m, wall) == nil && g.Check(m, estimate) == nil {
				out.Eligible |= 1 << i
			}
		}
	}
	return out
}
