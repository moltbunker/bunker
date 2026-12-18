//go:build darwin || linux

package routing

import (
	"time"

	"bunker.local/node/internal/scheduler"
)

// ClockEstimate projects the original wall reading using monotonic elapsed
// time. Callers must check both this estimate and the current wall reading
// against the signed window. This detects some clock jumps and suspend
// events. It cannot certify UTC or the operator's initial uncertainty bound.
func ClockEstimate(base, now time.Time, skew time.Duration) (time.Time, bool) {
	// Round(0) strips Go's monotonic clock reading. Wall-only timestamps
	// cannot independently establish elapsed time.
	if skew < 0 || skew > 24*time.Hour || base == base.Round(0) || now == now.Round(0) {
		return time.Time{}, false
	}
	return elapsedEstimate(base.Round(0), now.Round(0), now.Sub(base), skew)
}

func elapsedEstimate(base, wall time.Time, elapsed, skew time.Duration) (time.Time, bool) {
	if elapsed < 0 || elapsed > 24*time.Hour || wall.Before(base) {
		return time.Time{}, false
	}
	estimate := base.Add(elapsed)
	if wall.Sub(estimate).Abs() > min(scheduler.WakeThreshold, skew) {
		return time.Time{}, false
	}
	return estimate, true
}
