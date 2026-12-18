//go:build darwin || linux

package routing

import (
	"testing"
	"time"

	"bunker.local/node/internal/scheduler"
)

func TestStandbyClock(t *testing.T) {
	base := time.Now()
	const skew = 40 * time.Millisecond
	for _, pair := range [][2]time.Time{{base.Round(0), base}, {base, base.Round(0)}, {base, base.Add(-time.Nanosecond)}} {
		if _, ok := ClockEstimate(pair[0], pair[1], skew); ok {
			t.Fatal("accepted wall-only time or regression")
		}
	}
	for _, invalid := range []time.Duration{-1, 24*time.Hour + 1} {
		if _, ok := ClockEstimate(base, base, invalid); ok {
			t.Fatal("invalid clock bound accepted", invalid)
		}
	}
	start := base.Round(0)
	cut := start.Add(time.Second)
	// A 300ms wall clock step, less than the generic sleep detection
	// threshold, must not start D when 200ms remain before handover.
	for _, delta := range []time.Duration{300 * time.Millisecond, -300 * time.Millisecond, skew + 1, -skew - 1} {
		elapsed := 800 * time.Millisecond
		if _, ok := elapsedEstimate(start, start.Add(elapsed+delta), elapsed, skew); ok {
			t.Fatal("jump outside declared bound", delta)
		}
	}
	if _, ok := elapsedEstimate(start, cut.Add(scheduler.WakeThreshold+1), time.Second, time.Second); ok {
		t.Fatal("possible suspend accepted under wide bound")
	}
	// Even inside the uncertainty budget the timer must wait for the slower
	// of the two observations. A wall clock exactly at cut+skew is not enough.
	advanced := cut.Add(skew)
	estimate, ok := elapsedEstimate(start, advanced, time.Second, skew)
	if !ok || !estimate.Before(advanced) {
		t.Fatal("lost conservative estimate")
	}
	estimate, ok = ClockEstimate(base, base.Add(time.Second+skew), skew)
	if !ok || !estimate.Equal(advanced) {
		t.Fatal("missed exact lower bound")
	}
}
