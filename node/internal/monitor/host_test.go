package monitor

import (
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/settings"
	"context"
	"log/slog"
	"testing"
	"time"
)

func TestHostMonitor(t *testing.T) {
	dir := t.TempDir()
	if free, ok := availableDisk(dir); !ok || free == 0 {
		t.Fatal("missing filesystem reading")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	var o observer
	s := o.sample(ctx, dir)
	if !s.SleepKnown || !s.PressureKnown {
		t.Fatal("missing time or pressure telemetry")
	}
	o.lastSleep -= time.Second
	if !o.sample(ctx, dir).Sleeping {
		t.Fatal("unobserved suspend interval")
	}
	scheduler, err := scheduler.New(settings.Limits{MaxJobs: 1, MemoryBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	done := Start(ctx, dir, scheduler, slog.New(slog.DiscardHandler))
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("monitor did not stop")
	}
}
