package monitor

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/settings"
)

func testCapacity(t *testing.T) *scheduler.Scheduler {
	t.Helper()
	s, err := scheduler.New(settings.Limits{MaxJobs: 1, MemoryBytes: 512 << 20})
	if err != nil {
		t.Fatal(err)
	}
	// A previously healthy reading must be withdrawn on a failed refresh.
	err = s.Update(scheduler.Sample{
		ObservedAt: time.Now(), PowerKnown: true, PressureKnown: true, SleepKnown: true,
		FreeDiskBytes: 1 << 30, FreeMemoryBytes: 1 << 30,
	})
	if err != nil || !s.Stats().Available {
		t.Fatal("seed capacity", err)
	}
	return s
}

func requireWithdrawn(t *testing.T, s *scheduler.Scheduler) {
	t.Helper()
	if stats := s.Stats(); stats.Available || stats.Reason != "telemetry" || s.ActiveHealth().Fresh {
		t.Fatalf("retained capacity after failed observation: %+v", stats)
	}
	r, err := s.Reserve(t.Context(), scheduler.Job{ID: "diagnostic", MemoryBytes: 1})
	if r != nil || !errors.Is(err, scheduler.ErrSample) {
		r.Release()
		t.Fatal("admitted without telemetry", err)
	}
}

func TestSampleOnceInvalidOrCanceledWithdraws(t *testing.T) {
	dir := t.TempDir()
	canceled, stop := context.WithCancel(t.Context())
	stop()
	expired, cancel := context.WithDeadline(t.Context(), time.Unix(1, 0))
	defer cancel()
	for _, tc := range []struct {
		ctx  context.Context
		dir  string
		want error
	}{
		{canceled, dir, context.Canceled},
		{expired, dir, context.DeadlineExceeded},
		{t.Context(), filepath.Join(dir, "absent"), scheduler.ErrSample},
	} {
		s := testCapacity(t)
		for range 2 {
			if err := SampleOnce(tc.ctx, tc.dir, s); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			requireWithdrawn(t, s)
		}
	}
	if err := SampleOnce(t.Context(), dir, nil); !errors.Is(err, scheduler.ErrSample) {
		t.Fatal("missing scheduler accepted", err)
	}
}
