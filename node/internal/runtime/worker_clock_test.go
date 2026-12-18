package runtime

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"bunker.local/node/internal/scheduler"
)

func TestWorkerClock(t *testing.T) {
	start := time.Now()
	deadline := start.Add(3 * time.Second)
	healthy := scheduler.HostHealth{Fresh: true}
	for _, tc := range []struct {
		health          scheduler.HostHealth
		active, elapsed time.Duration
		want            error
	}{
		{healthy, time.Second, time.Second, nil},
		{scheduler.HostHealth{Fresh: true, MemoryPressure: true}, time.Second, time.Second, ErrPressure},
		{scheduler.HostHealth{Fresh: true, Sleeping: true}, time.Second, time.Second, scheduler.ErrPaused},
		{scheduler.HostHealth{}, time.Second, time.Second, scheduler.ErrSample},
		{healthy, time.Second, -time.Nanosecond, scheduler.ErrSample},
		{healthy, -time.Second, time.Second, scheduler.ErrSample},
		// A suspend can end between monitor polls, even during drain.
		{healthy, time.Second, 2 * time.Second, scheduler.ErrPaused},
		{healthy, time.Second, 3 * time.Second, context.DeadlineExceeded},
		{healthy, 3 * time.Second, time.Second, context.DeadlineExceeded},
		{healthy, 3*time.Second - time.Millisecond, 3 * time.Second, context.DeadlineExceeded},
	} {
		err := workerHealth(start, deadline, start.Add(tc.active), tc.elapsed, tc.health)
		if !errors.Is(err, tc.want) {
			t.Errorf("%+v active=%v elapsed=%v got %v, want %v", tc.health, tc.active, tc.elapsed, err, tc.want)
		}
		if err != nil && classify(nil, err) != neutral {
			t.Errorf("penalized the guest for %v", err)
		}
	}
}

func TestWorkerClockCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		start := time.Now()
		stopped := make(chan error, 1)
		go watchWorker(ctx, cancel, func() error {
			// The host missed a whole minute while the Go process clock
			// advanced by one tick. Telemetry still reports a healthy host.
			return workerHealth(start, start.Add(6*time.Second), time.Now(), time.Minute, scheduler.HostHealth{Fresh: true})
		}, stopped)
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
			t.Fatal("late worker remained active")
		}
		if !errors.Is(<-stopped, context.DeadlineExceeded) {
			t.Fatal("missing elapsed deadline")
		}
	})
}
