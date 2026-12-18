//go:build integration && cgo

package runtime

import (
	"context"
	"errors"
	"io"
	"os"
	"testing"
	"time"

	"bunker.local/node/internal/scheduler"
)

func TestRefuseWakeAfterStaging(t *testing.T) {
	worker := testWorker(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	staged, exchanged := false, false
	check := func() error {
		entries, err := os.ReadDir(worker.image.scratch)
		staged = err == nil && len(entries) == 1
		return scheduler.ErrPaused
	}
	got, err := attempt(ctx, worker.image, check, func(io.WriteCloser, io.Reader) (*portablePaper, error) {
		exchanged = true
		return nil, ErrProtocol
	})
	if !staged || exchanged || !errors.Is(err, scheduler.ErrPaused) || got != nil {
		t.Fatal("missed wake after staging", err)
	}
	if entries, err := os.ReadDir(worker.image.scratch); err != nil || len(entries) != 0 {
		t.Fatal("stale worker image retained")
	}
}

// Only the host events are synthetic. Each admitted call stages and
// supervises the real, hardened development worker on this Mac.
func paperDuring(t *testing.T, worker *supervisor, capacity *scheduler.Scheduler, change func()) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	req := fixture(t, "paper-index", "search", "wake")
	req.Event.Payload = []byte("search")
	grant := testGrant(req)
	invoke := func() error {
		result, err := worker.supervise(ctx, capacity, grant, req)
		if err != nil && result != nil {
			return errors.New("retained a decision alongside an error")
		}
		if err == nil && string(result.GetDecision().GetReply()) != "p002\np003" {
			return errors.New("wrong search result")
		}
		return err
	}
	if change == nil {
		return invoke()
	}
	// Report a host event after admission while the private worker is staged.
	done := make(chan error, 1)
	go func() { done <- invoke() }()
	for {
		entries, err := os.ReadDir(worker.image.scratch)
		if err == nil && len(entries) != 0 && capacity.Stats().ActiveJobs == 1 {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("worker never reached staging")
		case err := <-done:
			t.Fatal("worker finished before host event", err)
		case <-time.After(time.Millisecond):
		}
	}
	change()
	return <-done
}

func hostSample() scheduler.Sample {
	return scheduler.Sample{
		ObservedAt: time.Now(), PowerKnown: true, PressureKnown: true, SleepKnown: true,
		FreeDiskBytes: 2 << 30, FreeMemoryBytes: 2 << 30,
	}
}

func TestSandboxedWake(t *testing.T) {
	worker, capacity := testWorker(t), testCapacity(t)
	observation := func(sleep, battery bool) {
		t.Helper()
		sample := hostSample()
		sample.Sleeping, sample.OnBattery = sleep, battery
		if err := capacity.Update(sample); err != nil {
			t.Fatal(err)
		}
	}
	if err := paperDuring(t, worker, capacity, func() { observation(true, false) }); !errors.Is(err, scheduler.ErrPaused) {
		t.Fatal("accepted a pre-sleep decision", err)
	}
	verifyReaped(t, worker, capacity)
	if len(worker.history.entries) != 0 {
		t.Fatal("host sleep penalized the guest")
	}
	if err := paperDuring(t, worker, capacity, nil); !errors.Is(err, scheduler.ErrPaused) {
		t.Fatal("admitted a job before a fresh observation", err)
	}
	observation(false, false)
	if err := paperDuring(t, worker, capacity, func() { observation(false, true) }); err != nil {
		t.Fatal("battery transition disrupted an admitted job", err)
	}
	verifyReaped(t, worker, capacity)
	if err := paperDuring(t, worker, capacity, nil); !errors.Is(err, scheduler.ErrPaused) {
		t.Fatal("admitted a new job on battery", err)
	}
	observation(false, false)
	if err := paperDuring(t, worker, capacity, nil); err != nil {
		t.Fatal("failed to resume after a healthy reading", err)
	}
	verifyReaped(t, worker, capacity)
}

func TestSandboxedDrainHealth(t *testing.T) {
	worker := testWorker(t)
	for _, tc := range []struct {
		name   string
		change func(*scheduler.Sample)
		want   error
	}{
		{"healthy", func(*scheduler.Sample) {}, nil},
		{"sleep", func(p *scheduler.Sample) { p.Sleeping = true }, scheduler.ErrPaused},
		{"memory", func(p *scheduler.Sample) { p.MemoryPressure = true }, ErrPressure},
		{"unknown", func(p *scheduler.Sample) { p.SleepKnown = false }, scheduler.ErrSample},
	} {
		t.Run(tc.name, func(t *testing.T) {
			capacity := testCapacity(t)
			err := paperDuring(t, worker, capacity, func() {
				capacity.Drain()
				sample := hostSample()
				tc.change(&sample)
				if err := capacity.Update(sample); err != nil && !errors.Is(err, tc.want) {
					t.Fatal(err)
				}
			})
			if !errors.Is(err, tc.want) {
				t.Fatalf("draining worker got %v, want %v", err, tc.want)
			}
			verifyReaped(t, worker, capacity)
			if capacity.Stats().Reason != "draining" || len(worker.history.entries) != 0 {
				t.Fatal("lost drain state or penalized guest")
			}
		})
	}
}
