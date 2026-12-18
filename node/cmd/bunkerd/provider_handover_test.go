package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/provider/leases"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/settings"
	"bunker.local/node/internal/storage"
)

// Reserve a real scheduler batch using deterministic samples. No host
// monitor, network listener or platform privilege is needed for these tests.
func standbyBatch(t *testing.T) (*scheduler.Scheduler, *scheduler.Batch, scheduler.Sample) {
	t.Helper()
	capacity, err := scheduler.New(settings.Limits{MaxJobs: 1, MemoryBytes: 1 << 30})
	if err != nil {
		t.Fatal(err)
	}
	sample := scheduler.Sample{
		ObservedAt: time.Now().Add(-time.Millisecond), PowerKnown: true, SleepKnown: true, PressureKnown: true,
		FreeMemoryBytes: 2 << 30, FreeDiskBytes: 1 << 30,
	}
	if err := capacity.Update(sample); err != nil {
		t.Fatal(err)
	}
	batch, err := capacity.ReserveBatch(t.Context(), []scheduler.Job{{ID: "standby", MemoryBytes: 512 << 20}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(batch.Release)
	return capacity, batch, sample
}

func TestStandbyRetryScheduler(t *testing.T) {
	// ClockEstimate requires a real monotonic timestamp.
	start := time.Now()
	_, _, input := signedHandoverResume(t, start.Add(time.Minute))
	capacity, batch, healthy := standbyBatch(t)
	manager := &leases.Manager{}
	valid := func() bool { return standbyEligible(manager, capacity, input.grant, start) }
	var calls int
	err := retryStandby(t.Context(), valid, slog.New(slog.DiscardHandler), func() error {
		calls++
		sample := healthy
		sample.ObservedAt = time.Now()
		var want error
		switch calls {
		case 1:
			sample.OnBattery = true
			want = scheduler.ErrPaused
		case 2:
			sample.FreeMemoryBytes = scheduler.ControlMemoryBytes + 1
			want = scheduler.ErrCapacity
		case 3:
		default:
			t.Fatal("repeated successful stage")
		}
		if err := capacity.Update(sample); err != nil {
			t.Fatal(err)
		}
		_, err := batch.Ceiling()
		if err != want {
			t.Fatal("unexpected admission decision", err)
		}
		return err
	})
	if err != nil || calls != 3 || time.Since(start) < 750*time.Millisecond || capacity.Stats().ReservedSlots != 1 {
		t.Fatal("lost reservation or retry schedule", err, calls, time.Since(start))
	}
}

func TestStandbyRetryLostEligibility(t *testing.T) {
	for _, reason := range []string{"drain", "sleep", "stale", "clock"} {
		t.Run(reason, func(t *testing.T) {
			anchor := time.Now()
			_, _, input := signedHandoverResume(t, anchor.Add(time.Minute))
			capacity, batch, sample := standbyBatch(t)
			manager := &leases.Manager{}
			valid := func() bool { return standbyEligible(manager, capacity, input.grant, anchor) }
			calls := 0
			err := retryStandby(t.Context(), valid, slog.New(slog.DiscardHandler), func() error {
				calls++
				if calls > 1 {
					t.Fatal("retried after authority was lost")
				}
				switch reason {
				case "drain":
					capacity.Drain()
				case "stale":
					sample.ObservedAt = time.Now().Add(-scheduler.SampleTTL)
					if err := capacity.Update(sample); err != scheduler.ErrSample {
						t.Fatal("stale reading accepted", err)
					}
				case "clock":
					anchor = anchor.Round(0)
					sample.OnBattery = true
				case "sleep":
					sample.Sleeping = true
				}
				if reason != "stale" {
					sample.ObservedAt = time.Now()
					if err := capacity.Update(sample); err != nil {
						t.Fatal(err)
					}
				}
				_, err := batch.Ceiling()
				if err != scheduler.ErrPaused {
					t.Fatal("expected scheduler pause", err)
				}
				return err
			})
			if err != errResumeProvider || calls != 1 || valid() {
				t.Fatal("failed to stop on lost eligibility", err, calls)
			}
		})
	}
}

func TestStandbyRetrySignedWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, _, input := signedHandoverResume(t, time.Now().Add(time.Minute))
		end := time.UnixMilli(input.grant.ExpiresMS()).Add(-input.grant.Uncertainty())
		time.Sleep(time.Until(end) - 250*time.Millisecond)
		valid := func() bool { return input.grant.ValidAt(time.Now()) }
		calls := 0
		err := retryStandby(t.Context(), valid, slog.New(slog.DiscardHandler), func() error {
			calls++
			return leases.ErrStandbySources
		})
		if err != errResumeProvider || calls != 1 || !time.Now().Equal(end) {
			t.Fatal("retry outlived the signed window", err, calls)
		}
	})
}

func TestStandbyRetryCancellation(t *testing.T) {
	for _, when := range []string{"before", "during", "backoff", "deadline"} {
		t.Run(when, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				wantCalls, wantDuration, wantErr := 1, time.Duration(0), context.Canceled
				switch when {
				case "before":
					cancel()
					wantCalls = 0
				case "backoff":
					wantDuration = 100 * time.Millisecond
					time.AfterFunc(wantDuration, cancel)
				case "deadline":
					wantCalls, wantDuration, wantErr = 3, time.Second, context.DeadlineExceeded
				}
				calls := 0
				err := retryStandby(ctx, func() bool { return true }, slog.New(slog.DiscardHandler), func() error {
					calls++
					if when == "during" {
						cancel()
						return nil
					}
					return scheduler.ErrPaused
				})
				if err != wantErr || calls != wantCalls || time.Since(start) != wantDuration {
					t.Fatal("late cancellation", err, calls, time.Since(start))
				}
			})
		})
	}
}

func TestStandbyRetryBackoff(t *testing.T) {
	source := fmt.Errorf("fetch chunk 0: %w", errors.Join(leases.ErrStandbySources, leases.ErrDenied, errors.Join(context.DeadlineExceeded, p2p.ErrProbe)))
	for event, failure := range map[string]error{"standby_waiting_for_component": source, "standby_waiting_for_capacity": scheduler.ErrCapacity} {
		t.Run(event, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var logs bytes.Buffer
				log := slog.New(slog.NewTextHandler(&logs, nil))
				want := []int64{0, 250, 750, 1750, 3750, 7750, 15750, 23750}
				var got []int64
				start := time.Now()
				err := retryStandby(t.Context(), func() bool { return true }, log, func() error {
					got = append(got, time.Since(start).Milliseconds())
					if len(got) >= len(want) {
						return nil
					}
					return failure
				})
				if err != nil || !slices.Equal(got, want) || strings.Count(logs.String(), event) != 1 || strings.Contains(logs.String(), failure.Error()) {
					t.Fatal("wrong backoff or warning", err, got, logs.String())
				}
			})
		})
	}
}

func TestStandbyRetryTerminalErrors(t *testing.T) {
	for _, fault := range []error{
		context.Canceled, context.DeadlineExceeded, leases.ErrDenied, leases.ErrClosed,
		scheduler.ErrSample, scheduler.ErrReleased, scheduler.ErrTraffic,
		storage.ErrLeaseClock, storage.ErrLeaseConflict, storage.ErrLeaseCapacity, storage.ErrLeaseCommit, storage.ErrState,
		routing.ErrInvalid, release.ErrInvalid, p2p.ErrDisabled,
		fmt.Errorf("wrapped: %w", scheduler.ErrCapacity), errors.Join(scheduler.ErrPaused, storage.ErrLeaseClock),
		errors.Join(leases.ErrStandbySources, context.Canceled), errors.Join(leases.ErrStandbySources, scheduler.ErrSample),
		errors.Join(leases.ErrStandbySources, storage.ErrLeaseCommit),
	} {
		calls := 0
		err := retryStandby(t.Context(), func() bool { return true }, slog.New(slog.DiscardHandler), func() error {
			calls++
			if calls > 1 {
				t.Fatalf("retried terminal error %v", fault)
			}
			return fault
		})
		if err != fault || calls != 1 {
			t.Errorf("lost terminal error %v", fault)
		}
	}
	for _, fault := range []error{leases.ErrStandbySources, errors.Join(leases.ErrStandbySources, leases.ErrDenied, release.ErrInvalid, p2p.ErrBusy)} {
		if _, ok := standbyRetry(fault); !ok {
			t.Errorf("refused exhausted suppliers %v", fault)
		}
	}
}
