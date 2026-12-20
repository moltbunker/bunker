//go:build darwin || linux

package leases

import (
	"bytes"
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/provider"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/storage"
	"bunker.local/node/internal/testkit"
)

func TestStandbyAvailabilityHeldCapacity(t *testing.T) {
	a, d := freshNode(t), freshNode(t)
	clock := testkit.NewClock(time.Now().Add(-time.Second))
	slot := slotFor(a, d, 1, clock.Now())
	slot.StartsMS += 500
	cfg := configure(t, d, provider.ProviderOnly, clock.Now, slot)
	m := openManager(t, cfg)
	check := func(target Slot, want error) {
		t.Helper()
		if err := m.CheckHeldCapacity(t.Context(), target); !errors.Is(err, want) {
			t.Fatalf("capacity check got %v, want %v", err, want)
		}
	}
	check(slot, scheduler.ErrReleased)
	raw := propose(t, cfg, a, slot, 1)
	if _, err := m.ReserveStandby(t.Context(), a.id.Public(), raw); err != nil {
		t.Fatal(err)
	}
	changed := slot
	changed.Release[0] ^= 1
	check(changed, scheduler.ErrReleased)
	for _, state := range []string{"full", "battery", "disk", "recovered"} {
		// The scheduler requires strictly newer samples, even when two
		// updates fit in a single wall clock tick.
		clock.Advance(time.Millisecond)
		sample := scheduler.Sample{ObservedAt: clock.Now(), PowerKnown: true, PressureKnown: true, SleepKnown: true,
			FreeMemoryBytes: 1 << 30, FreeDiskBytes: 1 << 30}
		var want error
		switch state {
		case "battery":
			sample.OnBattery = true
			want = scheduler.ErrPaused
		case "disk":
			sample.FreeDiskBytes = scheduler.ControlDiskBytes + 1
			want = scheduler.ErrCapacity
		}
		if err := cfg.Capacity.Update(sample); err != nil {
			t.Fatal(err)
		}
		check(slot, want)
		if stats := cfg.Capacity.Stats(); stats.Available || stats.ActiveJobs != slot.Limits.ParallelEvents {
			t.Fatal("probe changed the reservation", stats)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := m.CheckHeldCapacity(ctx, slot); !errors.Is(err, context.Canceled) {
		t.Fatal("ignored cancellation", err)
	}
	m.InvalidateClock()
	check(slot, storage.ErrLeaseClock)
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	check(slot, ErrClosed)
}

func TestStandbyAdmissionPersistsExactEarlyReceipt(t *testing.T) {
	a, d := freshNode(t), freshNode(t)
	clock := testkit.NewClock(time.Now().Add(-time.Second))
	slot := slotFor(a, d, 1, clock.Now())
	slot.StartsMS += 500
	other := slotFor(a, d, 2, clock.Now())
	cfg := configure(t, d, provider.ProviderOnly, clock.Now, slot, other)
	m := openManager(t, cfg)
	raw := propose(t, cfg, a, slot, 1)
	replacement := propose(t, cfg, a, slot, 2)
	wrong := propose(t, cfg, a, other, 3)
	if got, err := m.ReserveStandby(t.Context(), a.id.Public(), wrong); !errors.Is(err, ErrDenied) || got != nil {
		t.Fatal("reserved a regular slot", err)
	}
	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := m.ReserveStandby(stopped, a.id.Public(), raw); !errors.Is(err, context.Canceled) || got != nil {
		t.Fatal("ignored cancellation", err)
	}
	receipt, err := m.ReserveStandby(t.Context(), a.id.Public(), raw)
	if err != nil {
		t.Fatal(err)
	}
	ack, err := peer.VerifyLease(slot, raw, receipt, clock.Now())
	if err != nil || ack.AcceptedMS >= slot.StartsMS {
		t.Fatal("invalid early receipt", err)
	}
	dir := d.profile.Dir()
	if err := errors.Join(m.Close(), d.db.Close(), d.id.Close(), d.profile.Close()); err != nil {
		t.Fatal(err)
	}
	d = openNode(t, dir)
	clock.Advance(500 * time.Millisecond)
	cfg = configure(t, d, provider.ProviderOnly, clock.Now, slot)
	m = openManager(t, cfg)
	if !d.db.Recovered() {
		t.Fatal("missing dirty restart")
	}
	clock.Advance(16 * time.Second)
	if got, err := m.ReserveStandby(t.Context(), a.id.Public(), raw); err != nil || !bytes.Equal(got, receipt) {
		t.Fatal("lost early receipt", err)
	}
	if got, err := m.ReserveStandby(t.Context(), a.id.Public(), replacement); !errors.Is(err, storage.ErrLeaseConflict) || got != nil {
		t.Fatal("changed proposal accepted", err)
	}
	if cfg.Capacity.Stats().ActiveJobs != slot.Limits.ParallelEvents {
		t.Fatal("duplicate debit")
	}
}

func TestStandbyAdmissionCutover(t *testing.T) {
	for _, name := range []string{"at entry", "during admission", "late generic receipt"} {
		t.Run(name, func(t *testing.T) {
			a, d := freshNode(t), freshNode(t)
			clock := testkit.NewClock(time.Now().Add(-time.Second))
			slot := slotFor(a, d, 1, clock.Now())
			slot.StartsMS += 500
			cfg := configure(t, d, provider.ProviderOnly, clock.Now, slot)
			raw := propose(t, cfg, a, slot, 1)
			// Keep installation observations stable. Advance the manager clock
			// between the initial inventory check and the final signature.
			var reads atomic.Int32
			if name == "during admission" {
				cfg.Now = func() time.Time {
					if reads.Add(1) >= 3 {
						return time.UnixMilli(slot.StartsMS)
					}
					return clock.Now()
				}
			} else {
				clock.Advance(500 * time.Millisecond)
			}
			m := openManager(t, cfg)
			if name == "late generic receipt" {
				if _, err := m.Reserve(t.Context(), a.id.Public(), raw); err != nil {
					t.Fatal(err)
				}
			}
			if got, err := m.ReserveStandby(t.Context(), a.id.Public(), raw); !errors.Is(err, ErrDenied) || got != nil {
				t.Fatal("late receipt accepted", err)
			}
			if name == "during admission" && reads.Load() < 3 {
				t.Fatal("missed signature boundary")
			}
			if name != "late generic receipt" {
				rows, err := d.db.HeldLeases(t.Context(), slot.StartsMS)
				if err != nil || len(rows) != 0 || cfg.Capacity.Stats().ActiveJobs != 0 {
					t.Fatal("late admission consumed capacity", err)
				}
			}
		})
	}
}
