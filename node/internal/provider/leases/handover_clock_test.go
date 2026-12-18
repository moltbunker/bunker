//go:build darwin || linux

package leases

import (
	"bytes"
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"bunker.local/node/internal/provider"
	"bunker.local/node/internal/storage"
)

func TestHandoverClockLossPreservesStandbyUntilReopen(t *testing.T) {
	for _, name := range []string{"rollback", "wall only beyond expiry", "stale anchor", "durable clock ahead"} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			a, d := freshNode(t), freshNode(t)
			now := time.Now().Add(-500 * time.Millisecond)
			var current atomic.Value
			current.Store(now)
			read := func() time.Time { return current.Load().(time.Time) }
			slot := slotFor(a, d, 1, now)
			slot.StartsMS += 5000
			cfg := configure(t, d, provider.ProviderOnly, read, slot)
			cfg.ClockBase, cfg.ClockError = now.Add(-time.Second), 40*time.Millisecond
			m := openManager(t, cfg)
			raw := propose(t, cfg, a, slot, 1)
			receipt, err := m.ReserveStandby(ctx, a.id.Public(), raw)
			if err != nil || len(receipt) == 0 {
				t.Fatal("initial standby", err)
			}

			durable := now
			switch name {
			case "rollback":
				// Still later than the boot anchor, but earlier than acceptance.
				current.Store(now.Add(-time.Millisecond))
			case "wall only beyond expiry":
				// Round(0) deliberately drops the monotonic component.
				current.Store(now.Add(2 * time.Minute).Round(0))
			case "stale anchor":
				current.Store(now.Add(25 * time.Hour))
			case "durable clock ahead":
				durable = now.Add(100 * time.Millisecond)
				if _, err := d.db.HeldLeases(ctx, durable.UnixMilli()); err != nil {
					t.Fatal(err)
				}
			}
			if err := m.Sweep(ctx); !errors.Is(err, storage.ErrLeaseClock) {
				t.Fatal("fault ignored", err)
			}
			current.Store(now.Add(250 * time.Millisecond))
			if err := m.CheckClock(ctx); !errors.Is(err, storage.ErrLeaseClock) {
				t.Fatal("requester escaped clock failure", err)
			}
			if err := m.Sweep(ctx); !errors.Is(err, storage.ErrLeaseClock) {
				t.Fatal("lost latch", err)
			}
			if got, err := m.ReserveStandby(ctx, a.id.Public(), raw); !errors.Is(err, storage.ErrLeaseClock) || got != nil {
				t.Fatal("receipt replayed after clock loss", err)
			}
			if err := m.Release(ctx, slot.ID, receipt); !errors.Is(err, storage.ErrLeaseClock) {
				t.Fatal("released after clock loss", err)
			}

			// Reading at the last trusted time would fail had the bad reading
			// advanced the durable clock, even if the row had survived.
			rows, err := d.db.HeldLeases(ctx, durable.UnixMilli())
			if err != nil || len(rows) != 1 || rows[0].ID != slot.ID || !bytes.Equal(rows[0].Receipt, receipt) {
				t.Fatal("durable hold or clock changed", err)
			}
			if cfg.Capacity.Stats().ActiveJobs != slot.Limits.ParallelEvents {
				t.Fatal("released capacity on uncertain clock")
			}
			dir := d.profile.Dir()
			if err := errors.Join(m.Close(), d.db.Shutdown(ctx), d.id.Close(), d.profile.Close()); err != nil {
				t.Fatal(err)
			}
			d = openNode(t, dir)
			if d.db.Recovered() {
				t.Fatal("dirty restart")
			}
			restored := time.Now()
			cfg = configure(t, d, provider.ProviderOnly, func() time.Time { return restored }, slot)
			cfg.ClockBase, cfg.ClockError = restored.Add(-time.Millisecond), 40*time.Millisecond
			next := openManager(t, cfg)
			if got, err := next.ReserveStandby(ctx, a.id.Public(), raw); err != nil || !bytes.Equal(got, receipt) {
				t.Fatal("clean restart lost the original hold", err)
			}
			if cfg.Capacity.Stats().ActiveJobs != slot.Limits.ParallelEvents {
				t.Fatal("missing or duplicate capacity debit")
			}
		})
	}
}

func TestHandoverClockLossBeforeSignature(t *testing.T) {
	for _, fault := range []string{"lost monotonic reading", "durable clock advanced during admission"} {
		t.Run(fault, func(t *testing.T) {
			ctx := t.Context()
			a, d := freshNode(t), freshNode(t)
			now := time.Now().Add(-500 * time.Millisecond)
			slot := slotFor(a, d, 1, now)
			slot.StartsMS += 5000
			cfg := configure(t, d, provider.ProviderOnly, func() time.Time { return now }, slot)
			cfg.ClockBase, cfg.ClockError = now.Add(-time.Second), 40*time.Millisecond
			raw := propose(t, cfg, a, slot, 1)
			// Keep host telemetry stable. The third manager observation follows
			// the initial inventory check and precedes durable acceptance.
			durable := now
			if fault == "durable clock advanced during admission" {
				durable = now.Add(100 * time.Millisecond)
			}
			var reads atomic.Int32
			cfg.Now = func() time.Time {
				switch reads.Add(1) {
				case 1, 2:
					return now
				case 3:
					if durable == now {
						return now.Round(0)
					}
					if _, err := d.db.HeldLeases(ctx, durable.UnixMilli()); err != nil {
						t.Error(err)
					}
					return now
				default:
					return now.Add(250 * time.Millisecond)
				}
			}
			m := openManager(t, cfg)
			if got, err := m.ReserveStandby(ctx, a.id.Public(), raw); !errors.Is(err, storage.ErrLeaseClock) || got != nil {
				t.Fatal("signed across clock fault", err)
			}
			if reads.Load() < 3 {
				t.Fatal("missed signature boundary")
			}
			if err := m.Sweep(ctx); !errors.Is(err, storage.ErrLeaseClock) {
				t.Fatal("fault cleared after failed admission", err)
			}
			rows, err := d.db.HeldLeases(ctx, durable.UnixMilli())
			if err != nil || len(rows) != 0 || cfg.Capacity.Stats().ActiveJobs != 0 {
				t.Fatal("failed admission consumed capacity", err)
			}
		})
	}
}

func TestHandoverClockLossAfterCommitWithholdsReply(t *testing.T) {
	ctx := t.Context()
	a, d := freshNode(t), freshNode(t)
	now := time.Now().Add(-500 * time.Millisecond)
	slot := slotFor(a, d, 1, now)
	slot.StartsMS += 5000
	// A single bad sample when arming the timer must fail the current
	// operation even if the next observation appears healthy again.
	setup := func(faultAt int32) Config {
		cfg := configure(t, d, provider.ProviderOnly, func() time.Time { return now }, slot)
		cfg.ClockBase, cfg.ClockError = now.Add(-time.Second), 40*time.Millisecond
		var reads atomic.Int32
		cfg.Now = func() time.Time {
			if reads.Add(1) == faultAt {
				return now.Add(2 * time.Minute).Round(0)
			}
			return now
		}
		return cfg
	}
	// ReserveStandby observes startup, inventory, acceptance, then scheduling.
	cfg := setup(4)
	signing := cfg
	signing.Now = func() time.Time { return now }
	raw := propose(t, signing, a, slot, 1)
	m := openManager(t, cfg)
	if got, err := m.ReserveStandby(ctx, a.id.Public(), raw); !errors.Is(err, storage.ErrLeaseClock) || got != nil {
		t.Fatal("returned a receipt after the clock failed at commit", err)
	}
	if got, err := m.ReserveStandby(ctx, a.id.Public(), raw); got != nil || (!errors.Is(err, storage.ErrLeaseClock) && !errors.Is(err, ErrClosed)) {
		t.Fatal("returned a receipt on retry without restart", err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	rows, err := d.db.HeldLeases(ctx, now.UnixMilli())
	if err != nil || len(rows) != 1 || !bytes.Equal(rows[0].Proposal, raw) || len(rows[0].Receipt) == 0 {
		t.Fatal("lost committed hold", err)
	}

	// Restoring an existing hold checks startup then scheduling. An
	// uncertain second reading must stop Open without expiring that hold.
	if reopened, err := Open(ctx, setup(2)); reopened != nil || !errors.Is(err, storage.ErrLeaseClock) {
		if reopened != nil {
			_ = reopened.Close()
		}
		t.Fatal("restored a manager with failed scheduling", err)
	}
	healthy := setup(0)
	next := openManager(t, healthy)
	if got, err := next.ReserveStandby(ctx, a.id.Public(), raw); err != nil || !bytes.Equal(got, rows[0].Receipt) {
		t.Fatal("could not recover missing receipt", err)
	}
	if healthy.Capacity.Stats().ActiveJobs != slot.Limits.ParallelEvents {
		t.Fatal("unexpected recovered debit")
	}
}

func TestHandoverClockSetup(t *testing.T) {
	a, d := freshNode(t), freshNode(t)
	now := time.Now().Add(-500 * time.Millisecond)
	base := now.Add(-time.Second)
	cfg := configure(t, d, provider.ProviderOnly, func() time.Time { return now }, slotFor(a, d, 1, now))
	for _, tc := range []struct {
		name            string
		anchor, reading time.Time
		bound           time.Duration
	}{
		{"missing anchor", time.Time{}, now, time.Millisecond},
		{"missing bound", base, now, 0},
		{"negative bound", base, now, -time.Millisecond},
		{"excess bound", base, now, 24*time.Hour + 1},
		{"wall only anchor", base.Round(0), now, time.Millisecond},
		{"wall only reading", base, now.Add(2 * time.Minute).Round(0), time.Millisecond},
		{"future anchor", now.Add(time.Millisecond), now, time.Millisecond},
		{"stale anchor", now.Add(-25 * time.Hour), now, time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := cfg
			bad.ClockBase, bad.ClockError = tc.anchor, tc.bound
			bad.Now = func() time.Time { return tc.reading }
			m, err := Open(t.Context(), bad)
			if m != nil {
				_ = m.Close()
				t.Fatal("accepted invalid clock configuration")
			}
			if !errors.Is(err, storage.ErrLeaseClock) {
				t.Fatal("unexpected startup error", err)
			}
		})
	}
	cfg.ClockBase, cfg.ClockError = base, 24*time.Hour
	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Open(stopped, cfg); !errors.Is(err, context.Canceled) {
		t.Fatal("ignored cancellation", err)
	}
	if err := openManager(t, cfg).Close(); err != nil {
		t.Fatal(err)
	}
	// Both fields unset preserve legacy managers using a wall-only clock.
	cfg.ClockBase, cfg.ClockError = time.Time{}, 0
	cfg.Now = func() time.Time { return now.Round(0) }
	if err := openManager(t, cfg).Sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
}
