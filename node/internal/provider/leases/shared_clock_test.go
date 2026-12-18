//go:build darwin || linux

package leases

import (
	"errors"
	"sync"
	"testing"
	"time"

	"bunker.local/node/internal/release"
	"bunker.local/node/internal/storage"
)

func TestHandoverClockFaultSharedAcrossServingAndApproval(t *testing.T) {
	const skew = 40 * time.Millisecond
	for _, path := range []string{"serving", "diagnostic", "inventory"} {
		t.Run(path, func(t *testing.T) {
			ctx := t.Context()
			service, transfer, g, member, _ := startupFixtureWithSkew(t, false, false, skew)
			m := service.manager
			anchor := m.config.ClockBase
			candidate := &activePaper{transfer: transfer, grant: g, member: member, anchor: anchor}
			if err := candidate.checkStartup(ctx, approveStaged); err != nil {
				t.Fatal("baseline activation denied", err)
			}
			now := m.config.Now()
			if !candidate.eligible(now) {
				t.Fatal("baseline serving denied")
			}
			switch path {
			case "serving":
				// The early serving check can fail before the inventory
				// lock is acquired. The following healthy sample cannot
				// make this boot appear healthy again.
				if candidate.eligible(now.Round(0)) {
					t.Fatal("wall-only sample accepted")
				}
			case "diagnostic":
				if _, ok := m.EstimateClock(anchor.Round(0), now, skew); ok {
					t.Fatal("wall-only anchor accepted")
				}
			case "inventory":
				if err := m.enter(ctx); err != nil {
					t.Fatal(err)
				}
				ok := m.validClock(now.Round(0))
				m.leave()
				if ok {
					t.Fatal("inventory accepted a wall-only sample")
				}
			}
			if _, ok := m.EstimateClock(anchor, now, skew); ok || candidate.eligible(now) {
				t.Fatal("cross-path clock failure cleared")
			}
			if err := m.CheckClock(ctx); !errors.Is(err, storage.ErrLeaseClock) {
				t.Fatal("healthy diagnostic after clock loss", err)
			}
			if err := candidate.check(ctx, 0); !errors.Is(err, ErrDenied) {
				t.Fatal("serving passed its preflight", err)
			}
			if err := service.commitStartup(ctx, candidate, approveStaged); !errors.Is(err, storage.ErrLeaseClock) ||
				service.current.Load() != nil || transfer.checked.Load() {
				t.Fatal("activated despite clock loss", err)
			}
			if err := m.config.Store.CheckActivation(ctx, g.Release(), g.Digest()); !errors.Is(err, release.ErrInvalid) {
				t.Fatal("wrote an activation despite clock loss", err)
			}
		})
	}
}

func TestHandoverClockSharedDuringInventoryCheck(t *testing.T) {
	const skew = 40 * time.Millisecond
	service, transfer, g, _, _ := startupFixtureWithSkew(t, false, false, skew)
	m := service.manager
	anchor := m.config.ClockBase
	// Test the signed member windows without publishing any service.
	member := g.Members()[3]
	standby := &activePaper{transfer: transfer, grant: g, member: member, anchor: anchor}
	start := anchor.Add(time.UnixMilli(member.Slot.StartsMS).Sub(anchor)).Add(skew)
	end := anchor.Add(time.UnixMilli(g.ExpiresMS()).Sub(anchor)).Add(-skew)
	if standby.eligible(start.Add(-time.Millisecond)) || !standby.eligible(start) || standby.eligible(end) {
		t.Fatal("wrong standby window")
	}
	if _, ok := m.EstimateClock(anchor, end.Add(2*skew), skew); !ok {
		t.Fatal("ordinary expiry caused clock loss")
	}
	if err := m.enter(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer m.leave()
	var group sync.WaitGroup
	for range 8 {
		group.Go(func() {
			for range 64 {
				_ = standby.eligible(start)
			}
		})
	}
	group.Go(func() { m.InvalidateClock() })
	done := make(chan struct{})
	go func() { group.Wait(); close(done) }()
	select {
	case <-time.After(time.Second):
		t.Fatal("clock latch waited on the inventory lock")
	case <-done:
	}
	if standby.eligible(start) || m.validClock(m.config.Now()) {
		t.Fatal("concurrent clock fault did not reach both paths")
	}
}
