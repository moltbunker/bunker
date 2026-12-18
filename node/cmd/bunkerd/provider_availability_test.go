package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"log/slog"
	"sync"
	"testing"
	"time"

	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/provider/leases"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/storage"
)

func TestStandbyAvailabilityInvitations(t *testing.T) {
	anchor := time.Now()
	cfg, args, base := signedHandoverResume(t, anchor.Add(time.Minute))
	cfg.Listen = base.listing.Contacts[3].Addrs
	for _, mask := range []uint32{0, 2, 4, 6} {
		cfg.Invited = []ed25519.PublicKey{base.listing.Contacts[0].PublicKey}
		for i := 1; i <= 2; i++ {
			if mask&(1<<i) != 0 {
				cfg.Invited = append(cfg.Invited, base.listing.Contacts[i].PublicKey)
			}
		}
		input, err := parseResume(t.Context(), cfg, args)
		if err != nil || !input.standby {
			t.Fatal("standby setup", mask, err)
		}
		d := newStandbyAvailability(input, &leases.Manager{})
		report := d.snapshot(anchor, true, true, false)
		want := routing.StandbyStatus{Stage: routing.StandbyFetching, Sources: mask}
		if report.Reader != nil || report.Standby == nil || *report.Standby != want || report.Activation != base.grant.Digest() {
			t.Fatal("wrong supplier set", mask, report.Standby)
		}
		d.verified(anchor)
		retained := d.snapshot(anchor, true, true, false)
		if retained.Standby.Stage != routing.StandbyRetained || retained.Standby.VerifiedMS < anchor.UnixMilli() ||
			retained.Standby.VerifiedMS > retained.ObservedMS || retained.Standby.Sources != mask {
			t.Fatal("missing local verification", retained.Standby)
		}
		// Neither the caller nor a fresh boot can inherit this observation.
		retained.Standby.VerifiedMS = 0
		if d.snapshot(anchor, true, true, false).Standby.VerifiedMS == 0 || *newStandbyAvailability(input, &leases.Manager{}).snapshot(anchor, true, true, false).Standby != want {
			t.Fatal("caller mutation or observation crossed restart")
		}
	}
}

func TestStandbyAvailabilityHandoverAndExpiry(t *testing.T) {
	anchor := time.Now()
	cut := anchor.Add(time.Minute)
	_, _, input := signedHandoverResume(t, cut)
	d := newStandbyAvailability(input, &leases.Manager{})
	d.verified(anchor)
	verified := d.snapshot(anchor, true, true, false).Standby.VerifiedMS
	end := time.UnixMilli(input.grant.ExpiresMS())
	skew := input.grant.Uncertainty()
	// Preserve the monotonic sample in each independently selected instant.
	for _, tc := range []struct {
		at                time.Time
		active, published bool
		window            routing.WindowState
		stage             routing.StandbyStage
	}{
		{cut, true, true, routing.WindowEligible, routing.StandbyRetained},
		{cut.Add(skew), true, false, routing.WindowEligible, routing.StandbyRetained},
		{cut.Add(skew), true, true, routing.WindowEligible, routing.StandbyPublished},
		{cut.Add(skew), false, true, routing.WindowEligible, routing.StandbyUnavailable},
		{end.Add(-skew), true, true, routing.WindowCutoff, routing.StandbyUnavailable},
		{end, false, true, routing.WindowCutoff, routing.StandbyUnavailable},
		{end.Add(skew), false, true, routing.WindowExpired, routing.StandbyUnavailable},
	} {
		wall := anchor.Add(tc.at.Round(0).Sub(anchor.Round(0)))
		d.mu.Lock()
		got := d.snapshotLocked(anchor, wall, true, tc.active, tc.published)
		d.mu.Unlock()
		if got.Window != tc.window || got.Standby.Stage != tc.stage || got.Standby.VerifiedMS != verified ||
			got.ExpiresMS != end.UnixMilli() || got.ObservedMS != wall.UnixMilli() {
			t.Fatalf("window=%v stage=%v at %v", got.Window, got.Standby.Stage, tc.at)
		}
	}
	d.unavailable(storage.ErrLeaseClock)
	got := d.snapshot(anchor, true, true, true)
	if got.Window != routing.WindowClockLost || got.ObservedMS != 0 || got.Eligible != 0 || got.Standby.Stage != routing.StandbyUnavailable || got.Standby.VerifiedMS != verified {
		t.Fatal("lost clock supplied a health claim")
	}
}

func TestStandbyAvailabilityRetry(t *testing.T) {
	anchor := time.Now()
	_, _, input := signedHandoverResume(t, anchor.Add(time.Minute))
	input.sources = input.listing.Contacts[1:3]
	d := newStandbyAvailability(input, &leases.Manager{})
	current := func() routing.StandbyStatus { return *d.snapshot(anchor, true, true, false).Standby }
	log := slog.New(slog.DiscardHandler)
	attempts := 0
	err := d.retry(t.Context(), func() bool { return true }, log, func() error {
		attempts++
		got := current()
		switch attempts {
		case 1:
			return errors.Join(leases.ErrStandbySources, leases.ErrDenied, p2p.ErrProbe)
		case 2:
			if got.Stage != routing.StandbyWaitingSources || !got.Exhausted || got.VerifiedMS != 0 || got.Sources != 6 {
				t.Fatal("first failure hidden", got)
			}
			return scheduler.ErrCapacity
		case 3:
			if got.Stage != routing.StandbyWaitingCapacity || got.Exhausted || got.VerifiedMS != 0 {
				t.Fatal("capacity misreported", got)
			}
			return nil
		default:
			t.Fatal("extra retry")
			return nil
		}
	})
	if err != nil || attempts != 3 {
		t.Fatal(err, attempts)
	}
	d.verified(anchor)
	retained := current()
	if retained.Stage != routing.StandbyRetained || retained.Exhausted || retained.VerifiedMS == 0 {
		t.Fatal("successful retry lost", retained)
	}
	// A later failure to publish must preserve D's earlier verification.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	attempts = 0
	err = d.retry(ctx, func() bool { return true }, log, func() error {
		attempts++
		if attempts == 1 {
			return scheduler.ErrPaused
		}
		if got := current(); got.Stage != routing.StandbyWaitingCapacity || got.VerifiedMS != retained.VerifiedMS || got.Exhausted {
			t.Fatal("lost retained bytes on pause", got)
		}
		cancel()
		return nil
	})
	if !errors.Is(err, context.Canceled) || attempts != 2 {
		t.Fatal("cancelled retry", err, attempts)
	}
	d.unavailable(err)
	if got := current(); got.Stage != routing.StandbyUnavailable || got.VerifiedMS != retained.VerifiedMS {
		t.Fatal("cancelled standby", got)
	}
}

func TestStandbyAvailabilityClockAndSession(t *testing.T) {
	anchor := time.Now()
	_, _, input := signedHandoverResume(t, anchor.Add(time.Minute))
	capacity, _, sample := standbyBatch(t)
	d := newStandbyAvailability(input, &leases.Manager{})
	d.verified(anchor)
	sample.ObservedAt = time.Now().Add(-scheduler.SampleTTL)
	if err := capacity.Update(sample); !errors.Is(err, scheduler.ErrSample) {
		t.Fatal(err)
	}
	stale := d.snapshot(anchor, true, standbyHealthy(capacity), true)
	if stale.Window != routing.WindowEligible || stale.Standby.Stage != routing.StandbyUnavailable {
		t.Fatal("stale telemetry promoted to active or expired")
	}
	for _, base := range []time.Time{anchor.Round(0), anchor} {
		got := d.snapshot(base, true, true, true)
		if got.Window != routing.WindowClockLost || got.ObservedMS != 0 || got.Eligible != 0 || got.Standby.Stage != routing.StandbyUnavailable {
			t.Fatal("clock confidence restored without restart")
		}
	}
	s := &resumedProvider{}
	if _, err := s.Availability(t.Context()); !errors.Is(err, errResumeProvider) {
		t.Fatal("status without standby", err)
	}
	stopped, stop := context.WithCancel(t.Context())
	stop()
	if _, err := s.Availability(stopped); !errors.Is(err, context.Canceled) {
		t.Fatal("ignored caller cancellation", err)
	}
	s.recovery = newStandbyAvailability(input, &leases.Manager{})
	s.providerSession = &providerSession{idle: make(chan struct{})}
	s.seal()
	if _, err := s.Availability(t.Context()); !errors.Is(err, errResumeProvider) {
		t.Fatal("status after shutdown", err)
	}
}

func TestStandbyAvailabilityUnderPressure(t *testing.T) {
	anchor := time.Now()
	_, _, input := signedHandoverResume(t, anchor.Add(-time.Second))
	d := newStandbyAvailability(input, &leases.Manager{})
	if !d.verified(anchor) {
		t.Fatal("healthy verification refused")
	}
	first := d.status.VerifiedMS
	capacity, batch, healthy := standbyBatch(t)
	for _, transition := range []struct {
		name string
		want routing.StandbyStage
	}{
		{"full", routing.StandbyPublished},
		{"battery", routing.StandbyWaitingCapacity},
		{"memory", routing.StandbyWaitingCapacity},
		{"pressure", routing.StandbyWaitingCapacity},
		{"recovered", routing.StandbyPublished},
		{"released", routing.StandbyUnavailable},
	} {
		sample := healthy
		switch transition.name {
		case "battery":
			sample.OnBattery = true
		case "memory":
			sample.FreeMemoryBytes = scheduler.ControlMemoryBytes + 1
		case "pressure":
			sample.DiskPressure = true
		case "released":
			batch.Release()
		}
		sample.ObservedAt = time.Now()
		if err := capacity.Update(sample); err != nil {
			t.Fatal(err)
		}
		_, err := batch.Ceiling()
		got := d.observe(anchor, standbyHealthy(capacity), true, err)
		if got.Standby.Stage != transition.want || got.Standby.Exhausted || got.Standby.VerifiedMS != first {
			t.Fatal(transition.name, got.Standby)
		}
	}
	d.manager.InvalidateClock()
	if d.verified(anchor) || d.snapshot(anchor, true, true, true).Standby.VerifiedMS != first {
		t.Fatal("lost clock replaced earlier verification")
	}
	fresh := newStandbyAvailability(input, d.manager)
	if fresh.verified(anchor) || fresh.status.VerifiedMS != 0 {
		t.Fatal("new verification trusted after clock loss")
	}
}

func TestStandbyAvailabilityLocalBusy(t *testing.T) {
	for _, refusal := range []error{p2p.ErrBusy, errors.Join(leases.ErrStandbySources, leases.ErrDenied, p2p.ErrBusy)} {
		if stage, ok := standbyRetry(refusal); !ok || stage != routing.StandbyWaitingCapacity {
			t.Fatal("local call pressure misattributed to remote suppliers")
		}
	}
	if _, ok := standbyRetry(errors.Join(leases.ErrStandbySources, p2p.ErrBusy, storage.ErrLeaseClock)); ok {
		t.Fatal("local call pressure hid clock loss")
	}
}

func TestStandbyAvailabilityConcurrent(t *testing.T) {
	anchor := time.Now()
	_, _, input := signedHandoverResume(t, anchor.Add(time.Minute))
	d := newStandbyAvailability(input, &leases.Manager{})
	var group sync.WaitGroup
	for range 8 {
		group.Go(func() {
			for range 64 {
				d.verified(anchor)
				got := d.snapshot(anchor, true, true, false)
				if got.Window != routing.WindowEligible || got.Standby.VerifiedMS > got.ObservedMS || got.Standby.Stage != routing.StandbyRetained {
					t.Error("inconsistent observation")
					return
				}
				got.Standby.Stage = routing.StandbyUnavailable
			}
		})
	}
	group.Wait()
}

func TestStandbyAvailabilitySharesRetryClock(t *testing.T) {
	anchor := time.Now()
	_, _, input := signedHandoverResume(t, anchor.Add(time.Minute))
	capacity, _, _ := standbyBatch(t)
	for _, fault := range []string{"snapshot", "retry", "manager"} {
		t.Run(fault, func(t *testing.T) {
			manager := &leases.Manager{}
			d := newStandbyAvailability(input, manager)
			d.verified(anchor)
			if !standbyEligible(manager, capacity, input.grant, anchor) {
				t.Fatal("healthy standby refused")
			}
			switch fault {
			case "snapshot":
				d.snapshot(anchor.Round(0), true, true, true)
			case "retry":
				if standbyEligible(manager, capacity, input.grant, anchor.Round(0)) {
					t.Fatal("lost monotonic reference accepted")
				}
			case "manager":
				manager.InvalidateClock()
			}
			if standbyEligible(manager, capacity, input.grant, anchor) {
				t.Fatal("retry survived clock failure")
			}
			got := d.snapshot(anchor, true, true, true)
			if got.Window != routing.WindowClockLost || got.Eligible != 0 || got.ObservedMS != 0 ||
				got.Standby.Stage != routing.StandbyUnavailable || got.Standby.VerifiedMS == 0 {
				t.Fatal("clock failure was not shared with status", got)
			}
			if !standbyEligible(&leases.Manager{}, capacity, input.grant, anchor) {
				t.Fatal("clock latch leaked to another boot")
			}
		})
	}
}
