//go:build darwin || linux

package provider

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/runtime"
	"bunker.local/node/internal/runtime/paper"
	"bunker.local/node/internal/settings"
)

func TestPaperInstallationAuthority(t *testing.T) {
	ctx := t.Context()
	old, _, _ := fixture(t, Hybrid)
	cap := old.capacity
	local := runtime.NewPaperReplica("absent", [32]byte{1}, "", cap)
	validator := runtime.NewPaperValidator("absent", [32]byte{2}, "", cap)
	cfg := old.config
	cfg.Terms.WorkerMemoryBytes = 512 << 20
	if old.AllowsValidator(validator) || old.AllowsProbe(local.Probe()) {
		t.Fatal("unbound advertiser accepted paper process")
	}
	if _, err := NewPaperAdvertiser(cfg, old.identity, cap, local, validator); !errors.Is(err, ErrConfig) {
		t.Fatal("operator-supplied runtime callback", err)
	}
	cfg.Runtime = nil
	bad := cfg
	bad.Terms.Limits.FuelPerEvent--
	if _, err := NewPaperAdvertiser(bad, old.identity, cap, local, validator); !errors.Is(err, ErrConfig) {
		t.Fatal("modified guest limits", err)
	}
	bad = cfg
	bad.Terms.WorkerMemoryBytes--
	if _, err := NewPaperAdvertiser(bad, old.identity, cap, local, validator); !errors.Is(err, ErrConfig) {
		t.Fatal("modified worker reservation", err)
	}
	a, err := NewPaperAdvertiser(cfg, old.identity, cap, local, validator)
	if err != nil {
		t.Fatal(err)
	}
	if !a.AllowsProbe(local.Probe()) || !a.AllowsValidator(validator) || a.AllowsProbe(nil) || a.AllowsValidator(nil) {
		t.Fatal("lost installed binding")
	}
	if a.AllowsProbe(runtime.NewPaperProbe("absent", [32]byte{1}, "", cap)) || a.AllowsValidator(runtime.NewPaperValidator("absent", [32]byte{2}, "", cap)) {
		t.Fatal("substituted installation")
	}
	if _, err := a.Local(ctx); !errors.Is(err, ErrUnavailable) {
		t.Fatal("unobserved installation", err)
	}
	// Inject an observation only to test its invalidation. The Mac routing
	// integration separately qualifies and signs real offers.
	observed := RuntimeStatus{Qualified: true, Isolated: true, Ready: true, ObservedAt: time.Now()}
	p := a.installation
	p.observed.Store(&observed)
	unlock, err := a.GuardInstallation()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.GuardInstallation(); !errors.Is(err, ErrUnavailable) {
		t.Fatal("overlapping admissions", err)
	}
	if err := a.CheckInstallation(ctx, nil); !errors.Is(err, ErrUnavailable) || p.observed.Load() != &observed {
		t.Fatal("refresh raced admission", err)
	}
	unlock()
	// The fixture has 512 MiB available. That must never qualify a
	// two-worker lease, even with a current runtime observation.
	if _, err := a.Local(ctx); !errors.Is(err, ErrUnavailable) {
		t.Fatal("insufficient remaining headroom", err)
	}
	other := cfg.Terms
	other.RetentionSeconds--
	if a.config.Runtime(other) != (RuntimeStatus{}) || a.config.Runtime(cfg.Terms) != observed {
		t.Fatal("observation scope")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := a.CheckInstallation(canceled, nil); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if a.config.Runtime(cfg.Terms) != (RuntimeStatus{}) {
		t.Fatal("canceled refresh kept prior status")
	}

	if _, _, err := a.window(observed, time.Now().Add(time.Second)); !errors.Is(err, ErrUnavailable) {
		t.Fatal("previously sampled status survived withdrawal", err)
	}
	p.observed.Store(&observed)
	if err := a.CheckInstallation(ctx, nil); err == nil || a.config.Runtime(cfg.Terms) != (RuntimeStatus{}) {
		t.Fatal("failed refresh kept prior status", err)
	}
	p.gate.Lock()
	if err := a.CheckInstallation(ctx, nil); !errors.Is(err, ErrUnavailable) {
		t.Fatal("concurrent check", err)
	}
	p.gate.Unlock()
	var group sync.WaitGroup
	for range 4 {
		group.Go(func() {
			for range 8 {
				if err := a.CheckInstallation(ctx, nil); err == nil {
					t.Error("accepted invalid installation")
				}
				if status := a.config.Runtime(cfg.Terms); status != (RuntimeStatus{}) {
					t.Error("unexpected status")
				}
			}
		})
	}
	group.Wait()
	if cap.Stats().ActiveJobs != 0 {
		t.Fatal("leaked check reservation")
	}
}

func TestPaperObservationWindow(t *testing.T) {
	now := time.Now()
	for _, observed := range []time.Time{time.Time{}, now.Add(-peer.MaxOfferTTL), now.Add(time.Nanosecond)} {
		if validObservation(observed, now) {
			t.Fatal("stale or future observation")
		}
	}
	if !validObservation(now.Add(-peer.MaxOfferTTL+time.Nanosecond), now) || !validObservation(now, now) {
		t.Fatal("valid test refused")
	}
}

func TestPaperLeaseBoundaries(t *testing.T) {
	limits, worker, scratch := runtime.PaperRequirements()
	a := &Advertiser{installation: &paperInstallation{}, config: Config{Terms: Terms{Limits: limits, WorkerMemoryBytes: worker}}}
	slot := peer.LeaseSlot{Limits: limits, WorkerMemoryBytes: worker, StorageBytes: paper.ComponentBytes, TrafficBytesPerSecond: paper.MaxExchangeBytes}
	if err := a.CheckSlots([]peer.LeaseSlot{slot}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []func(*peer.LeaseSlot){
		func(s *peer.LeaseSlot) { s.Limits.InputBytes-- },
		func(s *peer.LeaseSlot) { s.WorkerMemoryBytes-- },
		func(s *peer.LeaseSlot) { s.StorageBytes-- },
		func(s *peer.LeaseSlot) { s.TrafficBytesPerSecond-- },
	} {
		copy := slot
		bad(&copy)
		if !errors.Is(a.CheckSlots([]peer.LeaseSlot{copy}), ErrConfig) {
			t.Fatal("invalid slot")
		}
	}
	if !errors.Is(a.CheckSlots(nil), ErrConfig) || !errors.Is(a.CheckSlots([]peer.LeaseSlot{slot, slot}), ErrConfig) {
		t.Fatal("wrong number of slots")
	}
	spare := a.LeaseHeadroom()
	if spare != (settings.Limits{MaxJobs: 2, MemoryBytes: 2 * worker, StorageBytes: 2 * scratch}) {
		t.Fatal(spare)
	}
	minimum := settings.Limits{MaxJobs: 4, MemoryBytes: 4 * worker, StorageBytes: 2*scratch + paper.ComponentBytes, TrafficBytesPerSecond: paper.MaxExchangeBytes}
	expected := settings.Limits{MaxJobs: 2, MemoryBytes: 2 * worker, StorageBytes: paper.ComponentBytes, TrafficBytesPerSecond: paper.MaxExchangeBytes}
	if got, err := PaperCapacity(minimum); err != nil || got != expected {
		t.Fatal(got, err)
	}
	for _, reduce := range []func(*settings.Limits){
		func(l *settings.Limits) { l.MaxJobs-- },
		func(l *settings.Limits) { l.MemoryBytes-- },
		func(l *settings.Limits) { l.StorageBytes-- },
		func(l *settings.Limits) { l.TrafficBytesPerSecond-- },
	} {
		free := minimum
		reduce(&free)
		if got, err := PaperCapacity(free); !errors.Is(err, ErrUnavailable) || got != (settings.Limits{}) {
			t.Fatal(got, err)
		}
	}
}
