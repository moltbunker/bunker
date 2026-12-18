//go:build darwin || linux

package provider

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/runtime"
	"bunker.local/node/internal/runtime/paper"
	"bunker.local/node/internal/scheduler"
)

// Keep the nonblocking offer path separate from supervisor activity. Only
// a local caller can refresh the observation. No peer can trigger a test.
type paperInstallation struct {
	gate      sync.Mutex
	occupied  atomic.Bool
	observed  atomic.Pointer[RuntimeStatus]
	replica   *runtime.PaperReplica
	validator *runtime.PaperValidator
	terms     Terms
}

// NewPaperAdvertiser initially withholds all capacity. A successful check
// qualifies only the pinned local installation for a short time.
// Its result never approves a lease, a release or any other executable.
func NewPaperAdvertiser(c Config, id *peer.Identity, capacity *scheduler.Scheduler, replica *runtime.PaperReplica, validator *runtime.PaperValidator) (*Advertiser, error) {
	limits, memory, _ := runtime.PaperRequirements()
	if c.Terms.Limits != limits || c.Terms.WorkerMemoryBytes != memory {
		return nil, ErrConfig
	}
	if id == nil || replica == nil || validator == nil || capacity == nil || !c.Mode.CanProvide() || c.Runtime != nil || c.Network != "research" {
		return nil, ErrConfig
	}
	installation := &paperInstallation{replica: replica, validator: validator, terms: c.Terms}
	c.Runtime = installation.status
	a, err := New(c, id, capacity, time.Now)
	if err != nil {
		return nil, err
	}
	a.installation = installation
	return a, nil
}

func (p *paperInstallation) status(t Terms) RuntimeStatus {
	if p != nil && t == p.terms {
		if current := p.observed.Load(); current != nil {
			return *current
		}
	}
	return RuntimeStatus{}
}

// CheckInstallation accepts only a qualified local component size. The
// runtime verifies its digest and any signed release before native launch.
// A failed or canceled refresh leaves no prior successful observation.
func (a *Advertiser) CheckInstallation(parent context.Context, reference []byte) error {
	if a == nil || a.installation == nil {
		return ErrConfig
	}
	p := a.installation
	if !p.gate.TryLock() {
		return ErrUnavailable
	}
	defer p.gate.Unlock()
	p.observed.Store(nil)
	if err := parent.Err(); err != nil {
		return err
	}
	if p.occupied.Load() {
		return ErrUnavailable
	}
	started := time.Now()
	free, _ := a.capacity.Remaining()
	if _, err := PaperCapacity(free); err != nil || len(reference) != paper.ComponentBytes && len(reference) != paper.CompactBytes {
		return ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(parent, peer.MaxOfferTTL)
	defer cancel()
	if err := p.replica.CheckInstallation(ctx, a.capacity, p.validator, p.terms.Limits, p.terms.WorkerMemoryBytes, reference); err != nil {
		return err
	}

	free, end := a.capacity.Remaining()
	if _, err := PaperCapacity(free); err != nil {
		return err
	}
	// Start the TTL when the local measurement began. A slow test cannot
	// extend a previous observation or straddle a suspended host.
	status := &RuntimeStatus{Qualified: true, Isolated: true, Ready: true, ObservedAt: started}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !validObservation(started, time.Now()) || !time.Now().Before(end) {
		return ErrUnavailable
	}
	p.observed.Store(status)
	if err := ctx.Err(); err != nil {
		p.observed.Store(nil)
		return err
	}
	return nil
}

func validObservation(observed, now time.Time) bool {
	if observed.IsZero() {
		return false
	}
	active, wall := now.Sub(observed), now.Round(0).Sub(observed.Round(0))
	return active >= 0 && wall >= 0 && active < peer.MaxOfferTTL && wall < peer.MaxOfferTTL &&
		wall-active <= scheduler.WakeThreshold && active-wall <= scheduler.WakeThreshold
}

// Require the same installed instances for qualification and leased work.
func (a *Advertiser) AllowsValidator(v *runtime.PaperValidator) bool {
	return a != nil && v != nil && a.installation != nil && a.installation.validator == v
}
func (a *Advertiser) AllowsProbe(p *runtime.PaperProbe) bool {
	return a != nil && p != nil && a.installation != nil && a.installation.replica.ProbedBy(p)
}

// GuardInstallation excludes a concurrent refresh from admission through
// durable commit. Never wait behind a potentially expensive local check.
func (a *Advertiser) GuardInstallation() (func(), error) {
	if a == nil {
		return nil, ErrConfig
	}
	if a.installation == nil {
		return func() {}, nil
	}
	if !a.installation.gate.TryLock() {
		return nil, ErrUnavailable
	}
	if a.installation.occupied.Load() {
		a.installation.gate.Unlock()
		return nil, ErrUnavailable
	}
	return a.installation.gate.Unlock, nil
}

// Occupied is a supervisor wake-up hint only. Every operation must still
// check the durable lease, release and capacity through the manager.
func (a *Advertiser) Occupied() bool {
	return a != nil && a.installation != nil && a.installation.occupied.Load()
}

// OccupyInstallation consumes this observation once, under the guard, as
// the sole lease is committed or recovered. Extra host capacity cannot
// multiply the number of qualified installations.
func (a *Advertiser) OccupyInstallation() {
	if p := a.installation; p != nil {
		p.occupied.Store(true)
		p.observed.Store(nil)
	}
}

// VacateInstallation follows durable release or expiry. A fresh check is
// mandatory even if the previous measurement would still be in date.
func (a *Advertiser) VacateInstallation() {
	if p := a.installation; p != nil {
		p.occupied.Store(false)
	}
}

// RecheckInstallation runs immediately before retaining the reservation.
// The caller must still hold the installation guard.
func (a *Advertiser) RecheckInstallation(ctx context.Context) error {
	if err := ctx.Err(); err != nil || a.installation == nil {
		return err
	}
	free, end := a.capacity.Remaining()
	spare := a.LeaseHeadroom()
	if free.MaxJobs < spare.MaxJobs || free.MemoryBytes < spare.MemoryBytes || free.StorageBytes < spare.StorageBytes {
		return ErrUnavailable
	}
	_, _, err := a.window(a.installation.status(a.config.Terms), end)
	return err
}
