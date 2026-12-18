package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"bunker.local/node/internal/provider/leases"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/storage"
)

// A fresh boot starts without proof of a retained copy. Only the local
// transfer task or the cache check at startup updates this bounded record.
type standbyAvailability struct {
	grant   routing.Grant
	manager *leases.Manager
	mu      sync.Mutex
	status  routing.StandbyStatus
}

func newStandbyAvailability(r *resumeInput, manager *leases.Manager) *standbyAvailability {
	d := &standbyAvailability{grant: r.grant, manager: manager}
	d.status.Stage = routing.StandbyFetching
	members := r.grant.Members()
	// bindHandover has already matched these invited contacts against
	// the signed endpoints. Their order in sources can omit either peer.
	for _, source := range r.sources {
		for _, i := range []int{1, 2} {
			if bytes.Equal(source.PublicKey, members[i].Slot.Provider[:]) {
				d.status.Sources |= 1 << i
			}
		}
	}
	return d
}

func (d *standbyAvailability) verified(anchor time.Time) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	if now.UnixMilli() < d.status.VerifiedMS {
		d.manager.InvalidateClock()
	}
	estimate, ok := d.manager.EstimateClock(anchor, now, d.grant.Uncertainty())
	if !ok || !d.grant.ValidAt(now) || !d.grant.ValidAt(estimate) {
		return false
	}
	d.status.Stage = routing.StandbyRetained
	d.status.VerifiedMS = now.UnixMilli()
	d.status.Exhausted = false
	return true
}

func (d *standbyAvailability) unavailable(err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.status.Stage = routing.StandbyUnavailable
	if errors.Is(err, storage.ErrLeaseClock) {
		d.manager.InvalidateClock()
	}
}

// Observe the first retryable failure without changing the existing
// backoff, warning cadence, or number of transfer attempts.
func (d *standbyAvailability) retry(ctx context.Context, valid func() bool, log *slog.Logger, step func() error) error {
	return retryStandby(ctx, valid, log, func() error {
		err := step()
		if stage, ok := standbyRetry(err); ok && ctx.Err() == nil {
			d.mu.Lock()
			d.status.Exhausted = stage == routing.StandbyWaitingSources
			d.status.Stage = stage
			d.mu.Unlock()
		}
		return err
	})
}

// Availability is local to D. The operation deadline may have elapsed
// before the signed expiry, so the control caller owns this read's context.
// It performs no transfer, probe, storage read or publication.
func (s *resumedProvider) Availability(ctx context.Context) (routing.Availability, error) {
	if err := ctx.Err(); err != nil {
		return routing.Availability{}, err
	}
	if s == nil || s.recovery == nil || !s.enter() {
		return routing.Availability{}, errResumeProvider
	}
	defer s.leave()
	err := s.manager.CheckHeldCapacity(ctx, s.member.Slot)
	if ctx.Err() != nil {
		return routing.Availability{}, ctx.Err()
	}
	switch err {
	case nil, storage.ErrLeaseClock, leases.ErrClosed, scheduler.ErrReleased, scheduler.ErrCapacity, scheduler.ErrPaused:
	default:
		return routing.Availability{}, err
	}
	active := s.life.Err() == nil && s.ad.Occupied() && standbyHealthy(s.capacity)
	report := s.recovery.observe(s.anchor, active, s.published.Load(), err)
	if err := ctx.Err(); err != nil {
		return routing.Availability{}, err
	}
	return report, nil
}

// Local publication survives temporary pressure, but a reader cannot use
// the listing until the same held batch passes its ceiling check again.
// Preserve the verification time and leave the transfer task untouched.
func (d *standbyAvailability) observe(anchor time.Time, active, published bool, capacityErr error) routing.Availability {
	paused := capacityErr == scheduler.ErrCapacity || capacityErr == scheduler.ErrPaused
	out := d.snapshot(anchor, capacityErr != storage.ErrLeaseClock, active && (capacityErr == nil || paused), published)
	if paused && (out.Standby.Stage == routing.StandbyPublished || out.Standby.Stage == routing.StandbyRetained) {
		out.Standby.Stage = routing.StandbyWaitingCapacity
	}
	return out
}

func (d *standbyAvailability) snapshot(anchor time.Time, clockOK, active, published bool) routing.Availability {
	d.mu.Lock()
	defer d.mu.Unlock()
	// Read time after serializing with verification. An older sample must
	// never make a concurrent cache check appear to be from the future.
	return d.snapshotLocked(anchor, time.Now(), clockOK, active, published)
}

func (d *standbyAvailability) snapshotLocked(anchor, wall time.Time, clockOK, active, published bool) routing.Availability {
	if !clockOK || wall.UnixMilli() < d.status.VerifiedMS {
		d.manager.InvalidateClock()
	}
	estimate, ok := d.manager.EstimateClock(anchor, wall, d.grant.Uncertainty())
	out := routing.DescribeAvailability(d.grant, wall, estimate, ok)
	status := d.status
	switch {
	case !active || out.Window != routing.WindowEligible:
		status.Stage = routing.StandbyUnavailable
	case published && status.Stage != routing.StandbyUnavailable && status.VerifiedMS != 0 && out.Eligible&(1<<3) != 0:
		status.Stage = routing.StandbyPublished
	}
	out.Standby = &status
	return out
}
