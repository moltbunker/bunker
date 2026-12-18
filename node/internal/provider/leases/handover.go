//go:build darwin || linux

package leases

import (
	"context"
	"time"

	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/routing"
)

// AwaitStandby arms one local activation of an already retained public
// component. The operator must supply an independent clock error bound in g
// and cancel on loss of clock confidence. No incoming stream arms a timer.
// The owner and artifact sources may all be offline during the wait.
func (s *Serving) AwaitStandby(ctx context.Context, t *Transfer, g routing.Grant, h *p2p.Host) error {
	return s.AwaitStandbySince(ctx, t, g, h, time.Time{})
}

// AwaitStandbySince keeps the monotonic reference used during prefetch.
// A zero reference starts observation when arming a retained copy.
func (s *Serving) AwaitStandbySince(ctx context.Context, t *Transfer, g routing.Grant, h *p2p.Host, base time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	members := g.Members()
	if s == nil || s.manager == nil || t == nil || t.manager != s.manager || t.store == nil ||
		h == nil || !h.Stats().Enabled || h.NetworkID() != s.slot.Network || len(members) != 4 ||
		t.slot != s.slot || members[3].Slot != s.slot || g.Release() != t.release.Pin() ||
		s.current.Load() != nil || !s.waiting.CompareAndSwap(false, true) {
		return ErrDenied
	}
	defer s.waiting.Store(false)
	d := members[3]
	endpoint, err := p2p.ReadinessEndpoint(s.slot.Network, h.Contact())
	if err != nil || endpoint != d.Endpoint {
		return ErrDenied
	}
	m := s.manager
	if base.IsZero() {
		base = m.config.Now()
	}
	start := time.UnixMilli(d.Slot.StartsMS).Add(g.Uncertainty())
	end := time.UnixMilli(g.ExpiresMS()).Add(-g.Uncertainty())
	if !start.Before(end) {
		return ErrDenied
	}
	if err := t.checkStandby(ctx, g, members[1], d, false); err != nil {
		return err
	}
	if _, err := t.store.ReadRetained(ctx, t.release.Component(), t.release.Size()); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(ctx, end.Sub(m.config.Now()))
	defer cancel()
	last := base
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if m.life.Err() != nil {
			return ErrClosed
		}
		now := m.config.Now()
		estimate, ok := m.EstimateClock(base, now, g.Uncertainty())
		if !ok || now.Before(last) || now.Round(0).Before(last.Round(0)) {
			m.InvalidateClock()
			return ErrDenied
		}
		health := m.config.Capacity.ActiveHealth()
		if !health.Fresh || health.Sleeping || !h.Stats().Enabled || !g.ValidAt(now) ||
			!g.ValidAt(estimate) {
			return ErrDenied
		}
		if !now.Before(start) && !estimate.Before(start) {
			// Timer expiry alone cannot permit execution. Resume rechecks local
			// policy, receipt, activation, listener, bytes and worker readiness.
			return s.startCached(ctx, t, g, d, h.Contact(), requireActivation, nil, base)
		}

		last = now
		timer := time.NewTimer(min(time.Second, max(start.Sub(now), start.Sub(estimate))))
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-m.life.Done():
			timer.Stop()
			return ErrClosed
		case <-timer.C:
		}
	}
}

// The same local observation must remain valid during cache validation,
// worker admission, final commit, and every request after handover.
func (a *activePaper) eligible(now time.Time) bool {
	if a.anchor.IsZero() {
		return len(a.grant.Members()) == 3 && a.grant.Check(a.member, now) == nil
	}
	if a.transfer == nil || a.transfer.manager == nil {
		return false
	}
	estimate, ok := a.transfer.manager.EstimateClock(a.anchor, now, a.grant.Uncertainty())
	return ok && a.grant.Check(a.member, now) == nil && a.grant.Check(a.member, estimate) == nil
}
