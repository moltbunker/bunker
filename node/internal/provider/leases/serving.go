//go:build darwin || linux

package leases

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/runtime"
	"bunker.local/node/internal/runtime/paper"
	"bunker.local/node/internal/storage"
)

func (m *Manager) ApproveServing(slot Slot, runner *runtime.PaperReplica) (*Serving, error) {
	if m == nil || m.life.Err() != nil || m.clockLost.Load() || runner == nil || !m.config.Advertiser.AllowsProbe(runner.Probe()) || !slot.Valid() || m.approved[slot.ID] != slot {
		return nil, ErrDenied
	}
	return &Serving{manager: m, slot: slot, runner: runner}, nil
}

func (s *Serving) MatchesPaper(network string, id *peer.Identity) bool {
	return s != nil && s.manager != nil && s.manager.life.Err() == nil && s.manager.config.Identity == id &&
		id != nil && s.slot.Network == network
}

// Enable consumes a current, independently verified schedule and this
// provider's own recent candidate. No inbound method can call Enable.
func (s *Serving) Enable(ctx context.Context, r *Readiness, p peer.Probe, g routing.Grant) error {
	if s == nil || s.manager == nil || r == nil || r.manager != s.manager || p.Slot != s.slot ||
		r.slot != s.slot || !s.runner.ProbedBy(r.runner) || !r.gate.TryLock() {
		return ErrDenied
	}
	defer r.gate.Unlock()
	t := r.transfer
	if t == nil || !t.checked.Load() || t.release.Pin() != g.Release() || !t.release.CanStart() || r.probe != p {
		return ErrDenied
	}
	if _, err := peer.VerifyReadiness(p, r.candidate, s.manager.config.Now()); err != nil {
		return ErrDenied
	}
	candidate := &activePaper{transfer: t, grant: g, member: routing.Member{Slot: s.slot, Receipt: p.Receipt, Endpoint: p.Endpoint}}
	if len(g.Members()) == 4 {
		candidate.anchor = s.manager.config.Now()
	}
	if err := candidate.check(ctx, 0); err != nil {
		return err
	}
	if _, err := t.store.Read(ctx, t.release.Component(), t.release.Size()); err != nil {
		return err
	}
	if err := candidate.check(ctx, 0); err != nil {
		return err
	}
	if _, err := peer.VerifyReadiness(p, r.candidate, s.manager.config.Now()); err != nil {
		return ErrDenied
	}
	if !s.current.CompareAndSwap(nil, candidate) {
		prior := s.current.Load()
		if prior == nil || prior.transfer != t || prior.grant.Digest() != g.Digest() || prior.grant.Uncertainty() != g.Uncertainty() || prior.member != candidate.member {
			return ErrDenied
		}
	}
	return nil
}

func (a *activePaper) checkActivation(ctx context.Context) error {
	t := a.transfer
	db := t.manager.config.Store
	if a.requester == nil {
		return db.CheckActivation(ctx, t.release.Pin(), a.grant.Digest())
	}
	if len(a.grant.Members()) == 4 {
		_, members, digest, signed, err := db.LoadCommittedHandover(ctx, t.slot.Deployment, a.requester.selection, t.release, a.grant.Uncertainty())
		if err != nil {
			return err
		}
		if members[0].Slot != t.slot || members[0].Endpoint != a.member.Endpoint || digest != a.grant.Digest() || !bytes.Equal(signed, a.requester.approval) {
			return ErrDenied
		}
		return nil
	}
	_, members, digest, signed, err := db.LoadCommittedPlacement(ctx, t.slot.Deployment, a.requester.selection, t.release)
	if err != nil {
		return err
	}
	if members[0].Slot != t.slot || members[0].Endpoint != a.member.Endpoint ||
		digest != a.grant.Digest() || !bytes.Equal(signed, a.requester.approval) {
		return ErrDenied
	}
	return ctx.Err()
}

func (a *activePaper) check(ctx context.Context, n uint64) (result error) {
	t := a.transfer
	if !a.anchor.IsZero() {
		if !a.eligible(t.manager.config.Now()) {
			return ErrDenied
		}
		defer func() {
			if errors.Is(result, storage.ErrLeaseClock) {
				t.manager.InvalidateClock()
			}
		}()
	}
	if a.requester != nil {
		// The committed journal below replaces the staging source check.
		if err := t.guard(ctx, false); err != nil {
			return err
		}
	} else if err := t.probeAllowed(ctx); err != nil {
		return err
	}
	m := t.manager
	if err := m.enter(ctx); err != nil {
		return err
	}
	defer m.leave()
	h, ok := m.held[t.slot.ID]
	if !ok || h.record.AcceptedMS > a.grant.IssuedMS() || sha256.Sum256(h.record.Receipt) != a.member.Receipt {
		return ErrDenied
	}
	if err := a.checkActivation(ctx); err != nil {
		return err
	}
	now := m.config.Now()
	if !m.validClock(now) {
		return storage.ErrLeaseClock
	}
	if !a.eligible(now) {
		return ErrDenied
	}
	if n > 0 {
		return h.batch.ConsumeTraffic(ctx, n)
	}
	return ctx.Err()
}

// QueryPaper is reachable only from the invited, authenticated application
// stream. The v1 profile accepts public input and returns no guest effects.
func (s *Serving) QueryPaper(parent context.Context, requester []byte, req p2p.PaperRequest) ([]byte, error) {
	if err := parent.Err(); err != nil {
		return nil, err
	}
	if s == nil || !records.ValidIssuer(requester) || !paper.ValidInput(req.Route, req.Input) {
		return nil, ErrDenied
	}
	a := s.current.Load()
	if a == nil || req.Agent != s.slot.Agent || req.Release != s.slot.Release || req.Generation != s.slot.Generation ||
		req.Activation != a.grant.Digest() || req.Endpoint != a.member.Endpoint {
		return nil, ErrDenied
	}
	ctx, cancel := context.WithDeadline(parent, time.UnixMilli(min(a.grant.ExpiresMS(), s.slot.EndsMS)).Add(-a.grant.Uncertainty()))
	defer cancel()
	stop := context.AfterFunc(s.manager.life, cancel)
	defer stop()
	// Reserve the worst-case reply before dispatch. No response size or
	// request failure can cause a refund or extend the signed window.
	if err := a.check(ctx, uint64(p2p.PaperExchangeOverhead+len(req.Input)+paper.MaxReply)); err != nil {
		return nil, err
	}
	v := a.transfer.release
	data, err := a.transfer.store.Read(ctx, v.Component(), v.Size())
	if err != nil {
		return nil, err
	}
	if err := a.check(ctx, 0); err != nil {
		return nil, err
	}
	reply, err := s.runner.Query(ctx, s.manager.config.Capacity, v, data, req.Route, bytes.Clone(req.Input))
	if err != nil {
		if req.Route == "document" && errors.Is(err, paper.ErrMissing) {
			if check := a.check(ctx, 0); check != nil {
				return nil, check
			}
			return nil, paper.ErrMissing
		}
		if ctx.Err() == nil && (errors.Is(err, runtime.ErrExecutable) || errors.Is(err, runtime.ErrIsolation) ||
			errors.Is(err, runtime.ErrQuarantine) || errors.Is(err, runtime.ErrProtocol)) {
			return nil, a.transfer.reject(ctx, err)
		}
		return nil, err
	}
	if !paper.ValidReply(req.Route, reply) {
		return nil, ErrDenied
	}
	if err := a.check(ctx, 0); err != nil {
		return nil, err
	}
	return reply, nil
}
