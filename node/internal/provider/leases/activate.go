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
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/routing"
)

type startupDecision uint8

const (
	requireActivation startupDecision = iota
	approveStaged
)

// ActivateStaged is an explicit local operator decision at startup. The
// caller supplies the actual bound listener and a grant verified against an
// independently provisioned schedule digest. Never call it from a peer RPC.
// It cannot authorize a release, replace another activation or acquire a hold.
func (s *Serving) ActivateStaged(ctx context.Context, t *Transfer, g routing.Grant, member routing.Member, local p2p.Contact) error {
	return s.startCached(ctx, t, g, member, local, approveStaged, nil, time.Time{})
}

func (a *activePaper) checkStartup(parent context.Context, decision startupDecision) error {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	m := a.transfer.manager
	if err := m.enter(ctx); err != nil {
		return err
	}
	defer m.leave()
	return a.checkStartupLocked(ctx, decision)
}

// The manager lock binds the durable inventory to the actual live batch.
// Verify the signed requester proposal and provider receipt again before
// trusting either the locally staged object or the schedule member.
func (a *activePaper) checkStartupLocked(ctx context.Context, decision startupDecision) error {
	t := a.transfer
	m := t.manager
	if err := m.refresh(ctx); err != nil {
		return err
	}
	h, ok := m.held[t.slot.ID]
	if !ok || m.approved[t.slot.ID] != t.slot || sha256.Sum256(h.record.Receipt) != a.member.Receipt {
		return ErrDenied
	}
	db := m.config.Store
	key, err := db.PeerPin(ctx)
	if err != nil {
		return err
	}
	if !bytes.Equal(key, t.slot.Provider[:]) || !bytes.Equal(m.config.Identity.Public(), key) {
		return ErrDenied
	}
	if decision == approveStaged {
		err = db.CheckActivationCandidate(ctx, t.release.Pin(), a.grant.Digest())
	} else {
		err = a.checkActivation(ctx)
	}
	if err != nil {
		return err
	}
	ack, err := peer.VerifyLease(t.slot, h.record.Proposal, h.record.Receipt, m.config.Now())
	if err != nil || ack.AcceptedMS != h.record.AcceptedMS || ack.AcceptedMS > a.grant.IssuedMS() {
		return ErrDenied
	}
	if _, err := h.batch.Ceiling(); err != nil {
		return err
	}
	now := m.config.Now()
	if !m.validClock(now) || !a.eligible(now) || t.release.Valid(a.grant.Release(), now) != nil {
		return ErrDenied
	}
	return ctx.Err()
}

// Serialize only the final checks, conditional pin and local publication.
// No network call, worker or artifact-store callback runs under this lock.
func (s *Serving) commitStartup(parent context.Context, a *activePaper, decision startupDecision) error {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	m, t := s.manager, a.transfer
	if err := m.enter(ctx); err != nil {
		return err
	}
	defer m.leave()
	if s.current.Load() != nil || t.checked.Load() {
		return ErrDenied
	}
	db, pin, digest := m.config.Store, a.grant.Release(), a.grant.Digest()
	if decision == approveStaged {
		// A lost response can leave the exact pin committed. Reuse it under
		// the strict recovery checks without attempting another write.
		if err := db.CheckActivation(ctx, pin, digest); err == nil {
			decision = requireActivation
		} else if !errors.Is(err, release.ErrInvalid) {
			return err
		}
	}
	if err := a.checkStartupLocked(ctx, decision); err != nil {
		return err
	}
	if decision == approveStaged {
		// Only an empty activation on this exact live release can change.
		// A conflicting digest fails the store's transactional readback.
		if err := db.PinActivation(ctx, pin, digest); err != nil {
			return err
		}
		if err := a.checkStartupLocked(ctx, requireActivation); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if m.life.Err() != nil || !t.checked.CompareAndSwap(false, true) {
		return ErrDenied
	}
	if !s.current.CompareAndSwap(nil, a) {
		t.checked.Store(false)
		return ErrDenied
	}
	return nil
}
