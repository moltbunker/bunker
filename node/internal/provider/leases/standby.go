//go:build darwin || linux

package leases

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/provider"
	"bunker.local/node/internal/routing"
)

// ErrStandbySources permits a bounded retry when all invited suppliers
// failed. Local policy, storage and validation failures remain terminal.
var ErrStandbySources = errors.New("standby sources unavailable")

type standbySource struct {
	contact p2p.Contact
	member  routing.Member
}

// Check the entire supplied list before dialing even its first member.
// Keep the exact verified listener set rather than a caller-owned slice.
func standbySources(network string, members []routing.Member, contacts []p2p.Contact) ([]standbySource, error) {
	if len(members) != 4 || len(contacts) == 0 || len(contacts) > 2 {
		return nil, ErrDenied
	}
	sources := make([]standbySource, 0, len(contacts))
	for _, c := range contacts {
		if len(c.PublicKey) != 32 || len(c.Addrs) == 0 || len(c.Addrs) > 2 {
			return nil, ErrDenied
		}
		local := p2p.Contact{PublicKey: bytes.Clone(c.PublicKey), Addrs: slices.Clone(c.Addrs)}
		endpoint, err := p2p.ReadinessEndpoint(network, local)
		if err != nil {
			return nil, ErrDenied
		}
		key := [32]byte(local.PublicKey)
		if len(sources) > 0 && key == sources[0].member.Slot.Provider {
			return nil, ErrDenied
		}
		var matched bool
		for _, candidate := range members[1:3] {
			if candidate.Slot.Provider == key && candidate.Endpoint == endpoint {
				sources = append(sources, standbySource{contact: local, member: candidate})
				matched = true
				break
			}
		}
		if !matched {
			return nil, ErrDenied
		}
	}
	return sources, nil
}

// The signed standby receipt is a capacity reservation, never a readiness
// claim. Verify its exact binding and activation even on cache hits. Only
// CheckPrefetch can authorize this path before the serving interval starts.
func (t *Transfer) checkStandby(parent context.Context, g routing.Grant, source, target routing.Member, charge bool) error {
	return t.verifyStandby(parent, g, source, target, charge, requireActivation)
}

// AuthorizeStandby records the operator's explicit approval to retain a
// public component. It cannot issue a reservation, enable probes or serve.
// Authenticate the actual listener and the sealed local hold before pinning.
func (t *Transfer) AuthorizeStandby(ctx context.Context, h *p2p.Host, g routing.Grant) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	members := g.Members()
	if t == nil || t.manager == nil || t.store == nil || t.validator == nil ||
		h == nil || !h.Stats().Enabled || h.NetworkID() != t.slot.Network ||
		len(members) != 4 || members[3].Slot != t.slot || g.Release() != t.release.Pin() ||
		!t.release.CanStart() || !matchesRelease(t.slot, t.release) || !t.standby.TryLock() {
		return ErrDenied
	}
	defer t.standby.Unlock()
	c := h.Contact()
	ep, err := p2p.ReadinessEndpoint(t.slot.Network, c)
	ad := t.manager.config.Advertiser
	if err != nil || ep != members[3].Endpoint || !bytes.Equal(c.PublicKey, t.slot.Provider[:]) ||
		ad.Mode() != provider.ProviderOnly || !ad.Matches(t.slot.Network, t.manager.config.Identity) ||
		!ad.AllowsValidator(t.validator) ||
		!time.UnixMilli(t.slot.StartsMS).Add(g.Uncertainty()).Before(time.UnixMilli(g.ExpiresMS()).Add(-g.Uncertainty())) {
		return ErrDenied
	}
	return t.verifyStandby(ctx, g, members[1], members[3], false, approveStaged)
}

func (t *Transfer) verifyStandby(parent context.Context, g routing.Grant, source, target routing.Member, charge bool, decision startupDecision) error {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	m := t.manager
	if err := m.enter(ctx); err != nil {
		return err
	}
	defer m.leave()
	if err := m.refresh(ctx); err != nil {
		return err
	}
	h, ok := m.held[t.slot.ID]
	if !ok || t.checked.Load() || t.slot != target.Slot || m.approved[t.slot.ID] != t.slot ||
		sha256.Sum256(h.record.Receipt) != target.Receipt {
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
	check := db.CheckActivation
	if decision == approveStaged {
		check = db.CheckActivationCandidate
	}
	if err := check(ctx, t.release.Pin(), g.Digest()); err != nil {
		return err
	}
	ack, err := peer.VerifyLease(t.slot, h.record.Proposal, h.record.Receipt, m.config.Now())
	if err != nil || ack.AcceptedMS != h.record.AcceptedMS || ack.AcceptedMS > g.IssuedMS() {
		return ErrDenied
	}
	if _, err := h.batch.Ceiling(); err != nil {
		return err
	}
	now := m.config.Now()
	if !m.validClock(now) || g.CheckPrefetch(source, target, now) != nil ||
		t.release.Valid(g.Release(), now) != nil {
		return ErrDenied
	}
	if decision == approveStaged {
		return db.PinActivation(ctx, t.release.Pin(), g.Digest())
	}
	if charge {
		return h.batch.ConsumeTraffic(ctx, chunkExchange)
	}
	return ctx.Err()
}

// PrefetchStandby is an explicit local operation on the fourth provider.
// The exact owner-approved activation must already be pinned on this node.
// Success retains validated bytes only. Resume or AwaitStandby must later
// pass the normal cache, worker, readiness and serving-window checks.
func (t *Transfer) PrefetchStandby(parent context.Context, h *p2p.Host, g routing.Grant, sources []p2p.Contact) error {
	if err := parent.Err(); err != nil {
		return err
	}
	if t == nil || t.manager == nil || t.store == nil || t.validator == nil || t.checked.Load() ||
		t.slot.Network != "research" || t.slot.Slot != 1 || t.slot.Provider == t.slot.Requester ||
		h == nil || h.NetworkID() != t.slot.Network || !h.Stats().Enabled ||
		g.Release() != t.release.Pin() || !t.release.CanStart() || !matchesRelease(t.slot, t.release) {
		return ErrDenied
	}
	if !t.standby.TryLock() {
		return ErrDenied
	}
	defer t.standby.Unlock()
	m := t.manager
	ad := m.config.Advertiser
	members := g.Members()
	if len(members) != 4 || members[3].Slot != t.slot || ad.Mode() != provider.ProviderOnly ||
		!ad.Matches(t.slot.Network, m.config.Identity) || !ad.AllowsValidator(t.validator) {
		return ErrDenied
	}
	target := members[3]
	local := h.Contact()
	endpoint, err := p2p.ReadinessEndpoint(t.slot.Network, local)
	if err != nil || endpoint != target.Endpoint || !bytes.Equal(local.PublicKey, t.slot.Provider[:]) {
		return ErrDenied
	}
	peers, err := standbySources(t.slot.Network, members, sources)
	if err != nil {
		return err
	}
	now := m.config.Now()
	for _, src := range peers {
		if !h.Invited(src.contact.PublicKey) || g.CheckPrefetch(src.member, target, now) != nil {
			return ErrDenied
		}
	}

	// Bound the whole operation, including the independent validator.
	// FetchChunk separately limits each authenticated exchange to 3s.
	deadline := time.Now().Add(30 * time.Second)
	if end := time.UnixMilli(g.ExpiresMS()).Add(-g.Uncertainty()); end.Before(deadline) {
		deadline = end
	}
	ctx, cancel := context.WithDeadline(parent, deadline)
	defer cancel()
	stop := context.AfterFunc(m.life, cancel)
	defer stop()
	if err := t.checkStandby(ctx, g, peers[0].member, target, false); err != nil {
		return err
	}

	// Store.Fetch invokes this callback serially, and persists only chunks
	// with the signed size and digest. Drop a withholding or corrupt source
	// for the rest of this operation. A retry rechecks all durable state.
	err = t.retain(ctx, func(ctx context.Context, i uint32) ([]byte, error) {
		var failures error
		for len(peers) > 0 {
			src := peers[0]
			if err := t.checkStandby(ctx, g, src.member, target, true); err != nil {
				return nil, err
			}
			part, err := h.FetchChunk(ctx, src.contact, t.slot.Release, i)
			if err == nil {
				err = t.release.CheckChunk(i, part)
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			// A full local call budget refuses the transfer before opening
			// a stream. No supplier failed and the others share this limit.
			if err == p2p.ErrBusy {
				return nil, err
			}
			if err != nil {
				failures = errors.Join(failures, err)
				peers = peers[1:]
				continue
			}
			if err := t.checkStandby(ctx, g, src.member, target, false); err != nil {
				return nil, err
			}
			return part, nil
		}
		return nil, errors.Join(ErrStandbySources, ErrDenied, failures)
	})
	if err != nil {
		return err
	}
	if _, err := t.store.ReadRetained(ctx, t.release.Component(), t.release.Size()); err != nil {
		return err
	}
	if len(peers) == 0 || !h.Stats().Enabled {
		return ErrDenied
	}
	return t.checkStandby(ctx, g, peers[0].member, target, false)
}
