//go:build darwin || linux

package leases

import (
	"context"
	"crypto/sha256"
	"errors"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/storage"
)

// Seal a remote hold before either kind of signature can leave the local
// identity. Even an interrupted or lost response might reach the requester.
// The hybrid owner uses the separate launch journal for its own slot.
func (r *proofGate) seal(ctx context.Context, p peer.Probe) error {
	if !r.matches(p) {
		return ErrDenied
	}
	s := p.Slot
	if s.Network != "research" || s.Provider == s.Requester || (s.Slot != 2 && s.Slot != 3) {
		return ctx.Err()
	}
	m := r.transfer.manager
	if err := m.enter(ctx); err != nil {
		return err
	}
	defer m.leave()
	h, ok := m.held[s.ID]
	now := m.config.Now().UnixMilli()
	if !ok || m.approved[s.ID] != s || p.IssuedMS < h.record.AcceptedMS || sha256.Sum256(h.record.Receipt) != p.Receipt ||
		now < m.last || now < p.IssuedMS || now >= min(s.EndsMS, p.IssuedMS+10000) {
		return ErrDenied
	}
	if err := m.config.Store.SealProviderProof(ctx, h.record, now); err != nil {
		if errors.Is(err, storage.ErrLeaseCommit) {
			m.config.Capacity.Drain()
		}
		return err
	}
	m.last = now
	return ctx.Err()
}
