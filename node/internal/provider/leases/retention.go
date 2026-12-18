//go:build darwin || linux

package leases

import (
	"bytes"
	"context"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/runtime/paper"
)

// ApproveRetention is a local operator decision. A provider can bind this
// service before staging, but cannot acknowledge bytes until validation.
func (t *Transfer) ApproveRetention() (*Retention, error) {
	if t == nil || t.manager == nil || t.manager.life.Err() != nil ||
		t.slot.Provider == t.slot.Requester || (t.slot.Slot != 2 && t.slot.Slot != 3) ||
		t.manager.approved[t.slot.ID] != t.slot || t.slot.StorageBytes < peer.RetentionComponentSize ||
		!paper.QualifiedComponent(t.release.Component(), t.release.Size()) {
		return nil, ErrDenied
	}
	return &Retention{proofGate{transfer: t, seen: make(map[[32]byte]int64)}}, nil
}

func (r *Retention) MatchesRetention(network string, id *peer.Identity) bool {
	return r != nil && r.transfer != nil && id != nil && r.transfer.slot.Network == network &&
		r.transfer.manager.config.Identity == id && r.transfer.manager.life.Err() == nil
}

func (r *Retention) ProbeRetention(parent context.Context, requester []byte, p peer.Probe) ([]byte, error) {
	if r == nil || r.transfer == nil || !r.transfer.checked.Load() ||
		!bytes.Equal(requester, r.transfer.slot.Requester[:]) || !r.gate.TryLock() {
		return nil, ErrDenied
	}
	defer r.gate.Unlock()
	t := r.transfer
	m := t.manager
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	stop := context.AfterFunc(m.life, cancel)
	defer stop()
	if err := r.consume(ctx, p); err != nil {
		return nil, err
	}
	data, err := t.store.ReadRetained(ctx, t.release.Component(), t.release.Size())
	if err != nil {
		return nil, err
	}
	if err = t.release.CheckContent(data); err != nil {
		return nil, err
	}
	if err = r.check(ctx, p, false); err != nil {
		return nil, err
	}
	if err := r.seal(ctx, p); err != nil {
		return nil, err
	}
	raw, err := m.config.Identity.SignRetentionFor(p, t.release.Component(), t.release.Size(), m.config.Now())
	if err != nil {
		return nil, err
	}
	if err = r.check(ctx, p, false); err != nil {
		return nil, err
	}
	return raw, nil
}
