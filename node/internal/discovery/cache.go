//go:build darwin || linux

package discovery

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"slices"
)

func (b *Book) observeLocked() (int64, error) {
	now := b.now().UnixMilli()
	if now <= 0 || now < b.observedMS {
		return 0, ErrStale
	}
	b.observedMS = now
	return now, nil
}

// Remember accepts a newer direction or an identical current retry. Expiry
// invalidates use but never frees a generation counter for an older record.
func (b *Book) Remember(raw []byte) error {
	return b.merge(Cache{Invitations: [][]byte{raw}}, false)
}

// Restore re-verifies every envelope including expired generation markers.
// Merge atomically without replacing newer retained state or trusting a clock
// from the future. A fresh client cannot detect a missing or rolled-back cache.
func (b *Book) Restore(cache Cache) error { return b.merge(cache, true) }

func (b *Book) merge(cache Cache, restoring bool) error {
	if len(cache.Invitations) > maxTargets {
		return ErrFull
	}
	incoming := make(map[[32]byte]*entry, len(cache.Invitations))
	for _, raw := range cache.Invitations {
		e, err := b.verify(raw)
		if err != nil {
			return err
		}
		k := e.invitation.Target
		if incoming[k] != nil {
			return ErrInvitation
		}
		incoming[k] = e
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	now, err := b.observeLocked()
	if err != nil || cache.ObservedMS < 0 || cache.ObservedMS > now {
		return ErrStale
	}
	count := len(b.entries)
	for key, e := range incoming {
		i := e.invitation
		if now < i.NotBeforeMS || (!restoring && !i.live(now)) {
			return ErrStale
		}
		prev := b.entries[key]
		if prev == nil {
			count++
			continue
		}
		if bytes.Equal(e.signed, prev.signed) {
			delete(incoming, key)
			continue
		}
		if i.Generation <= prev.invitation.Generation {
			return ErrStale
		}
	}
	if count > maxTargets {
		return ErrFull
	}
	for key, e := range incoming {
		if prev := b.entries[key]; prev != nil {
			prev.revoke()
		}
		e.life, e.revoke = context.WithCancel(context.Background())
		b.entries[key] = e
	}
	return nil
}

func (b *Book) Snapshot() Cache {
	b.mu.Lock()
	defer b.mu.Unlock()
	cache := Cache{ObservedMS: b.observedMS}
	for _, e := range b.entries {
		cache.Invitations = append(cache.Invitations, bytes.Clone(e.signed))
	}
	slices.SortFunc(cache.Invitations, bytes.Compare)
	return cache
}

// Pins produces a bounded startup allowlist from live invitations only.
// Recheck the invitation on each use. A pin authenticates transport alone.
func (b *Book) Pins() ([]ed25519.PublicKey, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now, err := b.observeLocked()
	if err != nil {
		return nil, err
	}
	unique := make(map[[32]byte]bool)
	for _, e := range b.entries {
		i := e.invitation
		if !i.live(now) {
			continue
		}
		unique[i.Target] = true
		if v := i.Via; v != nil {
			unique[v.Public] = true
		}
	}
	if len(unique) == 0 {
		return nil, ErrUnreachable
	}
	var pins []ed25519.PublicKey
	for k := range unique {
		pins = append(pins, k[:])
	}
	slices.SortFunc(pins, func(a, b ed25519.PublicKey) int { return bytes.Compare(a, b) })
	return pins, nil
}
