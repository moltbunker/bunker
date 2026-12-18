//go:build darwin || linux

package discovery

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"time"

	"bunker.local/node/internal/p2p"
)

func (b *Book) current(target [32]byte, expected *entry) (*entry, time.Duration, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now, err := b.observeLocked()
	if err != nil {
		return nil, 0, err
	}
	e := b.entries[target]
	if e == nil {
		return nil, 0, ErrUnreachable
	}
	if !e.invitation.live(now) || expected != nil && e != expected {
		return nil, 0, ErrStale
	}
	return e, time.Duration(e.invitation.ExpiresMS-now) * time.Millisecond, nil
}

// Probe tries direct transport once, then at most one signed relay route.
// The transport has separate three-second budgets and no application retries.
func (b *Book) Probe(parent context.Context, h *p2p.Host, target ed25519.PublicKey) (string, error) {
	if err := parent.Err(); err != nil {
		return "", err
	}
	if len(target) != 32 || h == nil || h.NetworkID() != b.network || !bytes.Equal(h.Contact().PublicKey, b.audience[:]) {
		return "", ErrInvitation
	}
	key := [32]byte(target)
	e, remaining, err := b.current(key, nil)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(parent, min(6*time.Second, remaining))
	defer cancel()
	stop := context.AfterFunc(e.life, cancel)
	defer stop()
	i := e.invitation
	var route string
	if len(i.Direct) > 0 {
		route, err = h.Probe(ctx, p2p.Contact{PublicKey: key[:], Addrs: i.Direct})
	}
	if v := i.Via; v != nil && route == "" && ctx.Err() == nil && !errors.Is(err, p2p.ErrBusy) {
		if _, _, check := b.current(key, e); check != nil {
			return "", check
		}
		err = h.ProbeVia(ctx, p2p.Contact{PublicKey: v.Public[:], Addrs: v.Addrs}, key[:], v.Ticket)
		if err == nil {
			route = "probe-relay"
		}
	}
	if parent.Err() != nil {
		return "", parent.Err()
	}
	if _, _, check := b.current(key, e); check != nil {
		return "", check
	}
	if errors.Is(err, p2p.ErrBusy) {
		return "", err
	}
	if err != nil || ctx.Err() != nil || route == "" {
		return "", ErrUnreachable
	}
	return route, nil
}
