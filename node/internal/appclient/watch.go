//go:build darwin || linux

package appclient

import (
	"bytes"
	"context"
	"errors"
	"time"

	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/routing"
)

const watchDomain = "bunker/paper-watch"

func EncodeWatch(activation [32]byte, ordinal uint32, provider [32]byte, evidence *routing.Conflict) ([]byte, error) {
	if activation == [32]byte{} || ordinal < 1 || ordinal > 4 || !records.ValidIssuer(provider[:]) {
		return nil, routing.ErrInvalid
	}
	raw, err := records.Canonical(watchReport{watchDomain, 1, activation, ordinal, provider, evidence})
	if err != nil || len(raw) > p2p.MaxWatchBytes {
		return nil, routing.ErrInvalid
	}
	return raw, nil
}

// AcceptWatch is called only after the daemon checks the authenticated
// transport key against its dedicated watcher list. No report can supply a
// dial address, a grant, a wall clock or a replacement for a signed member.
func (r *Reader) AcceptWatch(ctx context.Context, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if r == nil || r.host == nil || r.guard == nil || r.trust.store == nil || len(data) == 0 || len(data) > p2p.MaxWatchBytes {
		return routing.ErrInvalid
	}
	w, err := records.DecodeUnsigned[watchReport](data)
	members := r.grant.Members()
	if err != nil || w.Domain != watchDomain || w.Version != 1 || w.Activation != r.grant.Digest() || w.Member == 0 || w.Member > uint32(len(members)) {
		return routing.ErrInvalid
	}
	m := members[w.Member-1]
	if m.Slot.Provider != w.Provider || r.status.Seeds&(1<<(w.Member-1)) == 0 {
		return routing.ErrInvalid
	}
	now, ok := r.guard.observe(r.grant)
	if !ok || !now.permits(r.grant, m) {
		return routing.ErrInvalid
	}
	local, err := r.trust.PeerPin(ctx)
	if err != nil || len(local) != 32 || !bytes.Equal(local, r.host.Contact().PublicKey) || !r.host.Stats().Enabled {
		return routing.ErrInvalid
	}
	if err = r.trust.CheckActivation(ctx, r.grant.Release(), w.Activation); err != nil {
		return err
	}
	if w.Evidence == nil {
		return r.checkHint(ctx, w.Member, m)
	}
	// Both readings must cover the evidence. Verify against the earlier one
	// before excluding a member, independent of any watcher or identity count.
	now, ok = r.guard.observe(r.grant)
	if !ok || !now.permits(r.grant, m) {
		return routing.ErrInvalid
	}
	at := now.wall
	if now.estimate.Before(at) {
		at = now.estimate
	}
	if err = r.grant.VerifyConflict(w.Member, *w.Evidence, at); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	// Serialize the exclusion with final read completion. If durable storage
	// fails, keep the current reader protected and withhold the acknowledgment.
	r.mu.Lock()
	r.guard.excluded.Or(1 << (w.Member - 1))
	r.mu.Unlock()
	return r.trust.store.RecordConflict(ctx, r.grant, w.Member, *w.Evidence)
}

// Combine reports by signed member, never by reporter. Check one existing
// configured transport locally. Only a failed local probe can postpone it,
// and even then it stays available as the final fallback.
func (r *Reader) checkHint(ctx context.Context, ordinal uint32, m routing.Member) error {
	var target p2p.Contact
	for _, seed := range r.seeds {
		if bytes.Equal(seed.PublicKey, m.Slot.Provider[:]) {
			target = seed
			break
		}
	}
	if len(target.PublicKey) != 32 {
		return routing.ErrInvalid
	}
	now, ok := r.guard.observe(r.grant)
	if !ok || !r.guard.permits(now, r.grant, m) {
		return routing.ErrInvalid
	}
	r.mu.Lock()
	window := &r.probes[ordinal-1]
	if now.wall.Before(window.next) {
		r.mu.Unlock()
		return nil
	}
	window.next = now.wall.Add(30 * time.Second)
	r.mu.Unlock()
	end := now.deadline(min(m.Slot.EndsMS, r.grant.ExpiresMS()), r.grant.Uncertainty())
	if limit := now.wall.Add(750 * time.Millisecond); limit.Before(end) {
		end = limit
	}
	probe, cancel := context.WithDeadline(ctx, end)
	_, err := r.host.Probe(probe, target)
	cancel()
	if stop := ctx.Err(); stop != nil {
		return stop
	}
	if err == nil {
		return nil
	}
	if !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, p2p.ErrProbe) {
		return err
	}
	if err := r.trust.CheckActivation(ctx, r.grant.Release(), r.grant.Digest()); err != nil {
		return err
	}
	if err := r.guard.check(r.grant, m); err != nil {
		return err
	}
	r.mu.Lock()
	window.retryAfter = time.Now().Add(10 * time.Second)
	r.mu.Unlock()
	return nil
}

func deferredMembers(windows [4]probeWindow, now time.Time) uint32 {
	var mask uint32
	for i, w := range windows {
		if now.Before(w.retryAfter) {
			mask |= 1 << i
		}
	}
	return mask
}

// Preserve order within both groups. The schedule and the reader's
// original list of allowed destinations still gate lookup and dispatch.
func (r *Reader) preferred(contacts []p2p.Contact) []p2p.Contact {
	r.mu.Lock()
	windows := r.probes
	r.mu.Unlock()
	delayed := deferredMembers(windows, time.Now())
	excluded := r.guard.excluded.Load()
	if delayed == 0 && excluded == 0 {
		return contacts
	}
	first := make([]p2p.Contact, 0, len(contacts))
	var last []p2p.Contact
	for _, c := range contacts {
		m, ok := memberForContact(r.grant, c)
		if !ok {
			continue
		}
		bit := uint32(1) << (memberOrdinal(r.grant, m) - 1)
		if excluded&bit != 0 {
			continue
		}
		if delayed&bit != 0 {
			last = append(last, c)
		} else {
			first = append(first, c)
		}
	}
	return append(first, last...)
}
