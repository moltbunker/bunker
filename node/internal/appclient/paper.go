//go:build darwin || linux

// Package appclient resolves public requests through an independently
// verified schedule. Discovery and queries cannot enroll or update authority.
package appclient

import (
	"bytes"
	"context"
	"errors"
	"time"

	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/runtime/paper"
	"bunker.local/node/internal/storage"
)

var ErrUnavailable = errors.New("no authorized paper endpoint answered")

// Query tries each pinned contact at most once. A schedule can name a
// standby, but it never makes four slots eligible at the same instant.
// Hints supply addresses only. Never retry a write using this mechanism.
func Query(parent context.Context, h *p2p.Host, db *storage.Store, g routing.Grant, hints []p2p.Contact, uri, route string, input []byte) ([]byte, error) {
	if db == nil {
		return nil, routing.ErrInvalid
	}
	return query(parent, h, db, g, nil, hints, uri, route, input, nil)
}

// Match the complete signed listener set. Time eligibility is a separate
// decision that must be repeated as close as possible to each operation.
func memberForContact(g routing.Grant, c p2p.Contact) (routing.Member, bool) {
	endpoint, err := p2p.ReadinessEndpoint(g.Release().Network, c)
	if err == nil {
		for _, m := range g.Members() {
			if endpoint == m.Endpoint && bytes.Equal(c.PublicKey, m.Slot.Provider[:]) {
				return m, true
			}
		}
	}
	return routing.Member{}, false
}

// A caller may prefer D even before its window opens. Keep it as a
// fallback after the other peers in case an earlier call spans handover.
// Never change caller-owned order or add another attempt.
func standbyLast(g routing.Grant, guard *readerGuard, hints []p2p.Contact) []p2p.Contact {
	members := g.Members()
	if len(members) != 4 || len(hints) < 2 || guard.check(g, members[3]) == nil {
		return hints
	}
	for i := 0; i < len(hints)-1; i++ {
		if bytes.Equal(hints[i].PublicKey, members[3].Slot.Provider[:]) {
			ordered := append([]p2p.Contact(nil), hints...)
			copy(ordered[i:], hints[i+1:])
			ordered[len(ordered)-1] = hints[i]
			return ordered
		}
	}
	return hints
}

func query(parent context.Context, h *p2p.Host, db checkpoint, g routing.Grant, guard *readerGuard, hints []p2p.Contact, uri, route string, input []byte, read *routing.ReadObservation) ([]byte, error) {
	if err := parent.Err(); err != nil {
		return nil, err
	}
	if db == nil || h == nil || len(hints) == 0 || len(hints) > len(g.Members()) || !paper.ValidInput(route, input) {
		return nil, routing.ErrInvalid
	}
	now, ok := guard.observe(g)
	if !ok {
		return nil, routing.ErrInvalid
	}
	pin, err := routing.Resolve(uri, g, now.wall)
	if err != nil || h.NetworkID() != pin.Network {
		return nil, routing.ErrInvalid
	}
	ctx, cancel := context.WithDeadline(parent, now.deadline(g.ExpiresMS(), g.Uncertainty()))
	defer cancel()
	local, err := db.PeerPin(ctx)
	if err != nil || len(local) != 32 || !bytes.Equal(local, h.Contact().PublicKey) {
		return nil, routing.ErrInvalid
	}
	return dispatch(ctx, db, g, guard, hints, route, bytes.Clone(input), h.QueryPaperChecked, read)
}

type checkedSend func(context.Context, p2p.Contact, p2p.PaperRequest, func(context.Context) error) ([]byte, error)

// Keep the full set of signed contacts through a handover. Eligibility
// can change during an earlier attempt, including while reading a reply.
func dispatch(ctx context.Context, db checkpoint, g routing.Grant, guard *readerGuard, hints []p2p.Contact, route string, payload []byte, send checkedSend, read *routing.ReadObservation) ([]byte, error) {
	pin := g.Release()
	seen := make(map[[32]byte]bool)
	for i, hint := range standbyLast(g, guard, hints) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if p2p.ValidateContact(hint) != nil {
			continue
		}
		remote := cloneContact(hint)
		m, ok := memberForContact(g, remote)
		if !ok || seen[m.Endpoint] {
			continue
		}
		seen[m.Endpoint] = true
		if err := db.CheckActivation(ctx, pin, g.Digest()); err != nil {
			return nil, err
		}
		now, ok := guard.observe(g)
		if !ok {
			return nil, routing.ErrInvalid
		}
		if !guard.permits(now, g, m) {
			continue
		}
		// Avoid waiting on the outgoing provider after the instant when
		// even a valid reply must be discarded. Leave time for fallback.
		end := now.deadline(m.Slot.EndsMS, g.Uncertainty())
		budget := attemptBudget(ctx, len(hints)-i, 10*time.Second)
		if limit := now.wall.Add(budget); limit.Before(end) {
			end = limit
		}
		attempt, stop := context.WithDeadline(ctx, end)
		if attempt.Err() != nil {
			stop()
			continue
		}
		var ordinal uint32
		if read != nil {
			ordinal = memberOrdinal(g, m)
			read.Queries |= 1 << (ordinal - 1)
		}
		reply, err := send(attempt, remote, p2p.PaperRequest{
			Agent: pin.Agent, Release: pin.Digest, Generation: pin.Generation,
			Activation: g.Digest(), Endpoint: m.Endpoint, Route: route, Input: payload,
		}, func(write context.Context) error {
			if err := db.CheckActivation(write, pin, g.Digest()); err != nil {
				return err
			}
			return guard.check(g, m)
		})
		late := attempt.Err() != nil || !time.Now().Before(end)
		stop()
		if check := db.CheckActivation(ctx, pin, g.Digest()); check != nil {
			return nil, check
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		now, ok = guard.observe(g)
		if !ok {
			return nil, routing.ErrInvalid
		}
		missing := route == "document" && err == paper.ErrMissing && reply == nil
		// Never trust data or a missing-document claim after handover.
		if late || !guard.permits(now, g, m) || err != nil && !missing {
			continue
		}
		if !missing && !paper.ValidReply(route, reply) {
			return nil, routing.ErrInvalid
		}
		if read != nil {
			read.Responder = ordinal
		}
		return reply, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, ErrUnavailable
}
