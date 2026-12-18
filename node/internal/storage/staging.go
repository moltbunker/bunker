//go:build darwin || linux

package storage

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/storage/statedb"
)

// AuthorizeStaging records the local operator's decision to stage one public
// release. The caller independently pins and verifies the owner, component,
// head and genesis. Never call this from a network handler. Staging sets no
// activation and supplies no authority to serve.
func (s *Store) AuthorizeStaging(ctx context.Context, v release.Verified, history release.History) error {
	if s == nil || s.db == nil {
		return ErrState
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin staging decision: %w", err)
	}
	defer tx.Rollback()
	if err := authorizeStaging(ctx, statedb.New(tx), v, history, nil); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit staging decision: %w", err)
	}
	return nil
}

// Keep the whole trust decision in the caller's transaction. A requester
// retry may restore only its own approved local slot.
func authorizeStaging(ctx context.Context, q *statedb.Queries, v release.Verified, history release.History, hybrid *peer.LeaseSlot) error {
	p := v.Pin()
	if !validReleasePin(p) || !v.CanStart() || v.Valid(p, time.Now()) != nil {
		return release.ErrInvalid
	}
	chain, err := stagingChain(v, history)
	if err != nil {
		return err
	}
	from, err := stagingGeneration(ctx, q, chain)
	if err != nil {
		return err
	}
	now := time.Now()
	n, err := q.AdvanceLeaseClock(ctx, now.UnixMilli())
	if err != nil {
		return fmt.Errorf("observe staging clock: %w", err)
	}
	if n != 1 {
		return ErrLeaseClock
	}
	if err := checkStagingHolds(ctx, q, v, now, from == len(chain), hybrid); err != nil {
		return err
	}
	// Only the final head becomes visible. No intermediate generation
	// inherits an activation, even when the previous head was withdrawn.
	for i := from; i < len(chain); i++ {
		var previous [32]byte
		if i > 0 {
			previous = chain[i-1].Digest
		}
		if err := writeReleaseHead(ctx, q, chain[i], previous); err != nil {
			return fmt.Errorf("advance staging checkpoint: %w", err)
		}
	}
	current, err := stagingGeneration(ctx, q, chain)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	end := time.Now()
	if end.UnixMilli() < now.UnixMilli() {
		return ErrLeaseClock
	}
	if current != len(chain) || v.Valid(p, end) != nil {
		return release.ErrInvalid
	}
	return nil
}

// Compare the local decision with the exact signed ancestor at that height.
// A tombstone can be superseded, but never reinstated at its own generation.
func stagingGeneration(ctx context.Context, q *statedb.Queries, chain []release.Pin) (int, error) {
	p := chain[len(chain)-1]
	row, err := q.GetReleaseHead(ctx, statedb.GetReleaseHeadParams{Network: p.Network, Agent: p.Agent[:]})
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("read staging checkpoint: %w", err)
	}
	if row.Generation < 1 || row.Generation > int64(len(chain)) ||
		row.Network != p.Network || !bytes.Equal(row.Agent, p.Agent[:]) || !bytes.Equal(row.Owner, p.Owner[:]) ||
		!bytes.Equal(row.Digest, chain[row.Generation-1].Digest[:]) ||
		row.Generation == int64(len(chain)) && (row.Revoked != 0 || row.Activation != nil) {
		return 0, release.ErrInvalid
	}
	return int(row.Generation), nil
}

// A single installed provider pool may have only one live reservation.
// Include prefetch holds, even before the serving interval begins. Only an
// exact retry can coexist with the original signed hold. Expired rows stay
// untouched for normal lease reconciliation under the same durable clock.
func checkStagingHolds(ctx context.Context, q *statedb.Queries, v release.Verified, now time.Time, retry bool, hybrid *peer.LeaseSlot) error {
	rows, err := q.HeldProviderLeases(ctx)
	if err != nil {
		return fmt.Errorf("read staging reservations: %w", err)
	}
	if len(rows) > 256 {
		return ErrState
	}
	for _, row := range rows {
		if row.EndsMs <= now.UnixMilli() {
			continue
		}
		if !retry {
			return ErrLeaseConflict
		}
		retry = false
		held, err := leaseRecord(row)
		if err != nil {
			return err
		}
		local, err := q.GetPeerPin(ctx)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrLeaseConflict
		}
		if err != nil {
			return fmt.Errorf("read staging provider pin: %w", err)
		}
		if !bytes.Equal(local, held.Provider[:]) || !matchesStagingLease(held, v, now, hybrid) {
			return ErrLeaseConflict
		}
		if err := checkStandbySeal(ctx, q, held); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// The indexed generation alone does not bind the release digest. Read it
// from the signed proposal and check acceptance by this profile's provider.
func matchesStagingLease(h LeaseRecord, v release.Verified, now time.Time, hybrid *peer.LeaseSlot) bool {
	req, err := peer.OpenLeaseRequest(h.Proposal, h.Requester[:])
	if err != nil || hybrid != nil && req.Slot != *hybrid {
		return false
	}
	slot, pin := req.Slot, v.Pin()
	ack, err := peer.VerifyLease(slot, h.Proposal, h.Receipt, now)
	return err == nil && slot.Network == pin.Network && slot.Agent == pin.Agent && slot.Generation == pin.Generation &&
		slot.Release == pin.Digest && slot.Limits == v.Limits() && slot.StorageBytes >= uint64(v.Size()) &&
		slot.StartsMS >= v.Issued()*1000 && slot.EndsMS <= v.Expires()*1000 &&
		h.ID == slot.ID && h.Provider == slot.Provider && h.Requester == slot.Requester && h.Network == slot.Network &&
		h.Agent == slot.Agent && h.Generation == slot.Generation && h.Deployment == slot.Deployment && h.Job == slot.Job &&
		h.Slot == slot.Slot && h.StartsMS == slot.StartsMS && h.EndsMS == slot.EndsMS &&
		h.AcceptedMS == ack.AcceptedMS && h.OfferHash == req.OfferHash &&
		h.Reserved.MaxJobs == slot.Limits.ParallelEvents && h.Reserved.MemoryBytes == slot.WorkerMemoryBytes*uint64(slot.Limits.ParallelEvents) &&
		h.Reserved.StorageBytes == slot.StorageBytes && h.Reserved.TrafficBytesPerSecond == slot.TrafficBytesPerSecond
}

func stagingChain(v release.Verified, history release.History) ([]release.Pin, error) {
	p := v.Pin()
	// The provider checkpoint stores a digest, not a signed issue time.
	// Require VerifyHistory's complete, time-ordered proof for every
	// successor, even a one-step advance or an exact retry.
	ancestors := history.Ancestors(p)
	if uint64(len(ancestors))+1 != p.Generation ||
		len(ancestors) != 0 && ancestors[len(ancestors)-1].Digest != v.Previous() {
		return nil, release.ErrInvalid
	}
	return append(ancestors, p), nil
}
