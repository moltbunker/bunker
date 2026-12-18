//go:build darwin || linux

package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"bunker.local/node/internal/release"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/storage/statedb"
)

// LoadCommittedPlacement checks a local requester's existing decision and
// live hybrid reservation in one snapshot. The returned principal identifies
// the journal row only. A CLI retry still requires independent authentication
// and byte-for-byte approval comparison. This read cannot enable a worker.
func (s *Store) LoadCommittedPlacement(ctx context.Context, deployment string, selection [32]byte, v release.Verified) (caller string, members [3]routing.SelectionMember, activation [32]byte, approval []byte, err error) {
	caller, all, activation, approval, err := s.loadCommitted(ctx, deployment, selection, v, false, 0)
	if err == nil {
		members = [3]routing.SelectionMember(all)
	}
	return
}

// LoadCommittedHandover requires the live original hybrid slot and all four
// signed receipts. Use RecoverHandover for history after the switch.
func (s *Store) LoadCommittedHandover(ctx context.Context, deployment string, selection [32]byte, v release.Verified, skew time.Duration) (caller string, members [4]routing.SelectionMember, activation [32]byte, approval []byte, err error) {
	caller, all, activation, approval, err := s.loadCommitted(ctx, deployment, selection, v, true, skew)
	if err == nil {
		members = [4]routing.SelectionMember(all)
	}
	return
}

func (s *Store) loadCommitted(ctx context.Context, deployment string, selection [32]byte, v release.Verified, handover bool, skew time.Duration) (caller string, members []routing.SelectionMember, activation [32]byte, approval []byte, err error) {
	if s == nil || s.db == nil {
		return "", members, activation, nil, ErrState
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	intent, err := s.intentTx(ctx, func(q *statedb.Queries) (Intent, error) {
		decision, err := readCommitted(ctx, q, deployment, selection, v, handover, skew)
		if err != nil {
			return Intent{}, err
		}
		if err := advanceSelectionClock(ctx, q, decision.observed); err != nil {
			return Intent{}, err
		}
		members, activation, approval = decision.members, decision.activation, decision.approval
		return decision.intent, nil
	})
	if err != nil {
		return "", nil, [32]byte{}, nil, err
	}
	return intent.caller, members, activation, approval, nil
}

type committedRequester struct {
	intent     Intent
	members    []routing.SelectionMember
	activation [32]byte
	approval   []byte
	observed   time.Time
}

// readCommitted validates one journal snapshot without advancing the clock
// or changing the lifecycle. A live lookup must persist its observation.
func readCommitted(ctx context.Context, q *statedb.Queries, deployment string, selection [32]byte, v release.Verified, handover bool, skew time.Duration) (*committedRequester, error) {
	return readRequesterDecision(ctx, q, deployment, selection, v, handover, skew, nil)
}

// A rejoining reader has no hybrid serving authority. It requires the
// separately pinned schedule and D's active window instead of A's hold.
func readRequesterDecision(ctx context.Context, q *statedb.Queries, deployment string, selection [32]byte, v release.Verified, handover bool, skew time.Duration, rejoin *[32]byte) (*committedRequester, error) {
	pins, err := readControlPins(ctx, q)
	if err != nil {
		return nil, err
	}
	if !pins.valid() {
		return nil, ErrIntentConflict
	}
	i, locked, err := requestedSelection(ctx, q, fmt.Sprintf("cli-%x", pins.CLI), deployment, selection, v)
	if err != nil {
		return nil, err
	}
	proposal, err := q.GetLaunchProposal(ctx, i.ID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrIntentMissing
	}
	if err != nil {
		return nil, fmt.Errorf("read committed launch proposal: %w", err)
	}
	if len(proposal.Digest) != 32 || [32]byte(proposal.Digest) == locked.pin.Digest {
		return nil, ErrIntentConflict
	}
	digest := [32]byte(proposal.Digest)
	raw, grant, err := readPinnedLaunch(ctx, q, i.ID, v, digest, handover, skew)
	if err != nil {
		return nil, err
	}
	// The committed branch of readSelection also binds the stored
	// proposal bytes to the launch, release, endpoints and receipt hashes.
	signed := grant.Members()
	leases, err := placementLeases(ctx, q, i, signed, grant.IssuedMS())
	if err != nil {
		return nil, err
	}
	if err := checkCommittedSelection(ctx, q, i, locked, grant); err != nil {
		return nil, err
	}
	if (len(locked.members) == 4) != handover {
		return nil, ErrIntentConflict
	}
	var observed time.Time
	if rejoin != nil {
		observed = time.Now()
		if !handover || *rejoin != digest || len(signed) != 4 || skew < time.Millisecond || skew%time.Millisecond != 0 ||
			grant.Check(signed[3], observed) != nil || grant.Check(signed[0], observed) == nil {
			return nil, ErrIntentConflict
		}
	} else {
		observed, err = validateHybridHold(ctx, q, signed[0], leases[0])
		if err != nil {
			return nil, err
		}
		if err := grant.Check(signed[0], time.Now()); err != nil {
			return nil, err
		}
	}
	return &committedRequester{intent: i, members: locked.members, activation: digest, approval: raw, observed: observed}, nil
}

// Recovery still requires a genuine plan at issue and an intact clock
// floor. Historical evidence does not require the hybrid slot to be live.
func checkCommittedSelection(ctx context.Context, q *statedb.Queries, i Intent, locked *lockedPlacement, grant routing.Grant) error {
	if locked.pin != grant.Release() || len(locked.members) != len(grant.Members()) {
		return ErrIntentConflict
	}
	if err := checkSelectionWindow(i, locked.approval, locked.pin, locked.members, time.UnixMilli(grant.IssuedMS())); err != nil {
		return err
	}
	clock, err := q.SelectionClock(ctx)
	if err != nil || clock < grant.IssuedMS() || clock > time.Now().UnixMilli() {
		return ErrLeaseClock
	}
	return nil
}
