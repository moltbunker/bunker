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

// LoadPlacement lets the daemon compare its local installation and exact
// listeners with the saved choice before enabling an authenticated request.
// The stored CLI fingerprint identifies the row only. This read confers no
// authority to advance a checkpoint, reserve a lease or contact a peer.
func (s *Store) LoadPlacement(ctx context.Context, deployment string, digest [32]byte, v release.Verified) ([3]routing.SelectionMember, error) {
	members, err := s.loadPlacement(ctx, deployment, digest, v)
	if err != nil {
		return [3]routing.SelectionMember{}, err
	}
	if len(members) != 3 {
		return [3]routing.SelectionMember{}, ErrIntentConflict
	}
	return [3]routing.SelectionMember(members), nil
}

// LoadHandover is intentionally separate from LoadPlacement. A v1 caller
// can never load a prefix of a four-provider decision.
func (s *Store) LoadHandover(ctx context.Context, deployment string, digest [32]byte, v release.Verified) ([4]routing.SelectionMember, error) {
	members, err := s.loadPlacement(ctx, deployment, digest, v)
	if err != nil {
		return [4]routing.SelectionMember{}, err
	}
	if len(members) != 4 {
		return [4]routing.SelectionMember{}, ErrIntentConflict
	}
	return [4]routing.SelectionMember(members), nil
}

func (s *Store) loadPlacement(ctx context.Context, deployment string, digest [32]byte, v release.Verified) ([]routing.SelectionMember, error) {
	if s == nil || s.db == nil {
		return nil, ErrState
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var locked *lockedPlacement
	_, err := s.intentTx(ctx, func(q *statedb.Queries) (Intent, error) {
		pins, err := readControlPins(ctx, q)
		if err != nil {
			return Intent{}, err
		}
		if !pins.valid() {
			return Intent{}, ErrIntentConflict
		}
		locked, err = pendingPlacement(ctx, q, fmt.Sprintf("cli-%x", pins.CLI), deployment, digest, v, false)
		return Intent{}, err
	})
	if err != nil {
		return nil, err
	}
	return locked.members, nil
}

// AuthorizePlacement is a separate, authenticated CLI decision after the
// daemon has bound its listeners and verified both remote destinations.
// The entire release history and selection must agree in one transaction.
func (s *Store) AuthorizePlacement(ctx context.Context, caller, deployment string, digest [32]byte, v release.Verified, history release.History) error {
	if s == nil || s.db == nil {
		return ErrState
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_, err := s.intentTx(ctx, func(q *statedb.Queries) (Intent, error) {
		locked, err := pendingPlacement(ctx, q, caller, deployment, digest, v, false)
		if err != nil {
			return Intent{}, err
		}
		if err := authorizeStaging(ctx, q, v, history, &locked.members[0].Slot); err != nil {
			return Intent{}, err
		}
		_, err = pendingPlacement(ctx, q, caller, deployment, digest, v, true)
		return Intent{}, err
	})
	return err
}

// CheckPlacement gates a new outbound operation. The exact local decision
// must already have been made. No network call may run under this lock.
func (s *Store) CheckPlacement(ctx context.Context, caller, deployment string, digest [32]byte, v release.Verified) error {
	if s == nil || s.db == nil {
		return ErrState
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_, err := s.intentTx(ctx, func(q *statedb.Queries) (Intent, error) {
		_, err := pendingPlacement(ctx, q, caller, deployment, digest, v, true)
		return Intent{}, err
	})
	return err
}

// Both initial placement and local recovery must match the complete selection.
// The caller separately enforces the launch state allowed for its operation.
func requestedSelection(ctx context.Context, q *statedb.Queries, caller, deployment string, digest [32]byte, v release.Verified) (Intent, *lockedPlacement, error) {
	i, err := byDeployment(ctx, q, caller, deployment)
	if err != nil {
		return Intent{}, nil, err
	}
	if i.Phase != IntentPending || i.Digest != v.PlanDigest() || digest == [32]byte{} {
		return Intent{}, nil, ErrIntentConflict
	}
	locked, err := loadSelection(ctx, q, i)
	if err != nil {
		return Intent{}, nil, err
	}
	if locked == nil || locked.digest != digest || locked.pin != v.Pin() {
		return Intent{}, nil, ErrIntentConflict
	}
	if selected, err := selectionDigest(v, deployment, locked.members); err != nil || selected != digest {
		return Intent{}, nil, ErrIntentConflict
	}
	return i, locked, nil
}

func pendingPlacement(ctx context.Context, q *statedb.Queries, caller, deployment string, digest [32]byte, v release.Verified, requireHead bool) (*lockedPlacement, error) {
	i, locked, err := requestedSelection(ctx, q, caller, deployment, digest, v)
	if err != nil {
		return nil, err
	}
	// A prepared schedule can still need fresh proofs after a restart. A
	// signed launch or an activation pin independently ends initial placement.
	if _, err := q.GetLaunch(ctx, deployment); err == nil {
		return nil, ErrIntentConflict
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("read placement launch: %w", err)
	}
	head, err := selectionHead(ctx, q, v)
	if err != nil {
		return nil, err
	}
	current := head.Generation == int64(locked.pin.Generation)
	if current && head.Activation != nil || requireHead && !current {
		return nil, ErrIntentConflict
	}
	if !current {
		// Once any proposal was persisted, the exact head was mandatory.
		// Never silently bootstrap a lost checkpoint over an existing journal.
		count, err := q.CountRequesterLeases(ctx, deployment)
		if err != nil {
			return nil, fmt.Errorf("count placement proposals: %w", err)
		}
		if count != 0 || len(i.Leases) != 0 {
			return nil, ErrIntentConflict
		}
	}
	clock, err := q.SelectionClock(ctx)
	if err != nil {
		return nil, fmt.Errorf("read placement clock: %w", err)
	}
	now := time.Now()
	if clock <= 0 || now.UnixMilli() < clock {
		return nil, ErrLeaseClock
	}
	if err := v.Valid(locked.pin, now); err != nil {
		return nil, err
	}
	if err := checkSelectionWindow(i, locked.approval, locked.pin, locked.members, now); err != nil {
		return nil, err
	}
	if requireHead {
		if err := advanceSelectionClock(ctx, q, now); err != nil {
			return nil, err
		}
	}
	return locked, ctx.Err()
}

// Preserve the legacy result for unpaired journals. On a paired requester
// distinguish an available slot from a foreign caller, a cancelled selection,
// an inconsistent link or a lost record for an existing local reservation.
func missingProposal(ctx context.Context, q *statedb.Queries, i Intent, k LeaseIntent) error {
	members, err := readSelection(ctx, q, i, true)
	if err != nil {
		return err
	}
	if members == nil {
		return ErrIntentMissing
	}
	if err := mutablePlacement(ctx, q, i.ID); err != nil {
		return err
	}
	for _, m := range members {
		if m.Slot.ID != k.LeaseID || m.Endpoint != k.Endpoint {
			continue
		}
		head, err := q.GetReleaseHead(ctx, statedb.GetReleaseHeadParams{Network: m.Slot.Network, Agent: m.Slot.Agent[:]})
		if err != nil {
			return fmt.Errorf("read proposal release head: %w", err)
		}
		if head.Activation != nil {
			return ErrIntentConflict
		}
		used, err := q.LeaseIDUsed(ctx, k.LeaseID)
		if err != nil {
			return fmt.Errorf("check unused placement slot: %w", err)
		}
		if used != 0 {
			return ErrState
		}
		return ErrProposalMissing
	}
	return ErrIntentConflict
}
