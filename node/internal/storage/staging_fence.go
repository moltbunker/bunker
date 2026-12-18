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

var ErrStagingSlot = errors.New("staging slot unavailable")

// OpenStaging runs under the same exclusive lock as OpenExisting. Check
// the approved slot after any required migration but before the lifecycle
// transition. A stale launch request must neither dirty a clean provider
// nor clear a previous interrupted boot.
func OpenStaging(ctx context.Context, dir string, v release.Verified, history release.History, slot peer.LeaseSlot) (*Store, error) {
	return openProviderStaging(ctx, dir, v, history, slot, false)
}

// OpenStandbyStaging is the explicit reservation-only startup path for a
// remote replacement in slot one. It confers no probe or serving authority.
func OpenStandbyStaging(ctx context.Context, dir string, v release.Verified, history release.History, slot peer.LeaseSlot) (*Store, error) {
	return openProviderStaging(ctx, dir, v, history, slot, true)
}

func openProviderStaging(ctx context.Context, dir string, v release.Verified, history release.History, slot peer.LeaseSlot, standby bool) (*Store, error) {
	return openChecked(ctx, dir, func(db *sql.DB) error {
		chain, err := stagingChain(v, history)
		if err != nil {
			return err
		}
		if _, err := stagingGeneration(ctx, statedb.New(db), chain); err != nil {
			return err
		}
		if !standby {
			return checkStagingSlot(ctx, db, v, slot)
		}
		if slot.Slot != 1 || slot.StartsMS <= v.Issued()*1000 {
			return ErrLeaseConflict
		}
		return checkRemoteReservation(ctx, db, v, slot)
	})
}

// OpenRequester rejects a retired or cancelled selection before the boot
// transition. This is a prerequisite common to both preparation and signed
// recovery. Neither serving nor peer access is granted by this check.
func OpenRequester(ctx context.Context, dir, deployment string, digest [32]byte, v release.Verified) (*Store, error) {
	return openRequester(ctx, dir, deployment, digest, v, 3)
}

// OpenHandoverRequester requires the four-member commitment even on a
// retry after launch. A fixed-placement invocation cannot reinterpret it.
func OpenHandoverRequester(ctx context.Context, dir, deployment string, digest [32]byte, v release.Verified) (*Store, error) {
	return openRequester(ctx, dir, deployment, digest, v, 4)
}

// OpenCommittedRequester checks a hybrid resume under the profile lock
// before boot. Zero skew selects fixed placement. A positive bound selects
// handover. Neither an unsigned proposal nor another approval over the same
// schedule may replace the exact local decision. Recheck before serving.
func OpenCommittedRequester(ctx context.Context, dir, deployment string, selection [32]byte, v release.Verified, skew time.Duration, activationDigest [32]byte, signedApproval []byte) (*Store, error) {
	return openRequesterChecked(ctx, dir, func(q *statedb.Queries) error {
		if skew < 0 || activationDigest == [32]byte{} || len(signedApproval) == 0 {
			return ErrIntentConflict
		}
		decision, err := readCommitted(ctx, q, deployment, selection, v, skew > 0, skew)
		if err != nil {
			return err
		}
		if decision.activation != activationDigest || !bytes.Equal(decision.approval, signedApproval) {
			return ErrIntentConflict
		}
		return ctx.Err()
	})
}

func openRequesterChecked(ctx context.Context, dir string, check func(*statedb.Queries) error) (*Store, error) {
	return openChecked(ctx, dir, func(db *sql.DB) error {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("begin requester check: %w", err)
		}
		defer tx.Rollback()
		return check(statedb.New(tx))
	})
}

func openRequester(ctx context.Context, dir, deployment string, digest [32]byte, v release.Verified, count int) (*Store, error) {
	return openRequesterChecked(ctx, dir, func(q *statedb.Queries) error {
		pins, err := readControlPins(ctx, q)
		if err != nil || !pins.valid() {
			return ErrIntentConflict
		}
		caller := fmt.Sprintf("cli-%x", pins.CLI)
		var locked *lockedPlacement
		_, err = q.GetLaunch(ctx, deployment)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			locked, err = pendingPlacement(ctx, q, caller, deployment, digest, v, false)
		case err != nil:
			return fmt.Errorf("read requester launch: %w", err)
		default:
			_, locked, err = requestedSelection(ctx, q, caller, deployment, digest, v)
			if err == nil {
				_, err = selectionHead(ctx, q, v)
			}
		}
		if err != nil {
			return err
		}
		if locked == nil || len(locked.members) != count {
			return ErrIntentConflict
		}
		return ctx.Err()
	})
}

func openChecked(ctx context.Context, dir string, check func(*sql.DB) error) (*Store, error) {
	if err := requireExistingDB(ctx, dir); err != nil {
		return nil, err
	}
	db, err := connectForBoot(ctx, dir, schema)
	if err != nil {
		return nil, err
	}
	if err := check(db); err != nil {
		return nil, errors.Join(ErrStagingSlot, err, db.Close())
	}
	return beginStore(ctx, dir, db)
}

// checkStagingSlot rejects a remote provider configuration that cannot
// recover or accept its sole approved slot. This read-only startup check
// runs under the profile lock before opening the listener. AuthorizeStaging
// and HoldLease still make the release and reservation decisions.
func checkStagingSlot(ctx context.Context, db *sql.DB, v release.Verified, slot peer.LeaseSlot) error {
	if slot.Slot != 2 && slot.Slot != 3 {
		return ErrLeaseConflict
	}
	return checkRemoteReservation(ctx, db, v, slot)
}

func checkRemoteReservation(ctx context.Context, db *sql.DB, v release.Verified, slot peer.LeaseSlot) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if db == nil {
		return ErrState
	}
	p := v.Pin()
	if !validReleasePin(p) || p.Network != "research" || !v.CanStart() || !slot.Valid() ||
		slot.Network != p.Network || slot.Agent != p.Agent || slot.Generation != p.Generation || slot.Release != p.Digest ||
		slot.Provider == slot.Requester || slot.Provider == p.Owner || slot.Requester == p.Owner ||
		slot.Limits != v.Limits() || slot.StorageBytes < uint64(v.Size()) ||
		slot.StartsMS < v.Issued()*1000 || slot.EndsMS > v.Expires()*1000 {
		return ErrLeaseConflict
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin staging slot check: %w", err)
	}
	defer tx.Rollback()
	q := statedb.New(tx)
	now := time.Now()
	if now.UnixMilli() >= slot.EndsMS || v.Valid(p, now) != nil {
		return ErrLeaseConflict
	}
	local, err := q.GetPeerPin(ctx)
	if err != nil {
		return fmt.Errorf("read staging provider: %w", err)
	}
	if !bytes.Equal(local, slot.Provider[:]) {
		return ErrLeaseConflict
	}
	if _, err := q.SelectionForHold(ctx, slot.ID); err == nil {
		return ErrLeaseConflict
	} else if !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("read selected lease ID: %w", err)
	}

	// A terminal lease ID cannot be reassigned, even to another agent.
	// Only the exact live reservation can account for one slot conflict.
	prior, err := q.GetProviderLease(ctx, slot.ID)
	var expected int64
	switch {
	case err == nil:
		if prior.Phase != "held" || prior.EndsMs <= now.UnixMilli() ||
			slot.Slot == 1 && prior.AcceptedMs >= slot.StartsMS {
			return ErrLeaseConflict
		}
		expected = 1
	case errors.Is(err, sql.ErrNoRows):
		if slot.Slot == 1 && now.UnixMilli() >= slot.StartsMS {
			return ErrLeaseConflict
		}
		// The permanent requester/job constraint also survives withdrawal.
		var used bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM provider_lease
			WHERE network_id = ? AND requester = ? AND job_id = ?)`, slot.Network, slot.Requester[:], slot.Job).Scan(&used); err != nil {
			return fmt.Errorf("read staging job history: %w", err)
		}
		if used {
			return ErrLeaseConflict
		}
		count, err := q.LeaseHistoryCount(ctx)
		if err != nil {
			return fmt.Errorf("count staging history: %w", err)
		}
		if count >= maxLeaseHistory {
			return ErrLeaseCapacity
		}
	default:
		return fmt.Errorf("read staging lease: %w", err)
	}
	// Manager startup expires elapsed holds. Ignore only their past
	// overlap here, never the equal-or-newer generation fence.
	conflicts, err := q.ConflictingProviderSlots(ctx, statedb.ConflictingProviderSlotsParams{
		NetworkID: slot.Network, Agent: slot.Agent[:], Slot: int64(slot.Slot),
		NewGeneration: int64(slot.Generation), NewStart: max(now.UnixMilli(), slot.StartsMS), NewEnd: slot.EndsMS,
	})
	if err != nil {
		return fmt.Errorf("check staging slot history: %w", err)
	}
	if conflicts != expected {
		return ErrLeaseConflict
	}
	// Validate the complete signed proposal, receipt and indexed debit.
	return checkStagingHolds(ctx, q, v, now, expected == 1, &slot)
}
