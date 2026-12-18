//go:build darwin || linux

package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"bunker.local/node/internal/release"
	"bunker.local/node/internal/storage/statedb"
)

// releasePrefetch runs under the stopped provider's profile lock. A missing
// local activation does not rule out an approval elsewhere. Require an
// unissued proof record even for an exact retry after a lost response.
func releasePrefetch(ctx context.Context, db *sql.DB, v release.Verified, pin PrefetchPin, now func() time.Time) (bool, error) {
	return decidePrefetch(ctx, db, v, pin, nil, now)
}

func decidePrefetch(ctx context.Context, db *sql.DB, v release.Verified, pin PrefetchPin, retirement *retirementRecord, now func() time.Time) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if db == nil || now == nil {
		return false, ErrState
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if pin.Receipt == [32]byte{} {
		return false, ErrLeaseConflict
	}
	at := now()
	if err := prefetchScope(v, pin, retirement, at); err != nil {
		return false, err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("begin prefetch release: %w", err)
	}
	defer tx.Rollback()
	q := statedb.New(tx)
	held, released, err := readPrefetch(ctx, q, v, pin, retirement, at)
	if err != nil {
		return false, err
	}
	if sha256.Sum256(held.Receipt) != pin.Receipt {
		return false, ErrLeaseConflict
	}
	if !released {
		if retirement != nil {
			if err := retirement.commit(ctx, q, v.Pin(), held); err != nil {
				return false, err
			}
		}
		n, err := q.ReleaseProviderLease(ctx, statedb.ReleaseProviderLeaseParams{LeaseID: held.ID, Receipt: held.Receipt})
		if err != nil {
			return false, fmt.Errorf("release prefetch reservation: %w", err)
		}
		if n != 1 {
			return false, ErrLeaseConflict
		}
		saved, terminal, err := prefetchRecord(ctx, q, held.ID)
		if err != nil {
			return false, err
		}
		if !terminal || !held.Equal(saved) {
			return false, ErrState
		}
	}
	if retirement != nil {
		saved, terminal, err := readPrefetch(ctx, q, v, pin, retirement, at)
		if err != nil {
			return false, err
		}
		if !terminal || !held.Equal(saved) {
			return false, ErrState
		}
	}
	end := now()
	if err := prefetchWindow(ctx, v, held.EndsMS, at, end); err != nil {
		return false, err
	}
	if err := advanceSelectionClock(ctx, q, end); err != nil {
		return false, err
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, errors.Join(ErrLeaseCommit, err)
	}
	return released, nil
}

func prefetchScope(v release.Verified, pin PrefetchPin, retirement *retirementRecord, at time.Time) error {
	p := v.Pin()
	if !validReleasePin(p) || p.Network != "research" || !v.CanStart() || v.Valid(p, at) != nil {
		return release.ErrInvalid
	}
	if retirement != nil && release.VerifyRetirement(p, retirement.envelope) != nil {
		return release.ErrInvalid
	}
	// Either the local owner or a remote standby can occupy slot one.
	// Neither ever qualifies for ordinary withdrawal.
	first := retirement != nil && pin.Slot == 1
	remote := (pin.Slot == 2 || pin.Slot == 3) && pin.Provider != pin.Requester
	if (!first && !remote) ||
		pin.Provider == p.Owner || pin.Requester == p.Owner ||
		!intentToken.MatchString(pin.Lease) || !deploymentName.MatchString(pin.Deployment) {
		return ErrLeaseConflict
	}
	return nil
}

// Validate the full signed reservation against the reader's transaction.
// Only the write path compares the additional operator-supplied receipt digest.
func readPrefetch(ctx context.Context, q *statedb.Queries, v release.Verified, pin PrefetchPin, retirement *retirementRecord, at time.Time) (LeaseRecord, bool, error) {
	p := v.Pin()
	local, err := q.GetPeerPin(ctx)
	if err != nil {
		return LeaseRecord{}, false, fmt.Errorf("read prefetch provider: %w", err)
	}
	if !bytes.Equal(local, pin.Provider[:]) {
		return LeaseRecord{}, false, ErrLeaseConflict
	}
	head, err := q.GetReleaseHead(ctx, statedb.GetReleaseHeadParams{Network: p.Network, Agent: p.Agent[:]})
	if err != nil {
		return LeaseRecord{}, false, fmt.Errorf("read prefetch checkpoint: %w", err)
	}
	if head.Network != p.Network || !bytes.Equal(head.Agent, p.Agent[:]) || !bytes.Equal(head.Owner, p.Owner[:]) ||
		head.Generation != int64(p.Generation) || !bytes.Equal(head.Digest, p.Digest[:]) ||
		head.Activation != nil || (head.Revoked != 0 && (retirement == nil || head.Revoked != 1)) {
		return LeaseRecord{}, false, release.ErrInvalid
	}

	held, released, err := prefetchRecord(ctx, q, pin.Lease)
	if err != nil {
		return LeaseRecord{}, false, err
	}
	// Read before advancing. An UPDATE alone would hide a reset clock.
	clock, err := q.SelectionClock(ctx)
	if err != nil {
		return LeaseRecord{}, false, fmt.Errorf("read prefetch clock: %w", err)
	}
	if clock < held.AcceptedMS || at.UnixMilli() < clock {
		return LeaseRecord{}, false, ErrLeaseClock
	}
	if held.ID != pin.Lease || held.Deployment != pin.Deployment || held.Slot != pin.Slot ||
		held.Provider != pin.Provider || held.Requester != pin.Requester ||
		at.UnixMilli() >= held.EndsMS || v.Valid(p, time.UnixMilli(held.AcceptedMS)) != nil ||
		!matchesStagingLease(held, v, at, nil) {
		return LeaseRecord{}, false, ErrLeaseConflict
	}
	if retirement != nil {
		if err := retirement.check(ctx, q, v, held, at, released, head.Revoked == 1); err != nil {
			return LeaseRecord{}, false, err
		}
		return held, released, nil
	}
	if _, err := q.GetProviderRetirement(ctx, held.ID); !errors.Is(err, sql.ErrNoRows) {
		return LeaseRecord{}, false, ErrState
	}
	unissued, err := proofUnissued(ctx, q, held)
	if err != nil {
		return LeaseRecord{}, false, err
	}
	if !unissued {
		return LeaseRecord{}, false, ErrLeaseConflict
	}
	return held, released, nil
}

func prefetchWindow(ctx context.Context, v release.Verified, expires int64, at, end time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if end.UnixMilli() < at.UnixMilli() {
		return ErrLeaseClock
	}
	if end.UnixMilli() >= expires || v.Valid(v.Pin(), end) != nil {
		return ErrLeaseConflict
	}
	return nil
}

func prefetchRecord(ctx context.Context, q *statedb.Queries, id string) (LeaseRecord, bool, error) {
	row, err := q.GetProviderLease(ctx, id)
	if err != nil {
		return LeaseRecord{}, false, fmt.Errorf("read prefetch reservation: %w", err)
	}
	released := row.Phase == "released"
	if released {
		// Decode the terminal row's immutable fields with the same checks as a
		// live reservation. Only this local copy changes.
		row.Phase = "held"
	}
	held, err := leaseRecord(row)
	return held, released, err
}
