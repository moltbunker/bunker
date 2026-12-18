//go:build darwin || linux

package storage

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"bunker.local/node/internal/records"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/storage/statedb"
)

func matchPrepared(ctx context.Context, q *statedb.Queries, deployment string, digest [32]byte, schedule []byte) error {
	row, err := q.GetLaunchProposal(ctx, deployment)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrIntentMissing
	}
	if err != nil {
		return fmt.Errorf("read prepared launch: %w", err)
	}
	if !bytes.Equal(digest[:], row.Digest) || !bytes.Equal(row.Schedule, schedule) {
		return ErrIntentConflict
	}
	return nil
}

// The owner cannot see the requester's original plan authorization in the
// public packet. Cover the entire proof window before releasing a proposal
// and again before committing it. A committed grant has its own lifetime.
func checkLaunchWindow(ctx context.Context, q *statedb.Queries, i Intent, issuedMS, untilMS int64) error {
	locked, err := loadSelection(ctx, q, i)
	if err != nil || locked == nil {
		return err // Unpaired internal journals have no selection.
	}
	// ReviewLaunch already observed the clock after schedule issue. Check
	// its floor before any live selection check can advance it again.
	clock, err := q.SelectionClock(ctx)
	now := time.Now()
	if err != nil || clock < issuedMS || clock > now.UnixMilli() {
		return ErrLeaseClock
	}
	if _, err := q.GetLaunch(ctx, i.ID); err == nil {
		return nil // placementLeases revalidates the signed historical record.
	} else if !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("read prior launch: %w", err)
	}
	until, err := records.PlanExpiry(locked.approval, locked.pin.Owner[:], locked.pin.Network, i.Digest, now)
	if err != nil || time.UnixMilli(untilMS).After(time.Unix(until, 0)) {
		return ErrIntentConflict
	}
	return nil
}

// Both public methods accept only a concrete routing review. Keep the
// shared transaction private so no caller can supply a synthetic transcript.
type launchEvidence interface {
	Digest() [32]byte
	Packet() []byte
	Fresh(time.Time) bool
	ValidUntilMS() int64
	Proposal() (routing.Schedule, []byte, error)
	PlanDigest() [32]byte
}

// PrepareLaunch fixes the exact schedule before handing the public packet
// to the owner. This step is deliberately separate from checking the evidence.
func (s *Store) PrepareLaunch(ctx context.Context, caller string, r routing.LaunchReview, expected [32]byte) ([]byte, error) {
	return s.prepareReviewed(ctx, caller, r, expected, 0)
}

func (s *Store) PrepareHandover(ctx context.Context, caller string, r routing.HandoverReview, expected [32]byte, skew time.Duration) ([]byte, error) {
	if skew <= 0 || skew > 24*time.Hour {
		return nil, ErrIntentInvalid
	}
	return s.prepareReviewed(ctx, caller, r, expected, skew)
}

func (s *Store) prepareReviewed(ctx context.Context, caller string, r launchEvidence, expected [32]byte, skew time.Duration) ([]byte, error) {
	if s == nil || s.db == nil || r.Digest() != expected {
		return nil, ErrIntentInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	plan, raw, err := r.Proposal()
	if err != nil {
		return nil, err
	}
	if len(plan.Members) == 4 {
		// Commit cannot precede issue + skew. Its exclusive deadline is
		// the earlier of the handover and the first proof expiry, minus
		// skew. D also needs a nonempty interval after the handover.
		// A refreshed packet retains the original schedule issue time.
		margin := 2 * skew
		cut := time.UnixMilli(plan.Members[3].Slot.StartsMS)
		if !time.UnixMilli(plan.IssuedMS).Add(margin).Before(time.UnixMilli(r.ValidUntilMS())) ||
			!cut.Add(margin).Before(time.UnixMilli(plan.ExpiresMS)) {
			return nil, routing.ErrInvalid
		}
	}
	_, err = s.intentTx(ctx, func(q *statedb.Queries) (Intent, error) {
		i, err := byDeployment(ctx, q, caller, plan.Deployment)
		if err != nil {
			return Intent{}, err
		}
		if i.Digest != plan.Plan {
			return Intent{}, ErrIntentConflict
		}
		if err = matchRelease(ctx, q, plan.Release, false, nil); err != nil {
			return Intent{}, err
		}
		if err = checkLaunchWindow(ctx, q, i, plan.IssuedMS, r.ValidUntilMS()); err != nil {
			return Intent{}, err
		}
		leases, err := placementLeases(ctx, q, i, plan.Members, plan.IssuedMS)
		if err != nil {
			return Intent{}, err
		}
		if err = checkHybridHold(ctx, q, plan.Members[0], leases[0]); err != nil {
			return Intent{}, err
		}
		if err = q.SaveLaunchProposal(ctx, statedb.SaveLaunchProposalParams{DeploymentID: i.ID, Digest: expected[:], Schedule: raw}); err != nil {
			return Intent{}, fmt.Errorf("prepare launch: %w", err)
		}
		if err = matchPrepared(ctx, q, i.ID, expected, raw); err != nil {
			return Intent{}, err
		}
		if !r.Fresh(time.Now().Add(skew)) {
			return Intent{}, routing.ErrInvalid
		}
		return i, nil
	})
	if err != nil {
		return nil, err
	}
	if !r.Fresh(time.Now().Add(skew)) {
		return nil, routing.ErrInvalid
	}
	return r.Packet(), nil
}

// PreparedLaunch reads only the previously selected local proposal. No
// evidence or serving authority is revived by recovering this unsigned body.
func (s *Store) PreparedLaunch(ctx context.Context, caller, deployment string, v release.Verified) (routing.Schedule, [32]byte, error) {
	return s.preparedLaunch(ctx, caller, deployment, v, false)
}

func (s *Store) PreparedHandover(ctx context.Context, caller, deployment string, v release.Verified) (routing.Schedule, [32]byte, error) {
	return s.preparedLaunch(ctx, caller, deployment, v, true)
}

func (s *Store) preparedLaunch(ctx context.Context, caller, deployment string, v release.Verified, handover bool) (routing.Schedule, [32]byte, error) {
	if s == nil || s.db == nil {
		return routing.Schedule{}, [32]byte{}, ErrIntentInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var plan routing.Schedule
	var digest [32]byte
	_, err := s.intentTx(ctx, func(q *statedb.Queries) (Intent, error) {
		i, err := byDeployment(ctx, q, caller, deployment)
		if err != nil {
			return Intent{}, err
		}
		if i.Phase != IntentPending || i.Digest != v.PlanDigest() {
			return Intent{}, ErrIntentConflict
		}
		// A locked requester may have no release head before reservation.
		// Absence discloses no schedule and authorizes no operation.
		row, err := q.GetLaunchProposal(ctx, deployment)
		if errors.Is(err, sql.ErrNoRows) {
			return Intent{}, ErrIntentMissing
		}
		if err != nil {
			return Intent{}, fmt.Errorf("read prepared launch: %w", err)
		}
		if err = matchRelease(ctx, q, v.Pin(), false, nil); err != nil {
			return Intent{}, err
		}
		if len(row.Digest) != 32 {
			return Intent{}, ErrState
		}
		digest = [32]byte(row.Digest)
		restore := routing.RestoreProposal
		if handover {
			restore = routing.RestoreHandoverProposal
		}
		plan, err = restore(v, digest, row.Schedule, time.Now())
		if err != nil {
			return Intent{}, err
		}
		_, err = placementLeases(ctx, q, i, plan.Members, plan.IssuedMS)
		return i, err
	})
	if err != nil {
		return routing.Schedule{}, [32]byte{}, err
	}
	return plan, digest, nil
}
