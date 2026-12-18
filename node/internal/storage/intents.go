package storage

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"

	"bunker.local/node/internal/storage/statedb"
)

var (
	callerName     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$`)
	intentToken    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)
	deploymentName = regexp.MustCompile(`^dep-[0-9a-f]{32}$`)
	approvalName   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// The store uses BEGIN IMMEDIATE. Even a read must see the intent and its
// ordered lease links at the same revision. Never expose an uncommitted ID.
func (s *Store) intentTx(ctx context.Context, apply func(*statedb.Queries) (Intent, error)) (Intent, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Intent{}, fmt.Errorf("open intent transaction: %w", err)
	}
	defer tx.Rollback()
	out, err := apply(statedb.New(tx))
	if err != nil {
		return Intent{}, err
	}
	if err := ctx.Err(); err != nil {
		return Intent{}, err
	}
	if err := tx.Commit(); err != nil {
		return Intent{}, fmt.Errorf("commit intent: %w", err)
	}
	return out, nil
}

func readIntent(ctx context.Context, q *statedb.Queries, row statedb.DeploymentIntent, err error) (Intent, error) {
	if errors.Is(err, sql.ErrNoRows) {
		return Intent{}, ErrIntentMissing
	}
	if err != nil {
		return Intent{}, fmt.Errorf("read intent: %w", err)
	}
	if !deploymentName.MatchString(row.DeploymentID) || !callerName.MatchString(row.Caller) ||
		!intentToken.MatchString(row.RequestID) || !approvalName.MatchString(row.ApprovalID) ||
		len(row.PlanDigest) != 32 || [32]byte(row.PlanDigest) == [32]byte{} {
		return Intent{}, ErrState
	}
	links, err := q.IntentLeases(ctx, statedb.IntentLeasesParams{Caller: row.Caller, DeploymentID: row.DeploymentID})
	if err != nil {
		return Intent{}, fmt.Errorf("read linked leases: %w", err)
	}
	// Revision 1 is creation. Each distinct link and the single terminal
	// transition add exactly one. A missing link must halt reconciliation.
	expected := int64(1 + len(links))
	switch row.Phase {
	case IntentPending:
	case IntentCancelled:
		expected++
	default:
		return Intent{}, ErrState
	}
	if len(links) > maxIntentLeases || row.Revision != expected {
		return Intent{}, ErrState
	}
	out := Intent{caller: row.Caller, approvalID: row.ApprovalID, ID: row.DeploymentID,
		Digest: [32]byte(row.PlanDigest), Revision: uint64(row.Revision), Phase: row.Phase, Leases: make([]string, len(links))}
	for i, link := range links {
		if link.Ordinal != int64(i+1) || !intentToken.MatchString(link.LeaseID) {
			return Intent{}, ErrState
		}
		out.Leases[i] = link.LeaseID
	}
	return out, nil
}

func byRequest(ctx context.Context, q *statedb.Queries, caller, requestID string, digest [32]byte) (Intent, error) {
	if !callerName.MatchString(caller) || !intentToken.MatchString(requestID) || digest == [32]byte{} {
		return Intent{}, ErrIntentInvalid
	}
	row, err := q.IntentByRequest(ctx, statedb.IntentByRequestParams{Caller: caller, RequestID: requestID})
	out, err := readIntent(ctx, q, row, err)
	if err == nil && out.Digest != digest {
		return Intent{}, ErrIntentConflict
	}
	return out, err
}

func byDeployment(ctx context.Context, q *statedb.Queries, caller, deploymentID string) (Intent, error) {
	if !callerName.MatchString(caller) || !intentToken.MatchString(deploymentID) {
		return Intent{}, ErrIntentInvalid
	}
	row, err := q.IntentByID(ctx, statedb.IntentByIDParams{Caller: caller, DeploymentID: deploymentID})
	return readIntent(ctx, q, row, err)
}

// LookupIntent checks for a retry without creating work or consuming authority.
func (s *Store) LookupIntent(ctx context.Context, caller, requestID string, digest [32]byte) (Intent, error) {
	return s.intentTx(ctx, func(q *statedb.Queries) (Intent, error) {
		return byRequest(ctx, q, caller, requestID, digest)
	})
}

// BeginIntent persists an already-authorized proposal. The authority supplies
// the lowercase SHA-256 of the entire verified approval envelope. Its single
// use within this profile is atomic with intent creation. A retry preserves the
// original reference even when the caller presents a later approval.
func (s *Store) BeginIntent(ctx context.Context, caller, requestID string, digest [32]byte, approvalID string) (Intent, error) {
	if !approvalName.MatchString(approvalID) {
		return Intent{}, ErrIntentInvalid
	}
	return s.intentTx(ctx, func(q *statedb.Queries) (Intent, error) {
		out, err := byRequest(ctx, q, caller, requestID, digest)
		if !errors.Is(err, ErrIntentMissing) {
			return out, err
		}
		var random [16]byte
		rand.Read(random[:])
		id := "dep-" + hex.EncodeToString(random[:])
		count, err := q.InsertDeployment(ctx, statedb.InsertDeploymentParams{
			Caller: caller, RequestID: requestID, DeploymentID: id, PlanDigest: digest[:], ApprovalID: approvalID,
		})
		if err != nil {
			return Intent{}, fmt.Errorf("record deployment: %w", err)
		}
		if count != 1 {
			return Intent{}, ErrIntentConflict
		}
		return byRequest(ctx, q, caller, requestID, digest)
	})
}

func (s *Store) InspectIntent(ctx context.Context, caller, deploymentID string) (Intent, error) {
	return s.intentTx(ctx, func(q *statedb.Queries) (Intent, error) {
		return byDeployment(ctx, q, caller, deploymentID)
	})
}

func (s *Store) CancelIntent(ctx context.Context, caller, deploymentID string) (Intent, error) {
	return s.intentTx(ctx, func(q *statedb.Queries) (Intent, error) {
		out, err := byDeployment(ctx, q, caller, deploymentID)
		if err != nil {
			return Intent{}, err
		}
		out, err = cancelIntentRow(ctx, q, out)
		if err != nil {
			return Intent{}, err
		}
		// An older daemon may have marked this intent cancelled without
		// releasing its local debit. Reconcile it on an exact retry too.
		return out, cancelSelectedHold(ctx, q, out)
	})
}

func cancelIntentRow(ctx context.Context, q *statedb.Queries, out Intent) (Intent, error) {
	caller, deploymentID := out.caller, out.ID
	if out.Phase != IntentCancelled {
		count, err := q.CancelDeployment(ctx, statedb.CancelDeploymentParams{
			Caller: caller, DeploymentID: deploymentID, Revision: int64(out.Revision),
		})
		if err != nil {
			return Intent{}, fmt.Errorf("cancel deployment: %w", err)
		}
		if count != 1 {
			return Intent{}, ErrIntentConflict
		}
		cancelled, err := byDeployment(ctx, q, caller, deploymentID)
		if err != nil {
			return Intent{}, err
		}
		if cancelled.Phase != IntentCancelled || cancelled.Revision != out.Revision+1 {
			return Intent{}, ErrState
		}
		out = cancelled
	}
	return out, nil
}

// Freeze membership once the requester has committed an activation. A
// repeated read of an existing lease is still available for reconciliation.
func mutablePlacement(ctx context.Context, q *statedb.Queries, deployment string) error {
	recorded, err := q.LaunchRecorded(ctx, deployment)
	if err != nil {
		return fmt.Errorf("check deployment activation: %w", err)
	}
	if recorded != 0 {
		return ErrIntentConflict
	}
	return nil
}

// LinkLease records a verified lease ID for reconciliation. The reservation
// protocol and all external effects are outside this transaction.
func (s *Store) LinkLease(ctx context.Context, caller, deploymentID, leaseID string) (Intent, error) {
	if !intentToken.MatchString(leaseID) {
		return Intent{}, ErrIntentInvalid
	}
	return s.intentTx(ctx, func(q *statedb.Queries) (Intent, error) {
		out, err := byDeployment(ctx, q, caller, deploymentID)
		if err != nil || slices.Contains(out.Leases, leaseID) {
			return out, err
		}
		if out.Phase != IntentPending || len(out.Leases) >= maxIntentLeases {
			return Intent{}, ErrIntentConflict
		}
		// Enrolled profiles link only through ConfirmLease, with both signatures.
		pins, err := readControlPins(ctx, q)
		if err != nil {
			return Intent{}, err
		}
		if pins != (ControlPins{}) {
			return Intent{}, ErrIntentConflict
		}
		if err := mutablePlacement(ctx, q, deploymentID); err != nil {
			return Intent{}, err
		}
		count, err := q.InsertLease(ctx, statedb.InsertLeaseParams{
			DeploymentID: deploymentID, LeaseID: leaseID, Ordinal: int64(len(out.Leases) + 1),
		})
		if err != nil {
			return Intent{}, fmt.Errorf("link deployment lease: %w", err)
		}
		if count != 1 {
			return Intent{}, ErrIntentConflict
		}
		count, err = q.AdvanceLeaseRevision(ctx, statedb.AdvanceLeaseRevisionParams{
			Caller: caller, DeploymentID: deploymentID, Revision: int64(out.Revision),
		})
		if err != nil {
			return Intent{}, fmt.Errorf("record lease revision: %w", err)
		}
		if count != 1 {
			return Intent{}, ErrIntentConflict
		}
		return byDeployment(ctx, q, caller, deploymentID)
	})
}
