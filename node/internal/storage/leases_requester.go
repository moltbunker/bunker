package storage

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"slices"

	"bunker.local/node/internal/storage/statedb"
)

// ErrProposalMissing identifies an unused, authorized slot in a locked
// deployment. A missing caller or deployment never returns this error.
var ErrProposalMissing = errors.New("placement proposal not found")

// LeaseIntent is resolved from the authenticated author context. The caller
// independently verifies both signatures before confirming a lease.
type LeaseIntent struct {
	Caller, Deployment, LeaseID string
	PlanDigest                  [32]byte
	Endpoint                    [32]byte
}

func (k LeaseIntent) pending(ctx context.Context, q *statedb.Queries) (Intent, error) {
	if !intentToken.MatchString(k.LeaseID) {
		return Intent{}, ErrIntentInvalid
	}
	i, err := byDeployment(ctx, q, k.Caller, k.Deployment)
	if err != nil {
		return Intent{}, err
	}
	if i.Phase != IntentPending || i.Digest != k.PlanDigest {
		return Intent{}, ErrIntentConflict
	}
	return i, nil
}

// StageLease records the exact proposal before a network call. A nil proposal
// retrieves a previous attempt for reconciliation after a crash.
func (s *Store) StageLease(ctx context.Context, k LeaseIntent, proposal []byte) ([]byte, []byte, error) {
	if len(proposal) > 4096 || proposal != nil && len(proposal) == 0 {
		return nil, nil, ErrIntentInvalid
	}
	var raw, receipt []byte
	_, err := s.intentTx(ctx, func(q *statedb.Queries) (Intent, error) {
		i, err := k.pending(ctx, q)
		if err != nil {
			return Intent{}, err
		}
		row, err := q.GetRequesterLease(ctx, statedb.GetRequesterLeaseParams{DeploymentID: k.Deployment, LeaseID: k.LeaseID})
		if errors.Is(err, sql.ErrNoRows) {
			if proposal == nil {
				return Intent{}, missingProposal(ctx, q, i, k)
			}
			if err := checkSelectionLease(ctx, q, i, k, proposal, nil, false); err != nil {
				return Intent{}, err
			}
			if err := mutablePlacement(ctx, q, k.Deployment); err != nil {
				return Intent{}, err
			}
			if slices.Contains(i.Leases, k.LeaseID) || len(i.Leases) >= maxIntentLeases {
				return Intent{}, ErrIntentConflict
			}
			count, err := q.CountRequesterLeases(ctx, k.Deployment)
			if err != nil {
				return Intent{}, err
			}
			if count >= maxIntentLeases {
				return Intent{}, ErrIntentConflict
			}
			n, err := q.StageRequesterLease(ctx, statedb.StageRequesterLeaseParams{DeploymentID: k.Deployment, LeaseID: k.LeaseID, Proposal: proposal})
			if err != nil {
				return Intent{}, err
			}
			if n != 1 {
				return Intent{}, ErrIntentConflict
			}
			raw = bytes.Clone(proposal)
			return i, nil
		}
		if err != nil {
			return Intent{}, err
		}
		if proposal != nil && !bytes.Equal(proposal, row.Proposal) {
			return Intent{}, ErrIntentConflict
		}
		if len(row.Proposal) == 0 || len(row.Proposal) > 4096 || len(row.Receipt) > 1024 ||
			slices.Contains(i.Leases, k.LeaseID) != (len(row.Receipt) > 0) {
			return Intent{}, ErrState
		}
		if err := checkSelectionLease(ctx, q, i, k, row.Proposal, row.Receipt, proposal == nil); err != nil {
			return Intent{}, err
		}
		raw, receipt = row.Proposal, row.Receipt
		return i, nil
	})
	if err != nil {
		return nil, nil, err
	}
	return raw, receipt, nil
}

// ConfirmLease commits the acknowledgement and the deployment's lease link
// at one intent revision. Cancellation winning this transaction blocks linking.
func (s *Store) ConfirmLease(ctx context.Context, k LeaseIntent, proposal, receipt []byte) error {
	if len(proposal) == 0 || len(proposal) > 4096 || len(receipt) == 0 || len(receipt) > 1024 {
		return ErrIntentInvalid
	}
	_, err := s.intentTx(ctx, func(q *statedb.Queries) (Intent, error) {
		i, err := k.pending(ctx, q)
		if err != nil {
			return Intent{}, err
		}
		row, err := q.GetRequesterLease(ctx, statedb.GetRequesterLeaseParams{DeploymentID: k.Deployment, LeaseID: k.LeaseID})
		if errors.Is(err, sql.ErrNoRows) {
			return Intent{}, ErrIntentMissing
		}
		if err != nil {
			return Intent{}, err
		}
		if !bytes.Equal(row.Proposal, proposal) {
			return Intent{}, ErrIntentConflict
		}
		if err := checkSelectionLease(ctx, q, i, k, proposal, receipt, false); err != nil {
			return Intent{}, err
		}
		linked := slices.Contains(i.Leases, k.LeaseID)
		if linked && bytes.Equal(receipt, row.Receipt) {
			return i, nil
		}
		if linked || len(row.Receipt) > 0 || len(i.Leases) >= maxIntentLeases {
			return Intent{}, ErrIntentConflict
		}
		if err := mutablePlacement(ctx, q, k.Deployment); err != nil {
			return Intent{}, err
		}
		n, err := q.ConfirmRequesterLease(ctx, statedb.ConfirmRequesterLeaseParams{Receipt: receipt, DeploymentID: k.Deployment, LeaseID: k.LeaseID, Proposal: proposal})
		if err != nil {
			return Intent{}, err
		}
		if n != 1 {
			return Intent{}, ErrIntentConflict
		}
		n, err = q.InsertLease(ctx, statedb.InsertLeaseParams{LeaseID: k.LeaseID, DeploymentID: k.Deployment, Ordinal: int64(len(i.Leases) + 1)})
		if err != nil {
			return Intent{}, err
		}
		if n != 1 {
			return Intent{}, ErrIntentConflict
		}
		n, err = q.AdvanceLeaseRevision(ctx, statedb.AdvanceLeaseRevisionParams{Caller: k.Caller, DeploymentID: k.Deployment, Revision: int64(i.Revision)})
		if err != nil {
			return Intent{}, err
		}
		if n != 1 {
			return Intent{}, ErrIntentConflict
		}
		return byDeployment(ctx, q, k.Caller, k.Deployment)
	})
	return err
}
