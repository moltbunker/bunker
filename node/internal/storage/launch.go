//go:build darwin || linux

package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/storage/statedb"
)

// Read a single requester snapshot. Only the authenticated author of this
// deployment and the original local requester can rely on its receipts.
func placementLeases(ctx context.Context, q *statedb.Queries, i Intent, members []routing.Member, issuedMS int64) ([4]routing.LeaseEvidence, error) {
	var leases [4]routing.LeaseEvidence
	if i.Phase != IntentPending || (len(members) != 3 && len(members) != 4) || len(i.Leases) != len(members) {
		return leases, ErrIntentConflict
	}
	n, err := q.CountRequesterLeases(ctx, i.ID)
	if err != nil {
		return leases, fmt.Errorf("read placement size: %w", err)
	}
	key, err := q.GetPeerPin(ctx)
	if err != nil {
		return leases, fmt.Errorf("read local requester: %w", err)
	}
	if n != int64(len(members)) {
		return leases, ErrIntentConflict
	}
	selection, err := readSelection(ctx, q, i, false)
	if err != nil {
		return leases, err
	}
	if len(members) == 4 && selection == nil {
		return leases, ErrIntentConflict
	}
	now := time.Now()
	for j, m := range members {
		if selection != nil && (len(selection) != len(members) || selection[j].Slot != m.Slot || selection[j].Endpoint != m.Endpoint) {
			return leases, ErrIntentConflict
		}
		slot := m.Slot
		if !bytes.Equal(key, slot.Requester[:]) || slot.Deployment != i.ID || !slices.Contains(i.Leases, slot.ID) {
			return leases, ErrIntentConflict
		}
		row, err := q.GetRequesterLease(ctx, statedb.GetRequesterLeaseParams{DeploymentID: i.ID, LeaseID: slot.ID})
		if err != nil {
			return leases, fmt.Errorf("read requester receipt: %w", err)
		}
		at := now
		// In the committed handover journal A's receipt is historical
		// evidence after H. Current use still requires a live local hold.
		if len(members) == 4 && j == 0 && now.UnixMilli() >= slot.EndsMS {
			if _, err := q.GetLaunch(ctx, i.ID); err != nil {
				return leases, ErrIntentConflict
			}
			at = time.UnixMilli(issuedMS)
		}
		ack, err := peer.VerifyLease(slot, row.Proposal, row.Receipt, at)
		if err != nil || ack.AcceptedMS > issuedMS || sha256.Sum256(row.Receipt) != m.Receipt {
			return leases, ErrIntentConflict
		}
		leases[j] = routing.LeaseEvidence{Proposal: row.Proposal, Receipt: row.Receipt}
	}
	return leases, nil
}

// ReviewLaunch prepares public evidence. No owner credentials or signing
// operations belong in the requester process.
func (s *Store) ReviewLaunch(ctx context.Context, caller string, v release.Verified, approval []byte, plan routing.Schedule, claims [3]routing.Claims) (routing.LaunchReview, error) {
	if len(plan.Members) != 3 {
		return routing.LaunchReview{}, ErrIntentInvalid
	}
	leases, err := s.reviewReceipts(ctx, caller, v, plan)
	if err != nil {
		return routing.LaunchReview{}, err
	}
	return routing.ReviewLaunch(ctx, v, approval, plan, [3]routing.LeaseEvidence(leases[:3]), claims)
}

// ReviewHandover requires the paired CLI's complete four-member selection.
// D's receipt reserves later capacity and never supplies a launch claim.
func (s *Store) ReviewHandover(ctx context.Context, caller string, v release.Verified, approval []byte, plan routing.Schedule, claims [3]routing.Claims) (routing.HandoverReview, error) {
	if len(plan.Members) != 4 {
		return routing.HandoverReview{}, ErrIntentInvalid
	}
	leases, err := s.reviewReceipts(ctx, caller, v, plan)
	if err != nil {
		return routing.HandoverReview{}, err
	}
	return routing.ReviewHandover(ctx, v, approval, plan, leases, claims)
}

func (s *Store) reviewReceipts(ctx context.Context, caller string, v release.Verified, plan routing.Schedule) ([4]routing.LeaseEvidence, error) {
	if s == nil || s.db == nil {
		return [4]routing.LeaseEvidence{}, ErrIntentInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var leases [4]routing.LeaseEvidence
	_, err := s.intentTx(ctx, func(q *statedb.Queries) (Intent, error) {
		i, err := byDeployment(ctx, q, caller, plan.Deployment)
		if err != nil {
			return Intent{}, err
		}
		if i.Digest != v.PlanDigest() {
			return Intent{}, ErrIntentConflict
		}
		if err = matchRelease(ctx, q, v.Pin(), false, nil); err != nil {
			return Intent{}, err
		}
		leases, err = placementLeases(ctx, q, i, plan.Members, plan.IssuedMS)
		if err == nil {
			err = checkHybridHold(ctx, q, plan.Members[0], leases[0])
		}
		return i, err
	})
	return leases, err
}

// CommitLaunch is a trusted local action after independent owner review.
// Persist the exact signed schedule and its pin in one transaction. No
// provider inherits this decision or grants a worker permission to serve.
func (s *Store) CommitLaunch(ctx context.Context, caller string, r routing.LaunchReview, expected [32]byte, signed []byte) error {
	if s == nil || s.db == nil || len(signed) > routing.MaxEnvelope {
		return ErrIntentInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	signed = bytes.Clone(signed)
	grant, err := r.Approval(ctx, expected, signed)
	if err != nil {
		return err
	}
	return s.commitReviewed(ctx, caller, r, expected, signed, grant, 0)
}

// CommitHandover binds the complete v2 decision to the requester's head.
// Recheck the proof deadline with the local clock bound before committing.
func (s *Store) CommitHandover(ctx context.Context, caller string, r routing.HandoverReview, expected [32]byte, signed []byte, skew time.Duration) error {
	if s == nil || s.db == nil || len(signed) > routing.MaxEnvelope {
		return ErrIntentInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	signed = bytes.Clone(signed)
	grant, err := r.Approval(ctx, expected, signed, skew)
	if err != nil {
		return err
	}
	return s.commitReviewed(ctx, caller, r, expected, signed, grant, skew)
}

func (s *Store) commitReviewed(ctx context.Context, caller string, r launchEvidence, expected [32]byte, signed []byte, grant routing.Grant, skew time.Duration) error {
	members := grant.Members()
	_, raw, err := r.Proposal()
	if err != nil {
		return err
	}
	p := grant.Release()
	if !validReleasePin(p) || expected == p.Digest {
		return release.ErrInvalid
	}
	_, err = s.intentTx(ctx, func(q *statedb.Queries) (Intent, error) {
		i, err := byDeployment(ctx, q, caller, members[0].Slot.Deployment)
		if err != nil {
			return Intent{}, err
		}
		if i.Digest != r.PlanDigest() {
			return Intent{}, ErrIntentConflict
		}
		if err = matchPrepared(ctx, q, i.ID, expected, raw); err != nil {
			return Intent{}, err
		}
		if err = checkLaunchWindow(ctx, q, i, grant.IssuedMS(), r.ValidUntilMS()); err != nil {
			return Intent{}, err
		}
		leases, err := placementLeases(ctx, q, i, members, grant.IssuedMS())
		if err != nil {
			return Intent{}, err
		}
		if err = checkHybridHold(ctx, q, members[0], leases[0]); err != nil {
			return Intent{}, err
		}
		if err = pinReleaseActivation(ctx, q, p, expected); err != nil {
			return Intent{}, fmt.Errorf("pin launch: %w", err)
		}
		if err = matchRelease(ctx, q, p, false, &expected); err != nil {
			return Intent{}, err
		}
		if err = q.RecordLaunch(ctx, statedb.RecordLaunchParams{DeploymentID: i.ID, Envelope: signed}); err != nil {
			return Intent{}, fmt.Errorf("record launch: %w", err)
		}
		prior, err := q.GetLaunch(ctx, i.ID)
		if err != nil {
			return Intent{}, fmt.Errorf("check launch: %w", err)
		}
		if !bytes.Equal(prior, signed) || !r.Fresh(time.Now().Add(skew)) {
			return Intent{}, ErrIntentConflict
		}
		return i, nil
	})
	return err
}

// RecoverLaunch rechecks the author's current journal, exact live release
// and pinned activation. Challenges are deliberately never reused on restart.
func (s *Store) RecoverLaunch(ctx context.Context, caller, deployment string, v release.Verified, expected [32]byte) ([]byte, error) {
	return s.recoverLaunch(ctx, caller, deployment, v, expected, false, 0)
}

// RecoverHandover authenticates the historical decision even after A's
// interval ends. This grants no authority to reopen the hybrid slot.
func (s *Store) RecoverHandover(ctx context.Context, caller, deployment string, v release.Verified, expected [32]byte, skew time.Duration) ([]byte, error) {
	return s.recoverLaunch(ctx, caller, deployment, v, expected, true, skew)
}

func (s *Store) recoverLaunch(ctx context.Context, caller, deployment string, v release.Verified, expected [32]byte, handover bool, skew time.Duration) ([]byte, error) {
	if s == nil || s.db == nil || expected == [32]byte{} {
		return nil, ErrIntentInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var raw []byte
	_, err := s.intentTx(ctx, func(q *statedb.Queries) (Intent, error) {
		i, err := byDeployment(ctx, q, caller, deployment)
		if err != nil {
			return Intent{}, err
		}
		if i.Phase != IntentPending || i.Digest != v.PlanDigest() {
			return Intent{}, ErrIntentConflict
		}
		var grant routing.Grant
		raw, grant, err = readPinnedLaunch(ctx, q, i.ID, v, expected, handover, skew)
		if err != nil {
			return Intent{}, err
		}
		locked, err := loadSelection(ctx, q, i)
		if err != nil {
			return Intent{}, err
		}
		if locked != nil {
			if err := checkCommittedSelection(ctx, q, i, locked, grant); err != nil {
				return Intent{}, err
			}
		}
		_, err = placementLeases(ctx, q, i, grant.Members(), grant.IssuedMS())
		return i, err
	})
	if err != nil {
		return nil, err
	}
	return raw, nil
}

func readPinnedLaunch(ctx context.Context, q *statedb.Queries, deployment string, v release.Verified, expected [32]byte, handover bool, skew time.Duration) ([]byte, routing.Grant, error) {
	if err := matchRelease(ctx, q, v.Pin(), false, &expected); err != nil {
		return nil, routing.Grant{}, err
	}
	raw, err := q.GetLaunch(ctx, deployment)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, routing.Grant{}, ErrIntentMissing
	}
	if err != nil {
		return nil, routing.Grant{}, fmt.Errorf("read activation: %w", err)
	}
	var grant routing.Grant
	if handover {
		grant, err = routing.RecoverWithSkew(ctx, v, expected, raw, time.Now(), skew)
		if err == nil && len(grant.Members()) != 4 {
			return nil, routing.Grant{}, ErrIntentConflict
		}
	} else {
		grant, err = routing.Recover(ctx, v, expected, raw, time.Now())
	}
	if err != nil {
		return nil, routing.Grant{}, err
	}
	return raw, grant, nil
}
