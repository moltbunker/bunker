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

// RetireStaging is an explicit operator decision, separate from ordinary
// withdrawal. The caller must exclusively lock the stopped profile. Retire
// the local head and release only the exact pinned debit in one transaction.
func RetireStaging(ctx context.Context, dir string, v release.Verified, pin PrefetchPin, certificate []byte) (bool, error) {
	if len(certificate) == 0 || len(certificate) > release.MaxRetirement {
		return false, release.ErrInvalid
	}
	return withdrawStaging(ctx, dir, v, pin, &retirementRecord{bytes.Clone(certificate)})
}

// InspectRetirement lets the stopped operator recover a lost receipt hash
// after a claim was signed. It has the same scope as RetireStaging and
// requires the same owner decision, but it never changes the reservation.
func InspectRetirement(ctx context.Context, dir string, v release.Verified, pin PrefetchPin, certificate []byte) (PrefetchStatus, error) {
	if len(certificate) == 0 || len(certificate) > release.MaxRetirement {
		return PrefetchStatus{}, release.ErrInvalid
	}
	return inspectStaging(ctx, dir, v, pin, &retirementRecord{bytes.Clone(certificate)}, time.Now)
}

// check authenticates the reason for overriding the usual proof fence.
// Preserve the proof history. Never use a revoked checkpoint as evidence
// of a previous retirement without the exact certificate and receipt.
func (r *retirementRecord) check(ctx context.Context, q *statedb.Queries, v release.Verified, held LeaseRecord, now time.Time, released, revoked bool) error {
	if err := release.VerifyRetirement(v.Pin(), r.envelope); err != nil {
		return err
	}
	record, err := q.GetProviderRetirement(ctx, held.ID)
	if released {
		digest := sha256.Sum256(held.Receipt)
		if err != nil || !revoked || record.LeaseID != held.ID || !bytes.Equal(record.ReceiptSha256, digest[:]) || !bytes.Equal(record.Envelope, r.envelope) {
			return ErrState
		}
	} else if !errors.Is(err, sql.ErrNoRows) || revoked {
		return ErrLeaseConflict
	}

	if standbyLease(held) {
		return checkStandbySeal(ctx, q, held)
	}
	if held.Slot == 1 {
		intent, err := retiringIntent(ctx, q, held)
		if err != nil {
			return err
		}
		if intent.Digest != v.PlanDigest() || (released && intent.Phase != IntentCancelled) {
			return ErrState
		}
		locked, err := loadSelection(ctx, q, intent)
		if err != nil {
			return err
		}
		if locked == nil || locked.pin != v.Pin() || !matchesApproval(intent, locked.approval, locked.pin, time.UnixMilli(held.AcceptedMS)) {
			return ErrIntentConflict
		}
		digest, err := selectionDigest(v, intent.ID, locked.members)
		if err != nil || digest != locked.digest || !matchesHybridRecord(locked.members[0].Slot, held, now) {
			return ErrLeaseConflict
		}
		return checkCancellationReceipt(ctx, q, intent, held)
	}

	status, err := providerProofStatus(ctx, q, held)
	if err != nil {
		return err
	}
	if status == "" {
		return ErrState
	}
	return nil
}

// An unsigned preparation may have escaped to the signer. The owner
// decision makes that preparation permanently unusable. Never override
// a signed launch, including one whose acknowledgement was lost.
func retiringIntent(ctx context.Context, q *statedb.Queries, h LeaseRecord) (Intent, error) {
	if _, err := q.GetLaunch(ctx, h.Deployment); !errors.Is(err, sql.ErrNoRows) {
		return Intent{}, ErrIntentConflict
	}
	pins, err := readControlPins(ctx, q)
	if err != nil || !pins.valid() {
		return Intent{}, ErrState
	}
	return byDeployment(ctx, q, fmt.Sprintf("cli-%x", pins.CLI), h.Deployment)
}

// The caller reads the release head and the signed lease in this same
// immediate transaction, then rechecks both after all effects.
func (r *retirementRecord) commit(ctx context.Context, q *statedb.Queries, p release.Pin, h LeaseRecord) error {
	if h.Slot == 1 && h.Provider == h.Requester {
		intent, err := retiringIntent(ctx, q, h)
		if err != nil {
			return err
		}
		if _, err := cancelIntentRow(ctx, q, intent); err != nil {
			return err
		}
	}
	digest := sha256.Sum256(h.Receipt)
	n, err := q.RecordProviderRetirement(ctx, statedb.RecordProviderRetirementParams{LeaseID: h.ID, ReceiptSha256: digest[:], Envelope: r.envelope})
	if err != nil {
		return fmt.Errorf("record provider retirement: %w", err)
	}
	if n != 1 {
		return ErrState
	}
	if err := revokeReleaseHead(ctx, q, p); err != nil {
		return fmt.Errorf("retire release head: %w", err)
	}
	return nil
}
