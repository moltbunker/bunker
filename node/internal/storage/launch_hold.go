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

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/settings"
	"bunker.local/node/internal/storage/statedb"
)

// checkHybridHold runs in the requester's launch transaction. A receipt proves
// acceptance, but the hybrid node can also check whether it has since released
// that reservation. Recovery of a historical launch does not require this hold.
func checkHybridHold(ctx context.Context, q *statedb.Queries, member routing.Member, lease routing.LeaseEvidence) error {
	observed, err := validateHybridHold(ctx, q, member, lease)
	if err != nil {
		return err
	}
	return advanceSelectionClock(ctx, q, observed)
}

// validateHybridHold verifies the local reservation without changing its
// clock. Live operations must advance the durable clock in the same transaction.
func validateHybridHold(ctx context.Context, q *statedb.Queries, member routing.Member, lease routing.LeaseEvidence) (time.Time, error) {
	if err := ctx.Err(); err != nil {
		return time.Time{}, err
	}
	slot := member.Slot
	if slot.Slot != 1 || slot.Provider != slot.Requester {
		return time.Time{}, ErrIntentConflict
	}
	local, err := q.GetPeerPin(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, ErrIntentConflict
	}
	if err != nil {
		return time.Time{}, fmt.Errorf("read hybrid peer pin: %w", err)
	}
	if !bytes.Equal(local, slot.Provider[:]) {
		return time.Time{}, ErrIntentConflict
	}
	ack, err := peer.VerifyLease(slot, lease.Proposal, lease.Receipt, time.Now())
	if err != nil || sha256.Sum256(lease.Receipt) != member.Receipt {
		return time.Time{}, ErrIntentConflict
	}
	request, err := peer.OpenLeaseRequest(lease.Proposal, slot.Requester[:])
	if err != nil {
		return time.Time{}, ErrIntentConflict
	}

	row, err := q.GetProviderLease(ctx, slot.ID)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, ErrIntentConflict
	}
	if err != nil {
		return time.Time{}, fmt.Errorf("read hybrid reservation: %w", err)
	}
	if row.Phase != "held" {
		return time.Time{}, ErrIntentConflict
	}
	held, err := leaseRecord(row)
	if err != nil {
		return time.Time{}, err
	}
	// VerifyLease checks the signed slot, including the product bound for
	// worker memory. Reconstruct the indexed debit from those signed inputs.
	expected := hybridRecord(slot, request.OfferHash, ack.AcceptedMS, lease)
	observed := time.Now()
	now := observed.UnixMilli()
	if !held.Equal(expected) || now < held.AcceptedMS || now < held.StartsMS || now >= held.EndsMS {
		return time.Time{}, ErrIntentConflict
	}
	return observed, nil
}

func hybridRecord(slot peer.LeaseSlot, offer [32]byte, accepted int64, lease routing.LeaseEvidence) LeaseRecord {
	return LeaseRecord{
		ID: slot.ID, Network: slot.Network, Deployment: slot.Deployment, Job: slot.Job,
		Provider: slot.Provider, Requester: slot.Requester, Agent: slot.Agent, OfferHash: offer,
		Slot: slot.Slot, Generation: slot.Generation, StartsMS: slot.StartsMS, EndsMS: slot.EndsMS,
		AcceptedMS: accepted, Proposal: lease.Proposal, Receipt: lease.Receipt,
		Reserved: settings.Limits{MaxJobs: slot.Limits.ParallelEvents,
			MemoryBytes:  slot.WorkerMemoryBytes * uint64(slot.Limits.ParallelEvents),
			StorageBytes: slot.StorageBytes, TrafficBytesPerSecond: slot.TrafficBytesPerSecond},
	}
}

// A provider request arriving after the local selection cannot consume a
// reserved ID. Only the exact staged hybrid proposal can claim slot one.
func checkSelectedHold(ctx context.Context, q *statedb.Queries, l LeaseRecord) error {
	selected, err := q.SelectionForHold(ctx, l.ID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read selected lease ID: %w", err)
	}
	if selected.Ordinal != 1 || selected.DeploymentID != l.Deployment || l.Provider != l.Requester || l.Slot != 1 {
		return ErrLeaseConflict
	}
	pins, err := readControlPins(ctx, q)
	if err != nil || !pins.valid() {
		return ErrState
	}
	i, err := byDeployment(ctx, q, fmt.Sprintf("cli-%x", pins.CLI), l.Deployment)
	if err != nil || i.Phase != IntentPending {
		return ErrLeaseConflict
	}
	members, err := readSelection(ctx, q, i, true)
	if err != nil {
		return err
	}
	if members == nil || members[0].Slot.ID != l.ID {
		return ErrLeaseConflict
	}
	row, err := q.GetRequesterLease(ctx, statedb.GetRequesterLeaseParams{DeploymentID: i.ID, LeaseID: l.ID})
	if err != nil || !bytes.Equal(row.Proposal, l.Proposal) || len(row.Receipt) != 0 {
		return ErrLeaseConflict
	}
	slot := members[0].Slot
	if !matchesHybridRecord(slot, l, time.Now()) {
		return ErrLeaseConflict
	}
	return nil
}

// A prefetch hold can exist before its serving window. Both its admission
// and its cancellation must verify the exact signed debit at acceptance.
func matchesHybridRecord(slot peer.LeaseSlot, l LeaseRecord, now time.Time) bool {
	if slot.Slot != 1 || slot.Provider != slot.Requester {
		return false
	}
	ack, err := peer.VerifyLease(slot, l.Proposal, l.Receipt, now)
	if err != nil {
		return false
	}
	request, err := peer.OpenLeaseRequest(l.Proposal, slot.Requester[:])
	return err == nil && l.Equal(hybridRecord(slot, request.OfferHash, ack.AcceptedMS, routing.LeaseEvidence{Proposal: l.Proposal, Receipt: l.Receipt}))
}
