//go:build darwin || linux

package storage

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"bunker.local/node/internal/storage/statedb"
)

// Cancel only the requesting profile's local debit. A prepared schedule
// could already have reached the owner. Its reservations, all remote
// receipts and every terminal record must remain intact.
func cancelSelectedHold(ctx context.Context, q *statedb.Queries, i Intent) error {
	if !strings.HasPrefix(i.caller, "cli-") {
		return nil
	}
	if _, err := q.GetSelection(ctx, i.ID); errors.Is(err, sql.ErrNoRows) {
		return nil
	} else if err != nil {
		return fmt.Errorf("read cancellation selection: %w", err)
	}
	frozen, err := q.LaunchRecorded(ctx, i.ID)
	if err != nil {
		return fmt.Errorf("check cancellation schedule: %w", err)
	}
	if frozen != 0 {
		return nil
	}
	locked, err := loadSelection(ctx, q, i)
	if err != nil {
		return err
	}
	if locked == nil || i.Phase != IntentCancelled {
		return ErrState
	}
	slot := locked.members[0].Slot
	row, err := q.GetProviderLease(ctx, slot.ID)
	if errors.Is(err, sql.ErrNoRows) {
		if slices.Contains(i.Leases, slot.ID) {
			return ErrState
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("read local cancellation hold: %w", err)
	}
	if row.Phase != "held" {
		return nil
	}
	held, err := leaseRecord(row)
	if err != nil {
		return err
	}
	if held.Deployment != i.ID || held.ID != slot.ID {
		return ErrLeaseConflict
	}
	p := locked.pin
	head, err := q.GetReleaseHead(ctx, statedb.GetReleaseHeadParams{Network: p.Network, Agent: p.Agent[:]})
	if err != nil {
		return fmt.Errorf("read cancellation checkpoint: %w", err)
	}
	if head.Activation != nil {
		return nil
	}
	if head.Generation != int64(p.Generation) || !bytes.Equal(head.Owner, p.Owner[:]) || !bytes.Equal(head.Digest, p.Digest[:]) {
		return ErrLeaseConflict
	}
	clock, err := q.SelectionClock(ctx)
	if err != nil {
		return fmt.Errorf("read cancellation clock: %w", err)
	}
	now := time.Now()
	if clock < held.AcceptedMS || now.UnixMilli() < clock {
		return ErrLeaseClock
	}
	if held.EndsMS != slot.EndsMS {
		return ErrLeaseConflict
	}
	if now.UnixMilli() >= held.EndsMS {
		return nil
	}
	// Authorization was required when the lease was accepted. An expired
	// plan cannot start another operation but must still allow cleanup.
	if !matchesHybridRecord(slot, held, now) ||
		!matchesApproval(i, locked.approval, p, time.UnixMilli(held.AcceptedMS)) {
		return ErrLeaseConflict
	}
	if err := checkCancellationReceipt(ctx, q, i, held); err != nil {
		return err
	}
	end := time.Now()
	if end.UnixMilli() < now.UnixMilli() {
		return ErrLeaseClock
	}
	if end.UnixMilli() >= held.EndsMS {
		return nil
	}
	if err := advanceSelectionClock(ctx, q, end); err != nil {
		return err
	}
	n, err := q.ReleaseProviderLease(ctx, statedb.ReleaseProviderLeaseParams{LeaseID: held.ID, Receipt: held.Receipt})
	if err != nil {
		return fmt.Errorf("release local cancellation hold: %w", err)
	}
	if n != 1 {
		return ErrLeaseConflict
	}
	saved, err := q.GetProviderLease(ctx, held.ID)
	if err != nil || saved.Phase != "released" || !bytes.Equal(saved.Receipt, held.Receipt) || !bytes.Equal(saved.Proposal, held.Proposal) {
		return ErrState
	}
	return ctx.Err()
}

func checkCancellationReceipt(ctx context.Context, q *statedb.Queries, i Intent, held LeaseRecord) error {
	// A crash can separate a durable provider acceptance from the atomic
	// requester confirmation and link. The proposal always predates both.
	request, err := q.GetRequesterLease(ctx, statedb.GetRequesterLeaseParams{DeploymentID: i.ID, LeaseID: held.ID})
	if err != nil {
		return fmt.Errorf("read cancellation proposal: %w", err)
	}
	confirmed := len(request.Receipt) != 0
	if !bytes.Equal(request.Proposal, held.Proposal) || confirmed != slices.Contains(i.Leases, held.ID) ||
		confirmed && !bytes.Equal(request.Receipt, held.Receipt) {
		return ErrLeaseConflict
	}
	return nil
}
