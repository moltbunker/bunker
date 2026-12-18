package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"bunker.local/node/internal/storage/statedb"
)

func remoteProofLease(l LeaseRecord) bool {
	return l.Network == "research" && l.Provider != l.Requester && (l.Slot == 2 || l.Slot == 3)
}

// A is the requester in slot one. Only the remote replacement D commits
// that slot with a receipt alone, before its serving window opens.
func standbyLease(l LeaseRecord) bool {
	return l.Network == "research" && l.Slot == 1 && l.Provider != l.Requester
}

func checkStandbySeal(ctx context.Context, q *statedb.Queries, l LeaseRecord) error {
	if !standbyLease(l) {
		return nil
	}
	status, err := providerProofStatus(ctx, q, l)
	if err != nil {
		return err
	}
	if status != "sealed" {
		return ErrState
	}
	return nil
}

// Only the initial INSERT of a remote hold can establish eligibility. A
// duplicate receipt or restored hold cannot prove an absence of prior claims.
func initializeProviderProof(ctx context.Context, q *statedb.Queries, l LeaseRecord) error {
	if standbyLease(l) {
		// D never issues pre-launch probes. Seal its exact receipt in the
		// admission transaction, before it can leave the provider. A retry
		// or an old reservation without a seal must never create one.
		if _, err := q.GetProviderProof(ctx, l.ID); err == nil {
			return ErrState
		} else if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("check standby proof history: %w", err)
		}
		digest := sha256.Sum256(l.Receipt)
		n, err := q.SealProviderProof(ctx, statedb.SealProviderProofParams{LeaseID: l.ID, ReceiptSha256: digest[:]})
		if err != nil {
			return fmt.Errorf("commit standby receipt: %w", err)
		}
		if n != 1 {
			return ErrState
		}
		row, err := q.GetProviderLease(ctx, l.ID)
		if err != nil {
			return fmt.Errorf("read standby reservation: %w", err)
		}
		saved, err := leaseRecord(row)
		if err != nil || !saved.Equal(l) {
			return ErrState
		}
		return checkStandbySeal(ctx, q, l)
	}
	if !remoteProofLease(l) {
		return nil
	}
	digest := sha256.Sum256(l.Receipt)
	n, err := q.InitializeProviderProof(ctx, statedb.InitializeProviderProofParams{LeaseID: l.ID, ReceiptSha256: digest[:]})
	if err != nil {
		return fmt.Errorf("initialize provider proof: %w", err)
	}
	if n != 1 {
		return ErrState
	}
	ok, err := proofUnissued(ctx, q, l)
	if err != nil {
		return err
	}
	if !ok {
		return ErrState
	}
	return nil
}

// The caller checks the actual lease phase in its transaction. Missing
// history cannot authorize withdrawal, including for a pre-upgrade lease.
func proofUnissued(ctx context.Context, q *statedb.Queries, held LeaseRecord) (bool, error) {
	status, err := providerProofStatus(ctx, q, held)
	return status == "unissued", err
}

func providerProofStatus(ctx context.Context, q *statedb.Queries, held LeaseRecord) (string, error) {
	row, err := q.GetProviderProof(ctx, held.ID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read provider proof: %w", err)
	}
	digest := sha256.Sum256(held.Receipt)
	if row.LeaseID != held.ID || !bytes.Equal(row.ReceiptSha256, digest[:]) {
		return "", ErrState
	}
	standby := standbyLease(held) && row.Status == "sealed"
	remote := remoteProofLease(held) && (row.Status == "unissued" || row.Status == "sealed")
	if !standby && !remote {
		return "", ErrState
	}
	return row.Status, nil
}

// SealProviderProof irrevocably closes voluntary withdrawal before signing.
// The lease manager supplies the exact authenticated reservation. A failed
// signature or lost response after commit must leave the seal in place.
func (s *Store) SealProviderProof(ctx context.Context, expected LeaseRecord, nowMS int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s == nil || s.db == nil || !expected.valid() || !remoteProofLease(expected) {
		return ErrState
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin provider proof: %w", err)
	}
	defer tx.Rollback()
	q := statedb.New(tx)
	local, err := q.GetPeerPin(ctx)
	if err != nil {
		return fmt.Errorf("read proof provider: %w", err)
	}
	if !bytes.Equal(local, expected.Provider[:]) {
		return ErrLeaseConflict
	}
	row, err := q.GetProviderLease(ctx, expected.ID)
	if err != nil {
		return fmt.Errorf("read proof reservation: %w", err)
	}
	if row.Phase != "held" {
		return ErrLeaseConflict
	}
	held, err := leaseRecord(row)
	if err != nil {
		return err
	}
	if !held.Equal(expected) {
		return ErrLeaseConflict
	}
	// Observe the prior clock before updating it. A reset below acceptance
	// must never be repaired by the request that is about to sign.
	clock, err := q.SelectionClock(ctx)
	if err != nil {
		return fmt.Errorf("read provider proof clock: %w", err)
	}
	if clock < held.AcceptedMS || nowMS < clock {
		return ErrLeaseClock
	}
	if nowMS < held.StartsMS || nowMS >= held.EndsMS {
		return ErrLeaseConflict
	}
	n, err := q.AdvanceLeaseClock(ctx, nowMS)
	if err != nil {
		return fmt.Errorf("advance provider proof clock: %w", err)
	}
	if n != 1 {
		return ErrLeaseClock
	}
	// An upgraded legacy hold may have no proof row. Its first new claim
	// inserts a sealed record directly and never opens a withdrawal window.
	digest := sha256.Sum256(held.Receipt)
	n, err = q.SealProviderProof(ctx, statedb.SealProviderProofParams{LeaseID: held.ID, ReceiptSha256: digest[:]})
	if err != nil {
		return fmt.Errorf("seal provider proof: %w", err)
	}
	if n != 1 {
		return ErrState
	}
	status, err := providerProofStatus(ctx, q, held)
	if err != nil {
		return err
	}
	if status != "sealed" {
		return ErrState
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return errors.Join(ErrLeaseCommit, err)
	}
	return nil
}
