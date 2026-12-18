package storage

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"

	"bunker.local/node/internal/records"
	"bunker.local/node/internal/settings"
	"bunker.local/node/internal/storage/statedb"
)

const maxLeaseHistory = 4096

func (l LeaseRecord) valid() bool {
	r := l.Reserved
	return intentToken.MatchString(l.ID) && records.ValidNetwork(l.Network) && deploymentName.MatchString(l.Deployment) &&
		intentToken.MatchString(l.Job) && l.Slot >= 1 && l.Slot <= 64 && l.Generation >= 1 && l.Generation <= math.MaxInt64 &&
		records.ValidIssuer(l.Provider[:]) && records.ValidIssuer(l.Requester[:]) && l.Agent != [32]byte{} && l.OfferHash != [32]byte{} &&
		l.StartsMS > 0 && l.EndsMS > l.StartsMS && l.EndsMS-l.StartsMS <= 86400000 && l.AcceptedMS > 0 && l.AcceptedMS < l.EndsMS &&
		r.MaxJobs > 0 && r.MaxJobs <= 64 && r.MemoryBytes > 0 && r.MemoryBytes <= 1<<40 && r.StorageBytes > 0 && r.StorageBytes <= 1<<50 &&
		r.TrafficBytesPerSecond > 0 && r.TrafficBytesPerSecond <= 1<<40 && r.ShutdownMS == 0 &&
		len(l.Proposal) > 0 && len(l.Proposal) <= 4096 && len(l.Receipt) > 0 && len(l.Receipt) <= 1024
}

func leaseRecord(l statedb.ProviderLease) (LeaseRecord, error) {
	if l.Phase != "held" || len(l.Provider) != 32 || len(l.Requester) != 32 || len(l.Agent) != 32 || len(l.OfferHash) != 32 ||
		l.Slot < 1 || l.Slot > 64 || l.Jobs < 1 || l.Jobs > 64 {
		return LeaseRecord{}, ErrState
	}
	rec := LeaseRecord{ID: l.LeaseID, Network: l.NetworkID, Deployment: l.DeploymentID, Job: l.JobID,
		Provider: [32]byte(l.Provider), Requester: [32]byte(l.Requester), Agent: [32]byte(l.Agent), OfferHash: [32]byte(l.OfferHash),
		Slot: uint32(l.Slot), Generation: uint64(l.Generation), StartsMS: l.StartsMs, EndsMS: l.EndsMs, AcceptedMS: l.AcceptedMs,
		Reserved: settings.Limits{MaxJobs: uint32(l.Jobs), MemoryBytes: uint64(l.MemoryBytes), StorageBytes: uint64(l.StorageBytes), TrafficBytesPerSecond: uint64(l.TrafficBps)},
		Proposal: l.Proposal, Receipt: l.Receipt}
	if !rec.valid() {
		return LeaseRecord{}, ErrState
	}
	return rec, nil
}

func fixedLeaseObservation(nowMS int64) func() int64 {
	if nowMS <= 0 {
		return nil
	}
	return func() int64 { return nowMS }
}

func (s *Store) leaseTx(ctx context.Context, nowMS int64, run func(*statedb.Queries) error) error {
	return s.leaseTxObserved(ctx, fixedLeaseObservation(nowMS), func(q *statedb.Queries, _ int64) error {
		return run(q)
	})
}

func (s *Store) leaseTxObserved(ctx context.Context, observe func() int64, run func(*statedb.Queries, int64) error) error {
	if observe == nil {
		return ErrLeaseClock
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin lease transaction: %w", err)
	}
	defer tx.Rollback()
	if err := ctx.Err(); err != nil {
		return err
	}
	nowMS := observe()
	if nowMS <= 0 {
		return ErrLeaseClock
	}
	q := statedb.New(tx)
	count, err := q.AdvanceLeaseClock(ctx, nowMS)
	if err != nil {
		return fmt.Errorf("observe lease clock: %w", err)
	}
	if count != 1 {
		return ErrLeaseClock
	}
	if err := run(q, nowMS); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return errors.Join(ErrLeaseCommit, err)
	}
	return nil
}

// HeldLeases advances exclusive end times before returning a consistent
// bounded inventory. Terminal rows remain replay fences.
func (s *Store) HeldLeases(ctx context.Context, nowMS int64) ([]LeaseRecord, error) {
	return s.HeldLeasesObserved(ctx, fixedLeaseObservation(nowMS))
}

// HeldLeasesObserved samples the inventory clock once after BEGIN IMMEDIATE
// acquires the writer lock. A waiting reader must not use a timestamp older
// than a competing writer's committed observation. The callback runs inside
// the transaction and must not block or call back into Store.
func (s *Store) HeldLeasesObserved(ctx context.Context, observe func() int64) ([]LeaseRecord, error) {
	var out []LeaseRecord
	err := s.leaseTxObserved(ctx, observe, func(q *statedb.Queries, nowMS int64) error {
		if err := q.ExpireProviderLeases(ctx, nowMS); err != nil {
			return fmt.Errorf("expire leases: %w", err)
		}
		rows, err := q.HeldProviderLeases(ctx)
		if err != nil {
			return fmt.Errorf("read held leases: %w", err)
		}
		if len(rows) > 256 {
			return ErrState
		}
		for _, row := range rows {
			rec, err := leaseRecord(row)
			if err != nil || rec.AcceptedMS > nowMS {
				return ErrState
			}
			if err := checkStandbySeal(ctx, q, rec); err != nil {
				return err
			}
			out = append(out, rec)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// HoldLease commits the exact signed bytes and their capacity debit together
// under BEGIN IMMEDIATE. Limits are the scheduler's local ceilings. No quantity
// is added before checking the remaining capacity, including on concurrent calls.
func (s *Store) HoldLease(ctx context.Context, l LeaseRecord, limits settings.Limits) error {
	if !l.valid() {
		return ErrState
	}
	return s.leaseTx(ctx, l.AcceptedMS, func(q *statedb.Queries) error {
		prior, err := q.GetProviderLease(ctx, l.ID)
		if err == nil {
			if prior.Phase != "held" {
				return ErrLeaseConflict
			}
			stored, err := leaseRecord(prior)
			if err != nil {
				return err
			}
			if !stored.Equal(l) {
				return ErrLeaseConflict
			}
			return checkStandbySeal(ctx, q, stored)
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("check lease ID: %w", err)
		}
		if err := checkSelectedHold(ctx, q, l); err != nil {
			return err
		}
		overlap, err := q.ConflictingProviderSlots(ctx, statedb.ConflictingProviderSlotsParams{
			NetworkID: l.Network, Agent: l.Agent[:], Slot: int64(l.Slot), NewGeneration: int64(l.Generation), NewEnd: l.EndsMS, NewStart: l.StartsMS})
		if err != nil {
			return fmt.Errorf("check provider slot: %w", err)
		}
		if overlap != 0 {
			return ErrLeaseConflict
		}
		count, err := q.LeaseHistoryCount(ctx)
		if err != nil {
			return fmt.Errorf("count lease history: %w", err)
		}
		if count >= maxLeaseHistory {
			return ErrLeaseCapacity
		}
		used, err := q.LeaseTotals(ctx)
		if err != nil {
			return fmt.Errorf("sum lease reservations: %w", err)
		}
		fits := func(taken int64, amount, limit uint64) bool {
			return taken >= 0 && uint64(taken) <= limit && amount <= limit-uint64(taken)
		}
		r := l.Reserved
		if used.Leases >= 256 || !fits(used.Jobs, uint64(r.MaxJobs), uint64(limits.MaxJobs)) ||
			!fits(used.MemoryBytes, r.MemoryBytes, limits.MemoryBytes) || !fits(used.StorageBytes, r.StorageBytes, limits.StorageBytes) ||
			!fits(used.TrafficBps, r.TrafficBytesPerSecond, limits.TrafficBytesPerSecond) {
			return ErrLeaseCapacity
		}
		n, err := q.InsertProviderLease(ctx, statedb.InsertProviderLeaseParams{
			LeaseID: l.ID, NetworkID: l.Network, Provider: l.Provider[:], Requester: l.Requester[:], Agent: l.Agent[:],
			DeploymentID: l.Deployment, JobID: l.Job, Slot: int64(l.Slot), Generation: int64(l.Generation),
			StartsMs: l.StartsMS, EndsMs: l.EndsMS, AcceptedMs: l.AcceptedMS, Jobs: int64(r.MaxJobs),
			MemoryBytes: int64(r.MemoryBytes), StorageBytes: int64(r.StorageBytes), TrafficBps: int64(r.TrafficBytesPerSecond),
			OfferHash: l.OfferHash[:], Proposal: l.Proposal, Receipt: l.Receipt})
		if err != nil {
			return fmt.Errorf("record lease: %w", err)
		}
		if n != 1 {
			return ErrLeaseConflict
		}
		return initializeProviderProof(ctx, q, l)
	})
}

// ReleaseLease applies only to the exact previously accepted reservation.
func (s *Store) ReleaseLease(ctx context.Context, id string, receipt []byte, nowMS int64) error {
	return s.ReleaseLeaseObserved(ctx, id, receipt, fixedLeaseObservation(nowMS))
}

// ReleaseLeaseObserved pins the exact receipt before waiting for the writer.
// As in HeldLeasesObserved, observe runs once under the writer lock and must
// not block or call back into Store.
func (s *Store) ReleaseLeaseObserved(ctx context.Context, id string, receipt []byte, observe func() int64) error {
	if !intentToken.MatchString(id) || len(receipt) == 0 || len(receipt) > 1024 {
		return ErrState
	}
	receipt = bytes.Clone(receipt)
	return s.leaseTxObserved(ctx, observe, func(q *statedb.Queries, _ int64) error {
		n, err := q.ReleaseProviderLease(ctx, statedb.ReleaseProviderLeaseParams{LeaseID: id, Receipt: receipt})
		if err != nil {
			return fmt.Errorf("release lease: %w", err)
		}
		if n != 1 {
			return ErrLeaseConflict
		}
		return nil
	})
}
