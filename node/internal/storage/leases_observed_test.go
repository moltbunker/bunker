package storage

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"bunker.local/node/internal/storage/statedb"
)

func TestHeldLeasesObservedQueuedWriters(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	s := mustOpen(t, privateDir(t))
	lease := leaseRow(t)
	if err := s.HoldLease(ctx, lease, lease.Reserved); err != nil {
		t.Fatal(err)
	}

	// Hold the single writer while each competing refresh queues. The
	// transaction commits a newer floor before any refresh may sample time.
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var group sync.WaitGroup
	defer func() {
		cancel()
		_ = tx.Rollback()
		group.Wait()
	}()
	committed := lease.EndsMS - 2
	if n, err := statedb.New(tx).AdvanceLeaseClock(ctx, committed); err != nil || n != 1 {
		t.Fatal("advance competing writer", err)
	}
	var clock atomic.Int64
	clock.Store(lease.AcceptedMS)
	const writers = 8
	type result struct {
		at    int64
		calls int
		rows  []LeaseRecord
		err   error
	}
	done := make(chan result, writers)
	waits := s.db.Stats().WaitCount
	for range writers {
		group.Go(func() {
			var r result
			r.rows, r.err = s.HeldLeasesObserved(ctx, func() int64 {
				r.calls++
				r.at = clock.Add(1)
				return r.at
			})
			done <- r
		})
	}
	for s.db.Stats().WaitCount < waits+writers {
		select {
		case <-ctx.Done():
			t.Fatal("writers failed to queue", ctx.Err())
		case early := <-done:
			t.Fatal("refresh finished before commit", early.err)
		case <-time.After(time.Millisecond):
		}
	}
	if clock.Load() != lease.AcceptedMS {
		t.Fatal("sampled time before acquiring the writer")
	}
	clock.Store(committed)
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	// One callback observes the final live millisecond. Every later
	// callback observes expiry, independent of goroutine completion order.
	live := 0
	for range writers {
		select {
		case <-ctx.Done():
			t.Fatal("queued writers did not finish", ctx.Err())
		case r := <-done:
			if r.err != nil || r.calls != 1 {
				t.Fatalf("calls=%d err=%v", r.calls, r.err)
			}
			if r.at < lease.EndsMS {
				if r.at != lease.EndsMS-1 || len(r.rows) != 1 || !lease.Equal(r.rows[0]) {
					t.Fatal("missing last live lease")
				}
				live++
			} else if len(r.rows) != 0 {
				t.Fatal("expired lease returned")
			}
		}
	}
	if live != 1 || clock.Load() != committed+writers {
		t.Fatal("incorrect observation count")
	}
	if _, err := s.HeldLeases(ctx, clock.Load()-1); !errors.Is(err, ErrLeaseClock) {
		t.Fatal("stale fixed timestamp accepted", err)
	}
	if rows, err := s.HeldLeases(ctx, clock.Load()); err != nil || len(rows) != 0 {
		t.Fatal("clock floor or expiry did not persist", err)
	}
}

func TestHeldLeasesObservedRejectsFaults(t *testing.T) {
	ctx := t.Context()
	s := mustOpen(t, privateDir(t))
	lease := leaseRow(t)
	if err := s.HoldLease(ctx, lease, lease.Reserved); err != nil {
		t.Fatal(err)
	}
	if got, err := s.HeldLeasesObserved(ctx, nil); !errors.Is(err, ErrLeaseClock) || got != nil {
		t.Fatal("nil clock", err)
	}
	for _, reading := range []int64{-1, 0, lease.AcceptedMS - 1} {
		calls := 0
		got, err := s.HeldLeasesObserved(ctx, func() int64 { calls++; return reading })
		if !errors.Is(err, ErrLeaseClock) || got != nil || calls != 1 {
			t.Fatalf("reading=%d calls=%d err=%v", reading, calls, err)
		}
	}
	cancelled, stop := context.WithCancel(ctx)
	stop()
	got, err := s.HeldLeasesObserved(cancelled, func() int64 {
		t.Error("called observer after cancellation")
		return lease.EndsMS
	})
	if !errors.Is(err, context.Canceled) || got != nil {
		t.Fatal("ignored cancellation", err)
	}
	during, cancel := context.WithCancel(ctx)
	defer cancel()
	got, err = s.HeldLeasesObserved(during, func() int64 {
		cancel()
		return lease.EndsMS
	})
	if err == nil || got != nil {
		t.Fatal("exposed inventory after cancellation during observation")
	}
	rows, err := s.HeldLeases(ctx, lease.AcceptedMS)
	if err != nil || len(rows) != 1 || !lease.Equal(rows[0]) {
		t.Fatal("fault changed durable clock or inventory", err)
	}
}

func TestReleaseLeaseObservedQueuedWriter(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	s := mustOpen(t, privateDir(t))
	lease := leaseRow(t)
	if err := s.HoldLease(ctx, lease, lease.Reserved); err != nil {
		t.Fatal(err)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var group sync.WaitGroup
	defer func() { cancel(); _ = tx.Rollback(); group.Wait() }()
	floor := lease.StartsMS
	if n, err := statedb.New(tx).AdvanceLeaseClock(ctx, floor); err != nil || n != 1 {
		t.Fatal("advance competing writer", err)
	}
	var now atomic.Int64
	now.Store(lease.AcceptedMS)
	var calls atomic.Int32
	release := func(request context.Context) <-chan error {
		done := make(chan error, 1)
		group.Go(func() {
			done <- s.ReleaseLeaseObserved(request, lease.ID, lease.Receipt, func() int64 {
				calls.Add(1)
				return now.Load()
			})
		})
		return done
	}
	waits := s.db.Stats().WaitCount
	pending := release(ctx)
	cancelled, stop := context.WithCancel(ctx)
	defer stop()
	abandoned := release(cancelled)
	for s.db.Stats().WaitCount < waits+2 {
		select {
		case <-ctx.Done():
			t.Fatal("release failed to queue", ctx.Err())
		case <-time.After(time.Millisecond):
		}
	}
	stop()
	if err := <-abandoned; !errors.Is(err, context.Canceled) {
		t.Fatal("queued cancellation", err)
	}
	if calls.Load() != 0 {
		t.Fatal("clock sampled while waiting for writer")
	}
	now.Store(floor + 1)
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-pending; err != nil || calls.Load() != 1 {
		t.Fatal("release after competing clock advance", err, calls.Load())
	}

	if _, err := s.HeldLeases(ctx, floor); !errors.Is(err, ErrLeaseClock) {
		t.Fatal("release failed to advance floor", err)
	}
	if rows, err := s.HeldLeases(ctx, floor+1); err != nil || len(rows) != 0 {
		t.Fatal("lease still held", err)
	}
	if err := s.ReleaseLease(ctx, lease.ID, lease.Receipt, floor+1); !errors.Is(err, ErrLeaseConflict) {
		t.Fatal("duplicate release accepted", err)
	}
	row, err := statedb.New(s.db).GetProviderLease(ctx, lease.ID)
	if err != nil || row.Phase != "released" {
		t.Fatal("missing durable release fence", err)
	}
}

func TestReleaseLeaseObservedRollbackAndAuthority(t *testing.T) {
	ctx := t.Context()
	s := mustOpen(t, privateDir(t))
	lease := leaseRow(t)
	if err := s.HoldLease(ctx, lease, lease.Reserved); err != nil {
		t.Fatal(err)
	}
	if err := s.ReleaseLeaseObserved(ctx, lease.ID, lease.Receipt, nil); !errors.Is(err, ErrLeaseClock) {
		t.Fatal("nil clock", err)
	}
	for _, reading := range []int64{-1, 0, lease.AcceptedMS - 1} {
		err := s.ReleaseLeaseObserved(ctx, lease.ID, lease.Receipt, func() int64 { return reading })
		if !errors.Is(err, ErrLeaseClock) {
			t.Fatal("invalid observation", reading, err)
		}
	}
	invalid := func() int64 { t.Error("malformed release reached clock"); return lease.StartsMS }
	if err := s.ReleaseLeaseObserved(ctx, "", lease.Receipt, invalid); !errors.Is(err, ErrState) {
		t.Fatal("empty ID", err)
	}
	for _, bad := range [][]byte{nil, make([]byte, 1025)} {
		if err := s.ReleaseLeaseObserved(ctx, lease.ID, bad, invalid); !errors.Is(err, ErrState) {
			t.Fatal("invalid receipt length", err)
		}
	}
	if err := s.ReleaseLeaseObserved(ctx, "other", lease.Receipt, func() int64 { return lease.StartsMS }); !errors.Is(err, ErrLeaseConflict) {
		t.Fatal("wrong lease", err)
	}

	// The observer cannot swap an unauthorized receipt for the valid one
	// after the release operation has already begun.
	changed := bytes.Clone(lease.Receipt)
	changed[0] ^= 1
	err := s.ReleaseLeaseObserved(ctx, lease.ID, changed, func() int64 {
		copy(changed, lease.Receipt)
		return lease.StartsMS
	})
	if !errors.Is(err, ErrLeaseConflict) {
		t.Fatal("wrong receipt", err)
	}
	// A failed authorization must roll back both the transition and floor.
	rows, err := s.HeldLeases(ctx, lease.AcceptedMS)
	if err != nil || len(rows) != 1 || !lease.Equal(rows[0]) {
		t.Fatal("failed release advanced state", err)
	}
	if err := s.ReleaseLease(ctx, lease.ID, lease.Receipt, lease.AcceptedMS); err != nil {
		t.Fatal("fixed release", err)
	}
}
