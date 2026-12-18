package storage

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	"bunker.local/node/internal/settings"
)

func leaseRow(t *testing.T) LeaseRecord {
	t.Helper()
	p, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return LeaseRecord{ID: "first", Job: "job-1", Network: "research", Deployment: "dep-0123456789abcdef0123456789abcdef",
		Agent: [32]byte{1}, OfferHash: [32]byte{1}, Provider: [32]byte(p), Requester: [32]byte(r), Slot: 1, Generation: 1,
		StartsMS: 1000, EndsMS: 2000, AcceptedMS: 900, Reserved: settings.Limits{MaxJobs: 2, MemoryBytes: 1 << 28, StorageBytes: 1 << 20, TrafficBytesPerSecond: 100},
		Proposal: []byte("synthetic proposal"), Receipt: []byte("synthetic receipt")}
}

func TestAtomicLeaseHistoryAndClock(t *testing.T) {
	dir := privateDir(t)
	s := mustOpen(t, dir)
	ctx := t.Context()
	l := leaseRow(t)
	var group sync.WaitGroup
	for range 24 {
		group.Go(func() {
			if err := s.HoldLease(ctx, l, l.Reserved); err != nil {
				t.Error(err)
			}
		})
	}
	group.Wait()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, dir)
	if !s.Recovered() {
		t.Fatal("missing dirty restart")
	}
	rows, err := s.HeldLeases(ctx, 900)
	if err != nil || len(rows) != 1 || !l.Equal(rows[0]) {
		t.Fatal("recovery", err)
	}
	bad := l
	bad.Proposal = []byte("changed")
	if err := s.HoldLease(ctx, bad, l.Reserved); !errors.Is(err, ErrLeaseConflict) {
		t.Fatal("changed proposal", err)
	}
	second := l
	second.ID = "second"
	second.Job = "job-2"
	second.OfferHash = [32]byte{2}
	second.Generation = 2
	if err := s.HoldLease(ctx, second, l.Reserved); !errors.Is(err, ErrLeaseConflict) {
		t.Fatal("overlap", err)
	}
	second.Slot = 2
	if err := s.HoldLease(ctx, second, l.Reserved); !errors.Is(err, ErrLeaseCapacity) {
		t.Fatal("oversubscription", err)
	}
	if err := s.ReleaseLease(ctx, l.ID, []byte("unrelated"), 901); !errors.Is(err, ErrLeaseConflict) {
		t.Fatal("wrong receipt", err)
	}
	if err := s.ReleaseLease(ctx, l.ID, l.Receipt, 900); err != nil {
		t.Fatal(err)
	}
	if err := s.HoldLease(ctx, l, l.Reserved); !errors.Is(err, ErrLeaseConflict) {
		t.Fatal("revived released row", err)
	}
	for _, mutate := range []func(*LeaseRecord){
		func(x *LeaseRecord) { x.Job = l.Job },
		func(x *LeaseRecord) { x.OfferHash = l.OfferHash },
		func(x *LeaseRecord) { x.Slot = l.Slot; x.Generation = l.Generation },
	} {
		x := second
		mutate(&x)
		if err := s.HoldLease(ctx, x, l.Reserved); !errors.Is(err, ErrLeaseConflict) {
			t.Fatal("reused reservation scope", err)
		}
	}
	if err := s.HoldLease(ctx, second, l.Reserved); err != nil {
		t.Fatal(err)
	}
	if rows, err := s.HeldLeases(ctx, l.EndsMS); err != nil || len(rows) != 0 {
		t.Fatal("exclusive end", err)
	}
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, dir)
	if _, err := s.HeldLeases(ctx, l.EndsMS-1); !errors.Is(err, ErrLeaseClock) {
		t.Fatal("clock rewind", err)
	}
	if err := s.HoldLease(ctx, second, l.Reserved); !errors.Is(err, ErrLeaseClock) {
		t.Fatal("old proposal", err)
	}
}

func TestRaceForLastLeaseAndStorageFailure(t *testing.T) {
	s := mustOpen(t, privateDir(t))
	l := leaseRow(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := s.HoldLease(ctx, l, l.Reserved); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("CREATE TRIGGER reject_lease BEFORE INSERT ON provider_lease BEGIN SELECT RAISE(ABORT, 'no room'); END"); err != nil {
		t.Fatal(err)
	}
	if err := s.HoldLease(t.Context(), l, l.Reserved); err == nil {
		t.Fatal("insert failure hidden")
	}
	if _, err := s.db.Exec("DROP TRIGGER reject_lease"); err != nil {
		t.Fatal(err)
	}
	if rows, err := s.HeldLeases(t.Context(), l.AcceptedMS-1); err != nil || len(rows) != 0 {
		t.Fatal("partial transaction", err)
	}
	var accepted atomic.Int32
	var group sync.WaitGroup
	for i := range 16 {
		group.Go(func() {
			x := l
			x.ID = fmt.Sprintf("lease-%d", i)
			x.Job = fmt.Sprintf("job-%d", i)
			x.OfferHash[0] = byte(i + 1)
			x.Slot = uint32(i + 1)
			err := s.HoldLease(t.Context(), x, l.Reserved)
			if err == nil {
				accepted.Add(1)
			} else if !errors.Is(err, ErrLeaseCapacity) {
				t.Error(err)
			}
		})
	}
	group.Wait()
	if accepted.Load() != 1 {
		t.Fatal("multiple winners", accepted.Load())
	}
}

func TestRequesterLeaseConfirmationIsAtomic(t *testing.T) {
	s := mustOpen(t, privateDir(t))
	ctx := t.Context()
	digest := [32]byte{1}
	intent, err := s.BeginIntent(ctx, "author", "request", digest, fmt.Sprintf("%064x", 1))
	if err != nil {
		t.Fatal(err)
	}
	key := LeaseIntent{Caller: "author", Deployment: intent.ID, LeaseID: "lease", PlanDigest: digest}
	raw, receipt := []byte("synthetic signed proposal"), []byte("synthetic receipt")
	if _, _, err := s.StageLease(ctx, key, nil); !errors.Is(err, ErrIntentMissing) {
		t.Fatal(err)
	}
	if _, _, err := s.StageLease(ctx, key, raw); err != nil {
		t.Fatal(err)
	}
	bad := key
	bad.Caller = "other"
	if _, _, err := s.StageLease(ctx, bad, nil); !errors.Is(err, ErrIntentMissing) {
		t.Fatal("foreign caller", err)
	}
	bad = key
	bad.PlanDigest = [32]byte{2}
	if _, _, err := s.StageLease(ctx, bad, nil); !errors.Is(err, ErrIntentConflict) {
		t.Fatal("wrong plan", err)
	}
	if _, _, err := s.StageLease(ctx, key, []byte("different")); !errors.Is(err, ErrIntentConflict) {
		t.Fatal(err)
	}
	if err := s.ConfirmLease(ctx, key, []byte("different"), receipt); !errors.Is(err, ErrIntentConflict) {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("CREATE TRIGGER reject_link BEFORE INSERT ON deployment_lease BEGIN SELECT RAISE(ABORT, 'no room'); END"); err != nil {
		t.Fatal(err)
	}
	if err := s.ConfirmLease(ctx, key, raw, receipt); err == nil {
		t.Fatal("link failure hidden")
	}
	if _, got, err := s.StageLease(ctx, key, nil); err != nil || len(got) != 0 {
		t.Fatal("partial confirmation", err)
	}
	if _, err := s.db.Exec("DROP TRIGGER reject_link"); err != nil {
		t.Fatal(err)
	}
	var group sync.WaitGroup
	for range 8 {
		group.Go(func() {
			if err := s.ConfirmLease(ctx, key, raw, receipt); err != nil {
				t.Error(err)
			}
		})
	}
	group.Wait()
	if err := s.ConfirmLease(ctx, key, raw, []byte("different")); !errors.Is(err, ErrIntentConflict) {
		t.Fatal(err)
	}
	got, err := s.InspectIntent(ctx, "author", intent.ID)
	if err != nil || got.Revision != 2 || len(got.Leases) != 1 {
		t.Fatal("duplicate link", err)
	}
}
