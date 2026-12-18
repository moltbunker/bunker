//go:build darwin || linux

package storage

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/profile"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/settings"
	"bunker.local/node/internal/storage/statedb"
)

// Use a signed local proposal and receipt at a historical offer time. A live
// lease remains usable after the offer itself has expired.
func hybridFixture(t *testing.T, start, end time.Duration) (*Store, routing.Member, LeaseRecord) {
	t.Helper()
	p, err := profile.Open(privateDir(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	s := mustOpen(t, p.Dir())
	id, err := peer.LoadOrCreate(p.Dir())
	if err != nil {
		t.Fatal(err)
	}
	defer id.Close()
	if err := s.BindPeer(t.Context(), id.Public()); err != nil {
		t.Fatal(err)
	}
	pub := [32]byte(id.Public())
	accepted := time.Now().Add(-time.Minute)
	slot := peer.LeaseSlot{
		Network: "research", Provider: pub, Requester: pub, Agent: [32]byte{1}, Release: [32]byte{2},
		Deployment: "dep-0123456789abcdef0123456789abcdef", Job: "job-1", ID: "lease-1", Slot: 1, Generation: 1,
		StartsMS: accepted.Add(start).UnixMilli(), EndsMS: accepted.Add(end).UnixMilli(),
		Limits:            manifest.Limits{InputBytes: 262144, ReplyBytes: 65536, WasmMemoryBytes: 64 << 20, FuelPerEvent: 10000000, WallMS: 1000, ParallelEvents: 2},
		WorkerMemoryBytes: 512 << 20, StorageBytes: 4 << 20, TrafficBytesPerSecond: 1 << 20, Privacy: "public", Cancellation: peer.ReleaseRule,
	}
	limits := settings.Limits{MaxJobs: 2, MemoryBytes: 1 << 30, StorageBytes: 4 << 20, TrafficBytesPerSecond: 1 << 20}
	offer := peer.ResourceOffer{
		Network: slot.Network, Provider: pub, Requester: pub, Nonce: [32]byte{3},
		IssuedMS: accepted.Add(-time.Second).UnixMilli(), ExpiresMS: accepted.Add(time.Second).UnixMilli(),
		Capacity:  peer.OfferCapacity{MaxJobs: limits.MaxJobs, MemoryBytes: limits.MemoryBytes, StorageBytes: limits.StorageBytes, TrafficBytesPerSecond: limits.TrafficBytesPerSecond},
		Terms:     peer.OfferTerms{Limits: slot.Limits, WorkerMemoryBytes: slot.WorkerMemoryBytes, RetentionSeconds: 600},
		Interface: "moltbunker:runtime/agent@0.1.0", Role: "stateless", Privacy: "public", ProviderClass: "interruptible",
	}
	raw, err := id.SignOffer(offer)
	if err != nil {
		t.Fatal(err)
	}
	proposal, err := id.ProposeLease(slot, raw, offer.Nonce, accepted)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := id.AcceptLease(slot, proposal, accepted)
	if err != nil {
		t.Fatal(err)
	}
	member := routing.Member{Slot: slot, Receipt: sha256.Sum256(receipt), Endpoint: [32]byte{4}}
	hold := LeaseRecord{
		ID: slot.ID, Network: slot.Network, Deployment: slot.Deployment, Job: slot.Job, Provider: pub, Requester: pub,
		Agent: slot.Agent, OfferHash: sha256.Sum256(raw), Slot: 1, Generation: 1, StartsMS: slot.StartsMS, EndsMS: slot.EndsMS,
		AcceptedMS: accepted.UnixMilli(), Reserved: limits, Proposal: proposal, Receipt: receipt,
	}
	return s, member, hold
}

func checkInIntent(ctx context.Context, s *Store, member routing.Member, hold LeaseRecord) error {
	_, err := s.intentTx(ctx, func(q *statedb.Queries) (Intent, error) {
		return Intent{}, checkHybridHold(ctx, q, member, routing.LeaseEvidence{Proposal: hold.Proposal, Receipt: hold.Receipt})
	})
	return err
}

func TestHybridHoldRequiresLiveReservationAtCommit(t *testing.T) {
	s, m, h := hybridFixture(t, -time.Second, 5*time.Minute)
	ctx := t.Context()
	if err := checkInIntent(ctx, s, m, h); !errors.Is(err, ErrIntentConflict) {
		t.Fatal("receipt alone counted as a hold", err)
	}
	if err := s.HoldLease(ctx, h, h.Reserved); err != nil {
		t.Fatal(err)
	}
	if err := checkInIntent(ctx, s, m, h); err != nil {
		t.Fatal("live hold", err)
	}
	if _, err := s.HeldLeases(ctx, h.AcceptedMS); !errors.Is(err, ErrLeaseClock) {
		t.Fatal("review did not advance durable clock", err)
	}
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, s.dir)
	if err := checkInIntent(ctx, s, m, h); err != nil {
		t.Fatal("live hold after restart", err)
	}

	// Simulate withdrawal after review while the signed receipt remains valid.
	if err := s.ReleaseLease(ctx, h.ID, h.Receipt, time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if _, err := peer.VerifyLease(m.Slot, h.Proposal, h.Receipt, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := checkInIntent(ctx, s, m, h); !errors.Is(err, ErrIntentConflict) {
		t.Fatal("released reservation survived final check", err)
	}
}

func TestHybridHoldClockAndTransactionRollback(t *testing.T) {
	s, m, h := hybridFixture(t, -time.Second, 5*time.Minute)
	ctx := t.Context()
	if err := s.HoldLease(ctx, h, h.Reserved); err != nil {
		t.Fatal(err)
	}
	child, cancel := context.WithCancel(ctx)
	cancel()
	if err := checkHybridHold(child, statedb.New(s.db), m, routing.LeaseEvidence{Proposal: h.Proposal, Receipt: h.Receipt}); !errors.Is(err, context.Canceled) {
		t.Fatal("ignored cancellation", err)
	}
	abort := errors.New("abort after hold check")
	_, err := s.intentTx(ctx, func(q *statedb.Queries) (Intent, error) {
		if err := checkHybridHold(ctx, q, m, routing.LeaseEvidence{Proposal: h.Proposal, Receipt: h.Receipt}); err != nil {
			return Intent{}, err
		}
		return Intent{}, abort
	})
	if !errors.Is(err, abort) {
		t.Fatal(err)
	}
	if rows, err := s.HeldLeases(ctx, h.AcceptedMS); err != nil || len(rows) != 1 {
		t.Fatal("failed transaction advanced lease clock", err)
	}
	if rows, err := s.HeldLeases(ctx, time.Now().Add(time.Minute).UnixMilli()); err != nil || len(rows) != 1 {
		t.Fatal("could not advance durable clock", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, s.dir)
	if err := checkInIntent(ctx, s, m, h); !errors.Is(err, ErrLeaseClock) {
		t.Fatal("accepted a rewound clock after restart", err)
	}
	if _, err := s.db.ExecContext(ctx, "DELETE FROM provider_lease_clock"); err != nil {
		t.Fatal(err)
	}
	if err := checkInIntent(ctx, s, m, h); !errors.Is(err, ErrLeaseClock) {
		t.Fatal("missing clock", err)
	}
}

func TestHybridHoldWindow(t *testing.T) {
	for _, tc := range []struct {
		name       string
		start, end time.Duration
	}{
		{"prefetch only", 2 * time.Minute, 5 * time.Minute},
		{"expired before sweep", -time.Second, time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, m, h := hybridFixture(t, tc.start, tc.end)
			if err := s.HoldLease(t.Context(), h, h.Reserved); err != nil {
				t.Fatal(err)
			}
			if err := checkInIntent(t.Context(), s, m, h); !errors.Is(err, ErrIntentConflict) {
				t.Fatal("nonserving reservation accepted", err)
			}
		})
	}
}

func TestHybridHoldBindsEveryIndexedField(t *testing.T) {
	s, m, h := hybridFixture(t, -time.Second, 5*time.Minute)
	ctx := t.Context()
	other := leaseRow(t).Provider
	if err := s.HoldLease(ctx, h, h.Reserved); err != nil {
		t.Fatal(err)
	}
	for _, mutation := range []string{
		"lease_id='other'", "network_id='other'", "provider=?", "requester=?", "agent=?",
		"deployment_id='dep-10000000000000000000000000000000'", "job_id='other'", "slot=2", "generation=2",
		"starts_ms=starts_ms+1", "ends_ms=ends_ms-1", "accepted_ms=accepted_ms+1", "jobs=1",
		"memory_bytes=memory_bytes-1", "storage_bytes=storage_bytes-1", "traffic_bps=traffic_bps-1",
		"offer_hash=?", "proposal=x'01'", "receipt=x'01'", "phase='expired'",
	} {
		t.Run(mutation, func(t *testing.T) {
			tx, err := s.db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			var args []any
			if mutation[len(mutation)-1] == '?' {
				args = []any{other[:]}
			}
			if _, err := tx.ExecContext(ctx, "UPDATE provider_lease SET "+mutation, args...); err != nil {
				t.Fatal(err)
			}
			if err := checkHybridHold(ctx, statedb.New(tx), m, routing.LeaseEvidence{Proposal: h.Proposal, Receipt: h.Receipt}); !errors.Is(err, ErrIntentConflict) {
				t.Fatal("modified row did not produce a conflict", err)
			}
		})
	}
	for _, change := range []func(*routing.Member, *LeaseRecord){
		func(m *routing.Member, _ *LeaseRecord) { m.Receipt[0] ^= 1 },
		func(m *routing.Member, _ *LeaseRecord) { m.Slot.Release[0] ^= 1 },
		func(m *routing.Member, _ *LeaseRecord) { m.Slot.Requester[0] ^= 1 },
		func(m *routing.Member, _ *LeaseRecord) { m.Slot.Slot = 2 },
		func(_ *routing.Member, h *LeaseRecord) { h.Proposal = []byte{1} },
		func(_ *routing.Member, h *LeaseRecord) { h.Receipt = []byte{1} },
	} {
		wrong, evidence := m, h
		change(&wrong, &evidence)
		if err := checkInIntent(ctx, s, wrong, evidence); !errors.Is(err, ErrIntentConflict) {
			t.Fatal("altered requester evidence accepted", err)
		}
	}
	if err := checkInIntent(ctx, s, m, h); err != nil {
		t.Fatal("lost original reservation", err)
	}
	if _, err := s.db.ExecContext(ctx, "UPDATE peer_pin SET public_key=?", other[:]); err != nil {
		t.Fatal(err)
	}
	if err := checkInIntent(ctx, s, m, h); !errors.Is(err, ErrIntentConflict) {
		t.Fatal("wrong local identity", err)
	}
	if _, err := s.db.ExecContext(ctx, "DELETE FROM peer_pin"); err != nil {
		t.Fatal(err)
	}
	if err := checkInIntent(ctx, s, m, h); !errors.Is(err, ErrIntentConflict) {
		t.Fatal("missing local identity", err)
	}
}
