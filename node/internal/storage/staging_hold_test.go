//go:build darwin || linux

package storage

import (
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/profile"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/settings"
)

func stagingPeer(t *testing.T) (string, *peer.Identity) {
	t.Helper()
	p, err := profile.Open(privateDir(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	id, err := peer.LoadOrCreate(p.Dir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { id.Close() })
	return p.Dir(), id
}

func signedStagingHold(t *testing.T, provider, requester *peer.Identity, v release.Verified) LeaseRecord {
	t.Helper()
	p := v.Pin()
	accepted := time.Now()
	s := peer.LeaseSlot{
		Network: p.Network, Agent: p.Agent, Generation: p.Generation, Release: p.Digest, Slot: 2,
		Provider: [32]byte(provider.Public()), Requester: [32]byte(requester.Public()),
		Deployment: "dep-0123456789abcdef0123456789abcdef", Job: "job-2", ID: "remote-2",
		StartsMS: accepted.Add(5 * time.Second).UnixMilli(), EndsMS: v.Expires() * 1000,
		Limits: v.Limits(), WorkerMemoryBytes: 512 << 20, StorageBytes: 1 << 20, TrafficBytesPerSecond: 1 << 20,
		Privacy: "public", Cancellation: peer.ReleaseRule,
	}
	limits := settings.Limits{MaxJobs: 2, MemoryBytes: 1 << 30, StorageBytes: s.StorageBytes, TrafficBytesPerSecond: s.TrafficBytesPerSecond}
	o := peer.ResourceOffer{
		Network: s.Network, Provider: s.Provider, Requester: s.Requester, Nonce: [32]byte{3},
		IssuedMS: accepted.Add(-time.Second).UnixMilli(), ExpiresMS: accepted.Add(time.Second).UnixMilli(),
		Capacity:  peer.OfferCapacity{MaxJobs: limits.MaxJobs, MemoryBytes: limits.MemoryBytes, StorageBytes: limits.StorageBytes, TrafficBytesPerSecond: limits.TrafficBytesPerSecond},
		Terms:     peer.OfferTerms{Limits: s.Limits, WorkerMemoryBytes: s.WorkerMemoryBytes, RetentionSeconds: 600},
		Interface: "moltbunker:runtime/agent@0.1.0", Role: "stateless", Privacy: "public", ProviderClass: "interruptible",
	}
	offer, err := provider.SignOffer(o)
	if err != nil {
		t.Fatal(err)
	}
	proposal, err := requester.ProposeLease(s, offer, o.Nonce, accepted)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := provider.AcceptLease(s, proposal, accepted)
	if err != nil {
		t.Fatal(err)
	}
	return LeaseRecord{
		ID: s.ID, Network: s.Network, Deployment: s.Deployment, Job: s.Job, Provider: s.Provider, Requester: s.Requester,
		Agent: s.Agent, OfferHash: sha256.Sum256(offer), Slot: s.Slot, Generation: s.Generation,
		StartsMS: s.StartsMS, EndsMS: s.EndsMS, AcceptedMS: accepted.UnixMilli(),
		Reserved: limits, Proposal: proposal, Receipt: receipt,
	}
}

func TestStagingPreservesHeldReservation(t *testing.T) {
	ctx := t.Context()
	for _, scenario := range []string{"resume", "fork", "corrupt-receipt", "wrong-index", "first-enrollment"} {
		t.Run(scenario, func(t *testing.T) {
			dir, provider := stagingPeer(t)
			_, requester := stagingPeer(t)
			s := mustOpen(t, dir)
			if err := s.BindPeer(ctx, provider.Public()); err != nil {
				t.Fatal(err)
			}
			now := time.Now().Unix()
			first, plan, one := signedReleaseAt(t, 1, [32]byte{}, 1, 1, now-5)
			second, _, _ := signedReleaseAt(t, 2, first.Pin().Digest, 1, 2, now-2)
			history, err := release.VerifyHistory(ctx, plan, second, first.Pin().Digest, [][]byte{one}, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if scenario != "first-enrollment" {
				if err := s.AuthorizeStaging(ctx, first, release.History{}); err != nil {
					t.Fatal(err)
				}
			}
			forHold := first
			if scenario == "fork" {
				forHold, _, _ = signedReleaseAt(t, 1, [32]byte{}, 1, 9, now-5)
			}
			hold := signedStagingHold(t, provider, requester, forHold)
			switch scenario {
			case "corrupt-receipt":
				hold.Receipt[len(hold.Receipt)-1] ^= 1
			case "wrong-index":
				hold.Slot++
			}
			if err := s.HoldLease(ctx, hold, hold.Reserved); err != nil {
				t.Fatal(err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			s = mustOpen(t, dir)
			before := stagingClock(t, s)
			if err := s.AuthorizeStaging(ctx, second, history); !errors.Is(err, ErrLeaseConflict) || before != stagingClock(t, s) {
				t.Fatal("new staging displaced an existing lease or advanced clock", err)
			}
			err = s.AuthorizeStaging(ctx, first, release.History{})
			if scenario != "resume" {
				if !errors.Is(err, ErrLeaseConflict) || before != stagingClock(t, s) {
					t.Fatal("invalid held lease accepted", err)
				}
				return
			}
			if err != nil {
				t.Fatal("matching hold prevented restart", err)
			}
			rows, err := s.HeldLeases(ctx, time.Now().UnixMilli())
			if err != nil || len(rows) != 1 || !rows[0].Equal(hold) {
				t.Fatal("staging changed the signed reservation", err)
			}
			if err := s.ReleaseLease(ctx, hold.ID, hold.Receipt, time.Now().UnixMilli()); err != nil {
				t.Fatal(err)
			}
			if err := s.AuthorizeStaging(ctx, second, history); err != nil {
				t.Fatal("released lease blocked successor", err)
			}
		})
	}
}

func TestStagingLeaseClockAndExpiry(t *testing.T) {
	ctx := t.Context()
	dir := privateDir(t)
	s := mustOpen(t, dir)
	now := time.Now()
	v, _, _ := signedReleaseAt(t, 1, [32]byte{}, 1, 1, now.Unix()-1)
	other := leaseRow(t)
	other.AcceptedMS = now.Add(-time.Minute).UnixMilli()
	other.StartsMS = now.Add(time.Minute).UnixMilli()
	other.EndsMS = now.Add(2 * time.Minute).UnixMilli()
	if err := s.HoldLease(ctx, other, other.Reserved); err != nil {
		t.Fatal(err)
	}
	if err := s.AuthorizeStaging(ctx, v, release.History{}); !errors.Is(err, ErrLeaseConflict) || stagingClock(t, s) != other.AcceptedMS {
		t.Fatal("ignored another agent's prefetch hold", err)
	}
	if err := s.ReleaseLease(ctx, other.ID, other.Receipt, other.AcceptedMS); err != nil {
		t.Fatal(err)
	}
	expired := leaseRow(t)
	expired.ID = "expired"
	expired.Slot = 2
	expired.AcceptedMS = other.AcceptedMS
	expired.StartsMS = now.Add(-30 * time.Second).UnixMilli()
	expired.EndsMS = now.Add(-5 * time.Second).UnixMilli()
	expired.OfferHash[0]++
	if err := s.HoldLease(ctx, expired, expired.Reserved); err != nil {
		t.Fatal(err)
	}
	if err := s.AuthorizeStaging(ctx, v, release.History{}); err != nil {
		t.Fatal("expired hold blocked staging", err)
	}
	if _, err := s.HeldLeases(ctx, expired.AcceptedMS); !errors.Is(err, ErrLeaseClock) {
		t.Fatal("staging failed to fence prior lease clock", err)
	}
	if rows, err := s.HeldLeases(ctx, now.Add(time.Minute).UnixMilli()); err != nil || len(rows) != 0 {
		t.Fatal("sweep", err)
	}
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, dir)
	if err := s.AuthorizeStaging(ctx, v, release.History{}); !errors.Is(err, ErrLeaseClock) {
		t.Fatal("stale clock after restart", err)
	}
	if _, err := s.db.ExecContext(ctx, "DELETE FROM provider_lease_clock"); err != nil {
		t.Fatal(err)
	}
	if err := s.AuthorizeStaging(ctx, v, release.History{}); !errors.Is(err, ErrLeaseClock) {
		t.Fatal("missing provider clock", err)
	}
}
