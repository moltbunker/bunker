//go:build darwin || linux

package storage

import (
	"context"
	"errors"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/release"
)

func stagingSlot(t *testing.T, h LeaseRecord) peer.LeaseSlot {
	t.Helper()
	req, err := peer.OpenLeaseRequest(h.Proposal, h.Requester[:])
	if err != nil {
		t.Fatal(err)
	}
	return req.Slot
}

func TestStagingSlotHistory(t *testing.T) {
	ctx := t.Context()
	dir, provider := stagingPeer(t)
	_, requester := stagingPeer(t)
	s := mustOpen(t, dir)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	refuse := func(v release.Verified, slot peer.LeaseSlot) {
		t.Helper()
		if err := checkStagingSlot(ctx, s.db, v, slot); !errors.Is(err, ErrLeaseConflict) {
			t.Fatal("wanted a slot conflict", err)
		}
	}
	check(s.BindPeer(ctx, provider.Public()))
	now := time.Now().Unix()
	first, plan, approval := signedReleaseAt(t, 1, [32]byte{}, 1, 1, now-5)
	second, _, _ := signedReleaseAt(t, 2, first.Pin().Digest, 1, 2, now-2)
	history, err := release.VerifyHistory(ctx, plan, second, first.Pin().Digest, [][]byte{approval}, time.Now())
	check(err)
	check(s.AuthorizeStaging(ctx, first, release.History{}))
	h := signedStagingHold(t, provider, requester, first)
	slot := stagingSlot(t, h)
	before := stagingClock(t, s)
	check(checkStagingSlot(ctx, s.db, first, slot))
	if stagingClock(t, s) != before {
		t.Fatal("preflight changed lease clock")
	}
	check(s.HoldLease(ctx, h, h.Reserved))
	check(s.Shutdown(ctx))
	s = mustOpen(t, dir)
	check(checkStagingSlot(ctx, s.db, first, slot))
	changed := slot
	changed.TrafficBytesPerSecond++
	refuse(first, changed)
	next := slot
	next.ID, next.Job = "next-lease", "next-job"
	next.Generation, next.Release = second.Pin().Generation, second.Pin().Digest
	refuse(second, next) // overlapping active reservation
	check(s.ReleaseLease(ctx, h.ID, h.Receipt, time.Now().UnixMilli()))
	check(s.Shutdown(ctx))
	s = mustOpen(t, dir)
	refuse(first, slot)
	renamed := slot
	renamed.ID, renamed.Job = next.ID, next.Job
	refuse(first, renamed) // same generation, different lease and job
	renamed.Slot = 3
	check(checkStagingSlot(ctx, s.db, first, renamed))
	renamed.ID = slot.ID
	refuse(first, renamed) // lease ID cannot be reassigned to another slot
	renamed.ID, renamed.Job = next.ID, slot.Job
	refuse(first, renamed) // permanent requester/job constraint
	other := placementRelease(t, 1, [32]byte{}, now-10)
	different := slot
	different.Agent, different.Release = other.Pin().Agent, other.Pin().Digest
	different.ID, different.Job = next.ID, next.Job
	check(checkStagingSlot(ctx, s.db, other, different))
	different.ID = slot.ID
	refuse(other, different)

	check(checkStagingSlot(ctx, s.db, second, next))
	check(s.AuthorizeStaging(ctx, second, history))
	check(checkStagingSlot(ctx, s.db, second, next))
}

func TestStagingSlotRejectsStaleAndCorruptHolds(t *testing.T) {
	for _, tc := range []struct{ name, change string }{
		{"expired", "UPDATE provider_lease SET phase='expired'"},
		{"higher", "UPDATE provider_lease SET phase='released',generation=generation+1"},
		{"proposal", "UPDATE provider_lease SET proposal=zeroblob(32)"},
		{"receipt", "UPDATE provider_lease SET receipt=zeroblob(32)"},
		{"debit", "UPDATE provider_lease SET memory_bytes=memory_bytes+1"},
		{"index", "UPDATE provider_lease SET starts_ms=starts_ms+1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			_, s, v, h, _ := prefetchFixture(t)
			slot := stagingSlot(t, h)
			if _, err := s.db.ExecContext(ctx, tc.change); err != nil {
				t.Fatal(err)
			}
			if tc.name == "higher" {
				slot.ID, slot.Job = "other-lease", "other-job"
			}
			if err := checkStagingSlot(ctx, s.db, v, slot); err == nil {
				t.Fatal("accepted unusable slot")
			}
		})
	}
}

func TestStagingSlotScope(t *testing.T) {
	ctx := t.Context()
	s, p, _ := placementFixture(t)
	slot := p.members[1].Slot
	slot.Provider, slot.Requester = slot.Requester, slot.Provider
	if err := checkStagingSlot(ctx, s.db, p.v, slot); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*peer.LeaseSlot){
		func(r *peer.LeaseSlot) { r.Slot = 1 },
		func(r *peer.LeaseSlot) { r.Slot = 4 },
		func(r *peer.LeaseSlot) { r.Provider = p.members[2].Slot.Provider },
		func(r *peer.LeaseSlot) { r.Requester = r.Provider },
		func(r *peer.LeaseSlot) { r.Requester = p.v.Pin().Owner },
		func(r *peer.LeaseSlot) { r.Agent[0] ^= 1 },
		func(r *peer.LeaseSlot) { r.Release[0] ^= 1 },
		func(r *peer.LeaseSlot) { r.Generation++ },
		func(r *peer.LeaseSlot) { r.StartsMS-- },
		func(r *peer.LeaseSlot) { r.EndsMS++ },
		func(r *peer.LeaseSlot) { r.StorageBytes-- },
	} {
		wrong := slot
		change(&wrong)
		if err := checkStagingSlot(ctx, s.db, p.v, wrong); !errors.Is(err, ErrLeaseConflict) {
			t.Fatal("accepted mismatched slot", err)
		}
	}
	p.accept(t, s)
	if err := checkStagingSlot(ctx, s.db, p.v, slot); !errors.Is(err, ErrLeaseConflict) {
		t.Fatal("accepted selected lease ID", err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := checkStagingSlot(cancelled, s.db, p.v, slot); !errors.Is(err, context.Canceled) {
		t.Fatal("lost cancellation", err)
	}
}

func TestStagingSlotRefusalPreservesLifecycle(t *testing.T) {
	for _, clean := range []bool{false, true} {
		name := "dirty"
		if clean {
			name = "clean"
		}
		t.Run(name, func(t *testing.T) {
			dir, s, v, h, _ := prefetchFixture(t)
			slot := stagingSlot(t, h)
			if err := s.ReleaseLease(t.Context(), h.ID, h.Receipt, h.AcceptedMS); err != nil {
				t.Fatal(err)
			}
			before := s.Generation()
			if clean {
				if err := s.Shutdown(t.Context()); err != nil {
					t.Fatal(err)
				}
			} else if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			if opened, err := OpenStaging(t.Context(), dir, v, release.History{}, slot); opened != nil || !errors.Is(err, ErrStagingSlot) || !errors.Is(err, ErrLeaseConflict) {
				t.Fatal("stale staging boot", err)
			}
			next, err := OpenExisting(t.Context(), dir)
			if err != nil {
				t.Fatal(err)
			}
			defer next.Close()
			if next.Generation() != before+1 || next.Recovered() == clean {
				t.Fatal("rejected staging changed lifecycle")
			}
		})
	}
}
