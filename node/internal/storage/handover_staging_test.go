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

func TestStandbyStagingReservationOnly(t *testing.T) {
	ctx := t.Context()
	dir, s, v, h, _ := standbyReceipt(t)
	slot := stagingSlot(t, h)
	history := release.History{}
	closeClean := func(s *Store) {
		t.Helper()
		if err := s.Shutdown(ctx); err != nil {
			t.Fatal(err)
		}
	}
	generation := s.Generation()
	closeClean(s)
	deny := func(candidate peer.LeaseSlot) {
		t.Helper()
		if got, err := OpenStandbyStaging(ctx, dir, v, history, candidate); got != nil || !errors.Is(err, ErrStagingSlot) {
			if got != nil {
				_ = got.Close()
			}
			t.Fatal("accepted invalid standby", err)
		}
	}
	if got, err := OpenStaging(ctx, dir, v, history, slot); got != nil || !errors.Is(err, ErrStagingSlot) {
		if got != nil {
			_ = got.Close()
		}
		t.Fatal("ordinary staging opened standby", err)
	}
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	if got, err := OpenStandbyStaging(stopped, dir, v, history, slot); got != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("canceled staging", err)
	}
	for _, change := range []func(*peer.LeaseSlot){
		func(s *peer.LeaseSlot) { s.Slot = 2 },
		func(s *peer.LeaseSlot) { s.Slot = 3 },
		func(s *peer.LeaseSlot) { s.Slot = 4 },
		func(s *peer.LeaseSlot) { s.Requester = s.Provider },
		func(s *peer.LeaseSlot) { s.StartsMS = v.Issued() * 1000 },
		func(s *peer.LeaseSlot) { s.StartsMS = time.Now().UnixMilli() },
		func(s *peer.LeaseSlot) { s.Provider = s.Requester },
		func(s *peer.LeaseSlot) { s.Requester = v.Pin().Owner },
		func(s *peer.LeaseSlot) { s.Release[0] ^= 1 },
	} {
		wrong := slot
		change(&wrong)
		deny(wrong)
	}
	open := func(recovered bool) *Store {
		t.Helper()
		got, err := OpenStandbyStaging(ctx, dir, v, history, slot)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = got.Close() })
		generation++
		if got.Generation() != generation || got.Recovered() != recovered {
			t.Fatal("wrong lifecycle transition")
		}
		return got
	}
	s = open(false)
	if err := s.HoldLease(ctx, h, h.Reserved); err != nil {
		t.Fatal(err)
	}
	checkProviderProof(t, s, h, "sealed")
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	wrong := slot
	wrong.Job = "substitute"
	deny(wrong)
	wrong = slot
	wrong.TrafficBytesPerSecond++
	deny(wrong)
	s = open(true)
	if err := s.AuthorizeStaging(ctx, v, history); err != nil {
		t.Fatal(err)
	}
	rows, err := s.HeldLeases(ctx, time.Now().UnixMilli())
	if err != nil || len(rows) != 1 || !rows[0].Equal(h) {
		t.Fatal("lost early receipt or changed capacity", err)
	}
	checkProviderProof(t, s, h, "sealed")
	if err := s.PinActivation(ctx, v.Pin(), [32]byte{99}); err != nil {
		t.Fatal(err)
	}
	closeClean(s)
	deny(slot)
}

func TestStandbyStagingRejectsDamagedReceipt(t *testing.T) {
	ctx := t.Context()
	for _, mutation := range []string{
		"DELETE FROM provider_proof",
		"UPDATE provider_proof SET status='unissued'",
		"UPDATE provider_lease SET receipt=zeroblob(32)",
		"UPDATE provider_lease SET memory_bytes=memory_bytes+1",
		"UPDATE provider_lease SET phase='released'",
	} {
		t.Run(mutation, func(t *testing.T) {
			dir, s, v, h, _ := standbyReceipt(t)
			if err := s.HoldLease(ctx, h, h.Reserved); err != nil {
				t.Fatal(err)
			}
			if _, err := s.db.ExecContext(ctx, mutation); err != nil {
				t.Fatal(err)
			}
			if err := s.Shutdown(ctx); err != nil {
				t.Fatal(err)
			}
			if got, err := OpenStandbyStaging(ctx, dir, v, release.History{}, stagingSlot(t, h)); got != nil || !errors.Is(err, ErrStagingSlot) {
				if got != nil {
					_ = got.Close()
				}
				t.Fatal("restored invalid standby", err)
			}
		})
	}
}

func TestRequesterStartupProfileCount(t *testing.T) {
	ctx := t.Context()
	for _, stage := range []string{"fixed pending", "fixed launched", "handover pending"} {
		t.Run(stage, func(t *testing.T) {
			var s *Store
			var p placementCase
			var digest [32]byte
			right, wrong := OpenRequester, OpenHandoverRequester
			if stage == "handover pending" {
				db, plan, members, _ := handoverFixture(t)
				s, p = db, plan
				var err error
				digest, err = s.LockHandover(ctx, p.caller, p.deployment, p.v, p.approval, members)
				if err != nil {
					t.Fatal(err)
				}
				right, wrong = wrong, right
			} else {
				db, plan, ids := placementFixture(t)
				s, p = db, plan
				digest = p.accept(t, s)
				if stage == "fixed launched" {
					recordPlacementLaunch(t, s, p, ids)
				}
			}
			generation := s.Generation()
			if err := s.Shutdown(ctx); err != nil {
				t.Fatal(err)
			}
			if got, err := wrong(ctx, s.dir, p.deployment, digest, p.v); got != nil || !errors.Is(err, ErrStagingSlot) || !errors.Is(err, ErrIntentConflict) {
				if got != nil {
					_ = got.Close()
				}
				t.Fatal("wrong requester profile accepted", err)
			}
			next, err := right(ctx, s.dir, p.deployment, digest, p.v)
			if err != nil {
				t.Fatal(err)
			}
			defer next.Close()
			if next.Recovered() || next.Generation() != generation+1 {
				t.Fatal("rejected profile changed lifecycle")
			}
		})
	}
}
