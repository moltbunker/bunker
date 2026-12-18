//go:build darwin || linux

package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/profile"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/routing"
)

func handoverFixture(t *testing.T) (*Store, placementCase, [4]routing.SelectionMember, [4]*peer.Identity) {
	t.Helper()
	s, p, initial := coldPlacementFixture(t)
	dir, err := profile.Open(privateDir(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dir.Close() })
	d, err := peer.LoadOrCreate(dir.Dir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	members := [4]routing.SelectionMember{p.members[0], p.members[1], p.members[2], p.members[0]}
	cut := time.Now().Add(time.Minute).UnixMilli()
	members[0].Slot.EndsMS = cut
	members[3].Slot.Provider = [32]byte(d.Public())
	members[3].Slot.StartsMS = cut
	members[3].Slot.Job = "job-spare"
	members[3].Slot.ID = "lease-spare"
	members[3].Endpoint = sha256.Sum256([]byte("standby listener"))
	return s, p, members, [4]*peer.Identity{initial[0], initial[1], initial[2], d}
}

func TestHandoverLockRestart(t *testing.T) {
	s, p, members, ids := handoverFixture(t)
	ctx := t.Context()
	want, err := routing.SelectHandover(p.v, p.deployment, members)
	if err != nil {
		t.Fatal(err)
	}
	lock := func(ctx context.Context, caller string) ([32]byte, error) {
		return s.LockHandover(ctx, caller, p.deployment, p.v, p.approval, members)
	}
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := lock(stopped, p.caller); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := lock(ctx, "desktop-"+p.caller[4:]); err == nil {
		t.Fatal("desktop locked standby")
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if got, err := lock(ctx, p.caller); err != nil || got != want {
				t.Error("concurrent lock", err)
			}
		})
	}
	wg.Wait()
	if got, err := s.LoadHandover(ctx, p.deployment, want, p.v); err != nil || got != members {
		t.Fatal("cold load", err)
	}

	if _, err := s.LoadPlacement(ctx, p.deployment, want, p.v); err == nil {
		t.Fatal("fixed load exposed standby prefix")
	}
	p.deny(t, s)
	if s.CheckPlacement(ctx, p.caller, p.deployment, want, p.v) == nil {
		t.Fatal("lock authorized a dial")
	}
	if err := s.AuthorizePlacement(ctx, p.caller, p.deployment, want, p.v, release.History{}); err != nil {
		t.Fatal(err)
	}
	var idsInOrder []string
	for i, m := range members {
		key := LeaseIntent{Caller: p.caller, Deployment: p.deployment, PlanDigest: p.v.PlanDigest(), LeaseID: m.Slot.ID, Endpoint: m.Endpoint}
		proposal, receipt := placementProposal(t, ids[0], ids[i], m.Slot)
		if _, _, err := s.StageLease(ctx, key, proposal); err != nil {
			t.Fatal("stage", i, err)
		}
		if i == 3 {
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			s = mustOpen(t, s.dir)
			if !s.Recovered() {
				t.Fatal("fixture requires unclean restart")
			}
			if got, err := s.LoadHandover(ctx, p.deployment, want, p.v); err != nil || got != members {
				t.Fatal("partial recovery", err)
			}
			if got, err := lock(ctx, p.caller); err != nil || got != want {
				t.Fatal("repeated lock", err)
			}
			bad := key
			bad.Endpoint = members[0].Endpoint
			if _, _, err := s.StageLease(ctx, bad, nil); err == nil {
				t.Fatal("A endpoint accepted for D")
			}
			if err := s.ConfirmLease(ctx, bad, proposal, receipt); err == nil {
				t.Fatal("foreign confirmation")
			}
			if raw, ack, err := s.StageLease(ctx, key, nil); err != nil || !bytes.Equal(raw, proposal) || len(ack) > 0 {
				t.Fatal("lost unconfirmed proposal", err)
			}
		}
		for range 2 {
			if err := s.ConfirmLease(ctx, key, proposal, receipt); err != nil {
				t.Fatal("confirm", i, err)
			}
		}
		idsInOrder = append(idsInOrder, m.Slot.ID)
	}
	intent, err := s.InspectIntent(ctx, p.caller, p.deployment)
	if err != nil || !slices.Equal(intent.Leases, idsInOrder) || intent.Revision != 5 {
		t.Fatal("lost or duplicated reservation", err, intent.Leases)
	}
	if _, err := s.db.ExecContext(ctx, "DELETE FROM placement_slot WHERE ordinal=4"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LoadHandover(ctx, p.deployment, want, p.v); err == nil {
		t.Fatal("missing D ordinal")
	}
	if _, err := lock(ctx, p.caller); err == nil {
		t.Fatal("repaired inconsistent lock by retry")
	}
}

func TestHandoverLockConflictingFourthID(t *testing.T) {
	s, p, members, _ := handoverFixture(t)
	ctx := t.Context()
	if _, err := s.LockHandover(ctx, p.caller, p.deployment, p.v, p.approval, members); err != nil {
		t.Fatal(err)
	}
	if _, err := s.BeginIntent(ctx, p.caller, "second", p.v.PlanDigest(), placementApprovalID(p.approval)); !errors.Is(err, ErrIntentConflict) {
		t.Fatal("replayed plan approval", err)
	}
	owner := placementOwner()
	defer clear(owner)
	approval, err := records.SignPlan(owner, p.v.Pin().Network, p.v.PlanDigest(), time.Unix(p.v.Expires()+61, 0))
	if err != nil {
		t.Fatal(err)
	}
	p.approval = approval
	intent, err := s.BeginIntent(ctx, p.caller, "second", p.v.PlanDigest(), placementApprovalID(p.approval))
	if err != nil {
		t.Fatal(err)
	}
	for i := range members {
		members[i].Slot.Deployment = intent.ID
		if i != 3 {
			members[i].Slot.ID = fmt.Sprintf("second-%d", i)
		}
	}
	before := stagingClock(t, s)
	if _, err := s.LockHandover(ctx, p.caller, intent.ID, p.v, p.approval, members); !errors.Is(err, ErrIntentConflict) {
		t.Fatal("reused standby lease id", err)
	}
	var count int
	if err := s.db.QueryRowContext(ctx, "SELECT (SELECT COUNT(*) FROM placement_selection WHERE deployment_id=?)+(SELECT COUNT(*) FROM placement_slot WHERE deployment_id=?)", intent.ID, intent.ID).Scan(&count); err != nil || count != 0 || stagingClock(t, s) != before {
		t.Fatal("partial selection", count, err)
	}
	members[3].Slot.ID = "second-spare"
	if _, err := s.LockHandover(ctx, p.caller, intent.ID, p.v, p.approval, members); err != nil {
		t.Fatal("could not reuse rolled-back slots", err)
	}
}
