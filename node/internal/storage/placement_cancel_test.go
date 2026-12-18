//go:build darwin || linux

package storage

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/storage/statedb"
)

// Stage the real signed local request. The provider and requester receipts
// commit separately, so tests can stop at either side of the crash window.
func stageHybrid(t *testing.T, s *Store, p placementCase, id *peer.Identity) (LeaseIntent, LeaseRecord) {
	t.Helper()
	ctx := t.Context()
	p.accept(t, s)
	local := p.members[0]
	slot := local.Slot
	k := LeaseIntent{Caller: p.caller, Deployment: p.deployment, LeaseID: slot.ID, PlanDigest: p.v.PlanDigest(), Endpoint: local.Endpoint}
	raw, _ := placementProposal(t, id, id, slot)
	if _, _, err := s.StageLease(ctx, k, raw); err != nil {
		t.Fatal(err)
	}
	request, err := peer.OpenLeaseRequest(raw, id.Public())
	if err != nil {
		t.Fatal(err)
	}
	accepted := time.Now()
	receipt, err := id.AcceptLease(slot, raw, accepted)
	if err != nil {
		t.Fatal(err)
	}
	return k, hybridRecord(slot, request.OfferHash, accepted.UnixMilli(), routing.LeaseEvidence{Proposal: raw, Receipt: receipt})
}

func requireProviderPhase(t *testing.T, s *Store, l LeaseRecord, phase string) {
	t.Helper()
	row, err := statedb.New(s.db).GetProviderLease(t.Context(), l.ID)
	if err != nil || row.Phase != phase || !bytes.Equal(row.Receipt, l.Receipt) || !bytes.Equal(row.Proposal, l.Proposal) {
		t.Fatal("wrong durable hold or terminal history", phase, err)
	}
}

func TestPlacementCancelReconcilesLocalHold(t *testing.T) {
	for _, mode := range []string{"accepted", "confirmed", "legacy", "prefetch", "expired-plan"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			s, p, ids := placementFixture(t)
			if mode == "prefetch" {
				p.members[0].Slot.StartsMS = time.Now().Add(time.Minute).UnixMilli()
			}
			expiry := time.Unix(time.Now().Unix()+3, 0)
			if mode == "expired-plan" {
				p = anotherPlacement(t, s, p, expiry)
			}
			k, held := stageHybrid(t, s, p, ids[0])
			if err := s.HoldLease(ctx, held, held.Reserved); err != nil {
				t.Fatal(err)
			}
			if mode != "accepted" {
				if err := s.ConfirmLease(ctx, k, held.Proposal, held.Receipt); err != nil {
					t.Fatal(err)
				}
			}
			remote := p.members[1]
			r := LeaseIntent{Caller: p.caller, Deployment: p.deployment, LeaseID: remote.Slot.ID, Endpoint: remote.Endpoint, PlanDigest: p.v.PlanDigest()}
			proposal, receipt := placementProposal(t, ids[0], ids[1], remote.Slot)
			if _, _, err := s.StageLease(ctx, r, proposal); err != nil {
				t.Fatal(err)
			}
			if err := s.ConfirmLease(ctx, r, proposal, receipt); err != nil {
				t.Fatal(err)
			}
			want, err := s.InspectIntent(ctx, k.Caller, k.Deployment)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "legacy" {
				count, err := statedb.New(s.db).CancelDeployment(ctx, statedb.CancelDeploymentParams{
					Caller: k.Caller, DeploymentID: k.Deployment, Revision: int64(want.Revision),
				})
				if err != nil || count != 1 {
					t.Fatal("set legacy state", err)
				}
			}
			if mode == "expired-plan" {
				select {
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				case <-time.After(time.Until(expiry)):
				}
				pin := p.v.Pin()
				if !errors.Is(records.VerifyPlan(p.approval, pin.Owner[:], pin.Network, p.v.PlanDigest(), time.Now()), records.ErrExpired) {
					t.Fatal("expected expired plan")
				}
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			s = mustOpen(t, s.dir)
			if !s.Recovered() {
				t.Fatal("expected crash recovery")
			}
			if _, err := s.CancelIntent(ctx, "another", k.Deployment); !errors.Is(err, ErrIntentMissing) {
				t.Fatal("wrong caller", err)
			}
			requireProviderPhase(t, s, held, "held")
			want.Phase, want.Revision = IntentCancelled, want.Revision+1
			for range 2 {
				got, err := s.CancelIntent(ctx, k.Caller, k.Deployment)
				if err != nil || !reflect.DeepEqual(got, want) {
					t.Fatal("cancellation lost or changed intent links", err)
				}
				requireProviderPhase(t, s, held, "released")
			}
			record, err := statedb.New(s.db).GetRequesterLease(ctx, statedb.GetRequesterLeaseParams{DeploymentID: r.Deployment, LeaseID: r.LeaseID})
			if err != nil || !bytes.Equal(record.Proposal, proposal) || !bytes.Equal(record.Receipt, receipt) {
				t.Fatal("cancellation altered a remote record", err)
			}
			if err := s.ConfirmLease(ctx, k, held.Proposal, held.Receipt); !errors.Is(err, ErrIntentConflict) {
				t.Fatal("late local acknowledgment revived a cancelled intent", err)
			}
			if err := s.HoldLease(ctx, held, held.Reserved); err == nil {
				t.Fatal("signed hold replay succeeded")
			}
		})
	}
}

func TestPlacementCancelLeavesOtherReservationsAlone(t *testing.T) {
	for _, mode := range []string{"another", "prepared", "committed", "activation", "released", "expired"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			s, p, ids := placementFixture(t)
			_, held := stageHybrid(t, s, p, ids[0])
			if err := s.HoldLease(ctx, held, held.Reserved); err != nil {
				t.Fatal(err)
			}
			var err error
			phase := "held"
			q := statedb.New(s.db)
			switch mode {
			case "another":
				p = anotherPlacement(t, s, p, time.Unix(p.v.Expires(), 0))
				p.accept(t, s)
			case "prepared":
				err = q.SaveLaunchProposal(ctx, statedb.SaveLaunchProposalParams{DeploymentID: p.deployment, Digest: bytes.Repeat([]byte{1}, 32), Schedule: []byte{1}})
			case "committed":
				err = q.RecordLaunch(ctx, statedb.RecordLaunchParams{DeploymentID: p.deployment, Envelope: []byte{1}})
			case "activation":
				err = s.PinActivation(ctx, p.v.Pin(), [32]byte{3})
			case "released":
				phase = "released"
				err = s.ReleaseLease(ctx, held.ID, held.Receipt, time.Now().UnixMilli())
			case "expired":
				phase = "expired"
				_, err = s.HeldLeases(ctx, held.EndsMS)
			}
			if err != nil {
				t.Fatal(err)
			}
			before := stagingClock(t, s)
			if got, err := s.CancelIntent(ctx, p.caller, p.deployment); err != nil || got.Phase != IntentCancelled {
				t.Fatal("cancellation", err)
			}
			requireProviderPhase(t, s, held, phase)
			if before != stagingClock(t, s) {
				t.Fatal("unrelated hold changed the lease clock")
			}
		})
	}
}

func TestPlacementCancelRollsBackOnMismatch(t *testing.T) {
	for _, fault := range []string{
		"UPDATE provider_lease SET storage_bytes=storage_bytes-1",
		"UPDATE provider_lease SET slot=2",
		"UPDATE provider_lease SET receipt=x'01'",
		"UPDATE provider_lease SET provider=randomblob(32)",
		"UPDATE requester_lease SET proposal=x'01'",
		"UPDATE requester_lease SET receipt=NULL",
		"UPDATE requester_lease SET receipt=x'01'",
		"DELETE FROM requester_lease",
		"DELETE FROM placement_slot",
		"UPDATE placement_slot SET lease_id='substituted' WHERE ordinal=1",
		"UPDATE control_credentials SET cli_pin=randomblob(32)",
		"UPDATE peer_pin SET public_key=randomblob(32)",
		"UPDATE provider_lease_clock SET observed_ms=observed_ms+60000",
		"CREATE TRIGGER refuse_release BEFORE UPDATE OF phase ON provider_lease BEGIN SELECT RAISE(IGNORE); END",
	} {
		t.Run(fault, func(t *testing.T) {
			ctx := t.Context()
			s, p, ids := placementFixture(t)
			k, held := stageHybrid(t, s, p, ids[0])
			if err := s.HoldLease(ctx, held, held.Reserved); err != nil {
				t.Fatal(err)
			}
			if err := s.ConfirmLease(ctx, k, held.Proposal, held.Receipt); err != nil {
				t.Fatal(err)
			}
			if _, err := s.db.ExecContext(ctx, fault); err != nil {
				t.Fatal(err)
			}
			before := stagingClock(t, s)
			if got, err := s.CancelIntent(ctx, k.Caller, k.Deployment); err == nil || got.ID != "" {
				t.Fatal("unsafe or partial cancellation", err)
			}
			want, err := s.InspectIntent(ctx, k.Caller, k.Deployment)
			if err != nil || want.Phase != IntentPending || want.Revision != 2 || stagingClock(t, s) != before {
				t.Fatal("failed cancellation escaped rollback", err)
			}
			row, err := statedb.New(s.db).GetProviderLease(ctx, held.ID)
			if err != nil || row.Phase != "held" {
				t.Fatal("failure modified the local hold", err)
			}
		})
	}
}

func TestPlacementCancelRacesConfirmation(t *testing.T) {
	ctx := t.Context()
	s, p, ids := placementFixture(t)
	k, held := stageHybrid(t, s, p, ids[0])
	if err := s.HoldLease(ctx, held, held.Reserved); err != nil {
		t.Fatal(err)
	}
	stopped, stop := context.WithCancel(ctx)
	stop()
	if _, err := s.CancelIntent(stopped, k.Caller, k.Deployment); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled caller changed intent", err)
	}
	requireProviderPhase(t, s, held, "held")
	var group sync.WaitGroup
	var confirm error
	start := make(chan struct{})
	group.Go(func() {
		<-start
		confirm = s.ConfirmLease(ctx, k, held.Proposal, held.Receipt)
	})
	var results [8]Intent
	for i := range results {
		group.Go(func() {
			<-start
			intent, err := s.CancelIntent(ctx, k.Caller, k.Deployment)
			if err != nil {
				t.Error(err)
			}
			results[i] = intent
		})
	}
	close(start)
	group.Wait()
	if confirm != nil && !errors.Is(confirm, ErrIntentConflict) {
		t.Fatal("confirmation race", confirm)
	}
	for _, got := range results {
		if got.Phase != IntentCancelled || !reflect.DeepEqual(got, results[0]) || (confirm == nil) != (len(got.Leases) == 1) {
			t.Fatal("inconsistent cancellation decision")
		}
	}
	requireProviderPhase(t, s, held, "released")
}
