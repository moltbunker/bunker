//go:build darwin || linux

package storage

import (
	"errors"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/routing"
)

func TestPlacementBlocksConflictingProviderHolds(t *testing.T) {
	ctx := t.Context()
	s, p, ids := placementFixture(t)
	digest := p.accept(t, s)
	for _, m := range p.members {
		other := leaseRow(t)
		other.ID = m.Slot.ID
		other.AcceptedMS = time.Now().UnixMilli()
		other.StartsMS, other.EndsMS = other.AcceptedMS, other.AcceptedMS+10000
		if err := s.HoldLease(ctx, other, other.Reserved); !errors.Is(err, ErrLeaseConflict) {
			t.Fatal("selected ID used by another provider", err)
		}
	}
	local := p.members[0]
	slot := local.Slot
	raw, initial := placementProposal(t, ids[0], ids[0], slot)
	req, err := peer.OpenLeaseRequest(raw, ids[0].Public())
	if err != nil {
		t.Fatal(err)
	}
	hold := func(receipt []byte) LeaseRecord {
		t.Helper()
		ack, err := peer.VerifyLease(slot, raw, receipt, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return hybridRecord(slot, req.OfferHash, ack.AcceptedMS, routing.LeaseEvidence{Proposal: raw, Receipt: receipt})
	}
	l := hold(initial)
	if err := s.HoldLease(ctx, l, l.Reserved); !errors.Is(err, ErrLeaseConflict) {
		t.Fatal("accepted hybrid before staging", err)
	}
	key := LeaseIntent{Caller: p.caller, Deployment: p.deployment, LeaseID: slot.ID, PlanDigest: p.v.PlanDigest(), Endpoint: local.Endpoint}
	if _, _, err = s.StageLease(ctx, key, raw); err != nil {
		t.Fatal(err)
	}
	receipt, err := ids[0].AcceptLease(slot, raw, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	l = hold(receipt)
	changed := l
	changed.Reserved.StorageBytes--
	if err := s.HoldLease(ctx, changed, l.Reserved); !errors.Is(err, ErrLeaseConflict) {
		t.Fatal("accepted different lease debit", err)
	}
	if err := s.HoldLease(ctx, l, l.Reserved); err != nil {
		t.Fatal("matching hybrid", err)
	}
	if err := s.AuthorizePlacement(ctx, p.caller, p.deployment, digest, p.v, release.History{}); err != nil {
		t.Fatal("unable to recover a hold with a lost confirmation", err)
	}
	if err := s.ConfirmLease(ctx, key, raw, receipt); err != nil {
		t.Fatal("confirm matching hybrid", err)
	}
	if held, err := s.HeldLeases(ctx, time.Now().UnixMilli()); err != nil || len(held) != 1 || !held[0].Equal(l) {
		t.Fatal("wrong held inventory", err)
	}
	other := anotherPlacement(t, s, p, time.Unix(p.v.Expires(), 0))
	otherDigest := other.accept(t, s)
	if err := s.AuthorizePlacement(ctx, other.caller, other.deployment, otherDigest, other.v, release.History{}); !errors.Is(err, ErrLeaseConflict) {
		t.Fatal("a different deployment inherited a hold on the same release", err)
	}
	if err := s.AuthorizePlacement(ctx, p.caller, p.deployment, digest, p.v, release.History{}); err != nil {
		t.Fatal("unable to retry the original confirmed placement", err)
	}
}
