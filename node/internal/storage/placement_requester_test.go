//go:build darwin || linux

package storage

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"bunker.local/node/internal/records"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/routing"
)

func (p placementCase) rejectRequester(t *testing.T, s *Store, digest [32]byte) {
	t.Helper()
	ctx := t.Context()
	before := stagingClock(t, s)
	if got, err := s.LoadPlacement(ctx, p.deployment, digest, p.v); err == nil || got != [3]routing.SelectionMember{} {
		t.Fatal("returned an unusable placement", err)
	}
	for _, err := range []error{
		s.AuthorizePlacement(ctx, p.caller, p.deployment, digest, p.v, release.History{}),
		s.CheckPlacement(ctx, p.caller, p.deployment, digest, p.v),
	} {
		if err == nil || errors.Is(err, ErrProposalMissing) {
			t.Fatal("a rejected placement permitted new work", err)
		}
	}
	if stagingClock(t, s) != before {
		t.Fatal("failed admission advanced the clock")
	}
}

func TestPlacementRequesterColdEnrollmentAndRestart(t *testing.T) {
	s, p, _ := coldPlacementFixture(t)
	ctx := t.Context()
	digest, err := routing.SelectPlacement(p.v, p.deployment, p.members)
	if err != nil {
		t.Fatal(err)
	}
	p.rejectRequester(t, s, digest)
	p.accept(t, s)
	changed := digest
	changed[0] ^= 1
	p.rejectRequester(t, s, changed)
	p.rejectRequester(t, s, [32]byte{})
	other := p
	other.v = placementRelease(t, 1, [32]byte{}, p.v.Issued()+1)
	other.rejectRequester(t, s, digest)
	other.deployment, other.v = "dep-00000000000000000000000000000000", p.v
	other.rejectRequester(t, s, digest)

	before := stagingClock(t, s)
	got, err := s.LoadPlacement(ctx, p.deployment, digest, p.v)
	if err != nil || got != p.members {
		t.Fatal("could not load the cold selection", err)
	}
	if err := s.CheckPlacement(ctx, p.caller, p.deployment, digest, p.v); err == nil {
		t.Fatal("cold inspection authorized a dial")
	}
	for _, wrong := range []string{"", "cli-" + placementApprovalID(nil), "desktop-" + p.caller[4:]} {
		if s.AuthorizePlacement(ctx, wrong, p.deployment, digest, p.v, release.History{}) == nil {
			t.Fatal("a different caller enrolled a release")
		}
	}
	stopped, stop := context.WithCancel(ctx)
	stop()
	if _, err := s.LoadPlacement(stopped, p.deployment, digest, p.v); !errors.Is(err, context.Canceled) {
		t.Fatal("cold load lost cancellation", err)
	}
	if err := s.AuthorizePlacement(stopped, p.caller, p.deployment, digest, p.v, release.History{}); !errors.Is(err, context.Canceled) {
		t.Fatal("placement enrollment lost cancellation", err)
	}
	if err := s.CheckPlacement(stopped, p.caller, p.deployment, digest, p.v); !errors.Is(err, context.Canceled) {
		t.Fatal("placement check lost cancellation", err)
	}
	if stagingClock(t, s) != before || s.CheckRelease(ctx, p.v.Pin()) == nil {
		t.Fatal("preflight or refusal installed a head or changed the clock")
	}

	var group sync.WaitGroup
	for range 6 {
		group.Go(func() {
			if err := s.AuthorizePlacement(ctx, p.caller, p.deployment, digest, p.v, release.History{}); err != nil {
				t.Error("concurrent requester authorization", err)
			}
		})
	}
	group.Wait()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, s.dir)
	if !s.Recovered() || s.CheckRelease(ctx, p.v.Pin()) != nil {
		t.Fatal("lost staging checkpoint after restart")
	}
	if err := s.CheckPlacement(ctx, p.caller, p.deployment, digest, p.v); err != nil {
		t.Fatal("original selection cannot dial", err)
	}
	if err := s.CheckPlacement(ctx, "desktop-"+p.caller[4:], p.deployment, digest, p.v); err == nil {
		t.Fatal("desktop role authorized a dial")
	}
	if err := s.AuthorizePlacement(ctx, p.caller, p.deployment, digest, p.v, release.History{}); err != nil {
		t.Fatal("failed to retry authorization", err)
	}
	i, err := s.InspectIntent(ctx, p.caller, p.deployment)
	if err != nil || i.Revision != 1 || len(i.Leases) != 0 || s.CheckActivation(ctx, p.v.Pin(), digest) == nil {
		t.Fatal("a placement authorization reserved or activated work", err)
	}
}

func TestPlacementRequesterSuccessorRollsBackOnFailedRecheck(t *testing.T) {
	s, p, _ := placementFixture(t)
	ctx := t.Context()
	first, plan, signed := signedPlacementRelease(t, 1, [32]byte{}, p.v.Issued())
	p.v = placementRelease(t, 2, first.Pin().Digest, first.Issued()+1)
	history, err := release.VerifyHistory(ctx, plan, p.v, first.Pin().Digest, [][]byte{signed}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for i := range p.members {
		slot := &p.members[i].Slot
		slot.Generation, slot.Release, slot.StartsMS = 2, p.v.Pin().Digest, p.v.Issued()*1000
	}
	digest := p.accept(t, s)
	if got, err := s.LoadPlacement(ctx, p.deployment, digest, p.v); err != nil || got != p.members {
		t.Fatal("cannot inspect immediate successor", err)
	}
	if err := s.CheckPlacement(ctx, p.caller, p.deployment, digest, p.v); err == nil {
		t.Fatal("a prior head authorized the new release")
	}
	attempt := func(h release.History) error {
		return s.AuthorizePlacement(ctx, p.caller, p.deployment, digest, p.v, h)
	}
	if !errors.Is(attempt(release.History{}), release.ErrInvalid) {
		t.Fatal("missing history advanced the checkpoint")
	}

	// Simulate damaged state between the staging write and final recheck.
	before := stagingClock(t, s)
	if _, err := s.db.ExecContext(ctx, "CREATE TRIGGER damage_choice AFTER UPDATE OF generation ON release_head BEGIN DELETE FROM placement_slot WHERE ordinal=2; END"); err != nil {
		t.Fatal(err)
	}
	if err := attempt(history); !errors.Is(err, ErrState) {
		t.Fatal("staging committed with an incomplete choice", err)
	}
	if stagingClock(t, s) != before || s.CheckRelease(ctx, first.Pin()) != nil {
		t.Fatal("staging failure did not roll back the clock and prior head")
	}
	if _, err := s.db.ExecContext(ctx, "DROP TRIGGER damage_choice"); err != nil {
		t.Fatal(err)
	}
	if err := attempt(history); err != nil {
		t.Fatal("missing slot after rollback", err)
	}
	if !errors.Is(attempt(release.History{}), release.ErrInvalid) || attempt(history) != nil ||
		s.CheckPlacement(ctx, p.caller, p.deployment, digest, p.v) != nil {
		t.Fatal("retry must validate history again and keep the exact live head")
	}
}

func TestPlacementRequesterRefusesStaleAuthority(t *testing.T) {
	for _, fault := range []string{"peer", "cli", "plan", "cancelled", "clock", "reset-clock", "revoked", "superseded", "activation", "launch", "members", "claim"} {
		t.Run(fault, func(t *testing.T) {
			ctx := t.Context()
			s, p, ids := placementFixture(t)
			digest := p.accept(t, s)
			var err error
			switch fault {
			case "peer":
				_, err = s.db.ExecContext(ctx, "UPDATE peer_pin SET public_key=?", []byte(ids[2].Public()))
			case "cli":
				_, err = s.db.ExecContext(ctx, "UPDATE control_credentials SET cli_pin=randomblob(32)")
			case "plan":
				// Replace both the envelope and fingerprint with matching
				// values. The independent live authorization must still fail.
				owner := placementOwner()
				defer clear(owner)
				expired, e := records.SignPlan(owner, p.v.Pin().Network, p.v.PlanDigest(), time.Unix(p.v.Issued()+1, 0))
				if e != nil {
					t.Fatal(e)
				}
				if _, e = s.db.ExecContext(ctx, "UPDATE deployment_intent SET approval_id=?", placementApprovalID(expired)); e != nil {
					t.Fatal(e)
				}
				_, err = s.db.ExecContext(ctx, "UPDATE placement_selection SET plan_approval=?", expired)
			case "cancelled":
				_, err = s.CancelIntent(ctx, p.caller, p.deployment)
			case "clock":
				_, err = s.HeldLeases(ctx, time.Now().Add(time.Minute).UnixMilli())
			case "reset-clock":
				_, err = s.db.ExecContext(ctx, "UPDATE provider_lease_clock SET observed_ms=0")
			case "revoked":
				err = s.RevokeRelease(ctx, p.v.Pin())
			case "superseded":
				err = s.AuthorizeRelease(ctx, placementRelease(t, 2, p.v.Pin().Digest, p.v.Issued()+1))
			case "activation":
				err = s.PinActivation(ctx, p.v.Pin(), [32]byte{3})
			case "launch":
				_, err = s.db.ExecContext(ctx, "INSERT INTO launch(deployment_id, envelope) VALUES (?,?)", p.deployment, []byte{1})
			case "members":
				_, err = s.db.ExecContext(ctx, "UPDATE placement_selection SET members=?", []byte{1})
			case "claim":
				_, err = s.db.ExecContext(ctx, "DELETE FROM placement_slot WHERE ordinal=1")
			}
			if err != nil {
				t.Fatal(err)
			}
			p.rejectRequester(t, s, digest)
		})
	}
}

func TestPlacementRequesterMissingProposalIsDistinct(t *testing.T) {
	s, p, ids := coldPlacementFixture(t)
	ctx := t.Context()
	member := p.members[1]
	k := LeaseIntent{Caller: p.caller, Deployment: p.deployment, LeaseID: member.Slot.ID, Endpoint: member.Endpoint, PlanDigest: p.v.PlanDigest()}
	checkMissing := func(key LeaseIntent, want bool) {
		t.Helper()
		raw, receipt, err := s.StageLease(ctx, key, nil)
		if raw != nil || receipt != nil || err == nil || errors.Is(err, ErrProposalMissing) != want {
			t.Fatal("incorrect offer eligibility", want, err)
		}
	}
	checkMissing(k, false)
	digest := p.accept(t, s)
	checkMissing(k, false)
	if err := s.AuthorizePlacement(ctx, p.caller, p.deployment, digest, p.v, release.History{}); err != nil {
		t.Fatal(err)
	}
	checkMissing(k, true)
	wrong := k
	wrong.Caller = "unpaired"
	checkMissing(wrong, false)
	wrong = k
	wrong.Endpoint = p.members[2].Endpoint
	checkMissing(wrong, false)
	wrong = k
	wrong.LeaseID = "unused"
	checkMissing(wrong, false)

	raw, receipt := placementProposal(t, ids[0], ids[1], member.Slot)
	if _, _, err := s.StageLease(ctx, k, raw); err != nil {
		t.Fatal(err)
	}
	if got, ack, err := s.StageLease(ctx, k, nil); err != nil || !bytes.Equal(got, raw) || len(ack) != 0 {
		t.Fatal("staged proposal treated as a fresh offer", err)
	}
	if err := s.ConfirmLease(ctx, k, raw, receipt); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, "DELETE FROM release_head"); err != nil {
		t.Fatal(err)
	}
	p.rejectRequester(t, s, digest)
	if err := s.AuthorizeRelease(ctx, p.v); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, "DELETE FROM requester_lease WHERE lease_id=?", k.LeaseID); err != nil {
		t.Fatal(err)
	}
	checkMissing(k, false)
}

func TestPlacementRequesterPreparedScheduleRetry(t *testing.T) {
	ctx := t.Context()
	s, p, ids := placementFixture(t)
	digest := p.accept(t, s)
	recordPlacementLaunch(t, s, p, ids)
	p.rejectRequester(t, s, digest)
	// Restore the preceding phase with an unsigned schedule and all
	// original proposals. Fresh proofs can still be collected on retry.
	if _, err := s.db.ExecContext(ctx, "DELETE FROM launch"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, "UPDATE release_head SET activation=NULL"); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckPlacement(ctx, p.caller, p.deployment, digest, p.v); err != nil {
		t.Fatal("prepared schedule blocked an exact retry", err)
	}
}
