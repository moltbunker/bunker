//go:build darwin || linux

package storage

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"bunker.local/node/internal/release"
	"bunker.local/node/internal/routing"
)

func (p placementCase) checkCommitted(t *testing.T, s *Store, selection [32]byte, a placementLaunch) {
	t.Helper()
	caller, members, activation, raw, err := s.LoadCommittedPlacement(t.Context(), p.deployment, selection, p.v)
	if err != nil || caller != p.caller || members != p.members || activation != a.digest || !bytes.Equal(raw, a.signed) {
		t.Fatal("lost the exact committed placement", err)
	}
	clear(raw)
}

func (p placementCase) rejectCommitted(t *testing.T, ctx context.Context, s *Store, selection [32]byte) error {
	t.Helper()
	caller, members, activation, raw, err := s.LoadCommittedPlacement(ctx, p.deployment, selection, p.v)
	if err == nil || caller != "" || members != [3]routing.SelectionMember{} || activation != [32]byte{} || raw != nil {
		t.Fatal("rejected recovery returned journal data", err)
	}
	return err
}

func TestLoadCommittedPlacementRequiresExactLocalDecision(t *testing.T) {
	s, p, ids := placementFixture(t)
	ctx := t.Context()
	selection := p.accept(t, s)
	p.rejectCommitted(t, ctx, s, selection)
	a := recordPlacementLaunch(t, s, p, ids)
	p.checkCommitted(t, s, selection, a)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, s.dir)
	p.checkCommitted(t, s, selection, a)
	p.rejectRequester(t, s, selection)
	before := stagingClock(t, s)
	p.rejectCommitted(t, ctx, s, [32]byte{})
	p.rejectCommitted(t, ctx, s, a.digest)
	other := p
	other.v = release.Verified{}
	other.rejectCommitted(t, ctx, s, selection)
	other.v = placementRelease(t, 1, [32]byte{}, p.v.Issued()+1)
	other.rejectCommitted(t, ctx, s, selection)
	other.v, other.deployment = p.v, "dep-00000000000000000000000000000000"
	other.rejectCommitted(t, ctx, s, selection)
	child, cancel := context.WithCancel(ctx)
	cancel()
	if err := p.rejectCommitted(t, child, s, selection); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if stagingClock(t, s) != before {
		t.Fatal("rejected lookup advanced the clock")
	}
	p.checkCommitted(t, s, selection, a)
	lease := p.members[0].Slot.ID
	if err := s.ReleaseLease(ctx, lease, a.leases[0].Receipt, time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	p.rejectCommitted(t, ctx, s, selection)
	if raw, err := s.RecoverLaunch(ctx, p.caller, p.deployment, p.v, a.digest); err != nil || !bytes.Equal(raw, a.signed) {
		t.Fatal("withdrawal erased the historical launch", err)
	}
}

func TestLoadCommittedPlacementRejectsDamagedJournal(t *testing.T) {
	for _, fault := range []struct{ name, mutation string }{
		{"unpaired", "DELETE FROM control_credentials"},
		{"changed CLI", "UPDATE control_credentials SET cli_pin=randomblob(32)"},
		{"changed peer", "UPDATE peer_pin SET public_key=randomblob(32)"},
		{"wrong owner", "UPDATE placement_selection SET owner=randomblob(32)"},
		{"malformed selection", "UPDATE placement_selection SET members=x'01'"},
		{"changed intent", "UPDATE deployment_intent SET plan_digest=randomblob(32)"},
		{"lost slot", "DELETE FROM placement_slot WHERE ordinal=3"},
		{"missing preparation", "DELETE FROM launch_proposal"},
		{"changed preparation", "UPDATE launch_proposal SET digest=randomblob(32)"},
		{"revoked", "UPDATE release_head SET revoked=1"},
		{"other pin", "UPDATE release_head SET activation=randomblob(32)"},
		{"other release", "UPDATE release_head SET digest=randomblob(32)"},
		{"lost local debit", "DELETE FROM provider_lease"},
		{"changed local debit", "UPDATE provider_lease SET memory_bytes=memory_bytes-1"},
		{"lost remote proposal", "DELETE FROM requester_lease WHERE lease_id='lease-2'"},
		{"changed remote proposal", "UPDATE requester_lease SET proposal=x'01' WHERE lease_id='lease-3'"},
		{"zero clock", "UPDATE provider_lease_clock SET observed_ms=0"},
		{"stale clock", "UPDATE provider_lease_clock SET observed_ms=1"},
		{"lost clock", "DELETE FROM provider_lease_clock"},
		{"clock rollback", "UPDATE provider_lease_clock SET observed_ms=observed_ms+86400000"},
	} {
		t.Run(fault.name, func(t *testing.T) {
			ctx := t.Context()
			s, p, ids := placementFixture(t)
			selection := p.accept(t, s)
			a := recordPlacementLaunch(t, s, p, ids)
			p.checkCommitted(t, s, selection, a)
			result, err := s.db.ExecContext(ctx, fault.mutation)
			if err != nil {
				t.Fatal(err)
			}
			if n, err := result.RowsAffected(); err != nil || n != 1 {
				t.Fatal("incorrect mutation", n, err)
			}
			p.rejectCommitted(t, ctx, s, selection)
			if fault.name == "zero clock" || fault.name == "stale clock" || fault.name == "lost clock" || fault.name == "clock rollback" {
				if raw, err := s.RecoverLaunch(ctx, p.caller, p.deployment, p.v, a.digest); !errors.Is(err, ErrLeaseClock) || raw != nil {
					t.Fatal("historical recovery accepted damaged clock", err)
				}
			}
		})
	}
}

func TestLoadCommittedPlacementRequiresSignedPlanAtIssue(t *testing.T) {
	ctx := t.Context()
	s, p, ids := placementFixture(t)
	selection := p.accept(t, s)
	a := recordPlacementLaunch(t, s, p, ids)
	p.checkCommitted(t, s, selection, a)
	// Even a matching local fingerprint cannot replace an owner's signature.
	changed := bytes.Clone(p.approval)
	changed[len(changed)-1] ^= 1
	if _, err := s.db.ExecContext(ctx, "UPDATE placement_selection SET plan_approval=?", changed); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, "UPDATE deployment_intent SET approval_id=?", placementApprovalID(changed)); err != nil {
		t.Fatal(err)
	}
	p.rejectCommitted(t, ctx, s, selection)
	if raw, err := s.RecoverLaunch(ctx, p.caller, p.deployment, p.v, a.digest); err == nil || raw != nil {
		t.Fatal("historical recovery accepted a substituted plan")
	}
}

func TestLoadCommittedPlacementScheduleExpiry(t *testing.T) {
	s, p, ids := placementFixture(t)
	selection := p.accept(t, s)
	until := time.Now().Add(2 * time.Second)
	a := recordPlacementLaunchUntil(t, s, p, ids, until.UnixMilli())
	p.checkCommitted(t, s, selection, a)
	timer := time.NewTimer(time.Until(until))
	defer timer.Stop()
	select {
	case <-t.Context().Done():
		t.Fatal(t.Context().Err())
	case <-timer.C:
	}
	before := stagingClock(t, s)
	if err := p.rejectCommitted(t, t.Context(), s, selection); !errors.Is(err, routing.ErrInvalid) {
		t.Fatal("expected expired schedule", err)
	}
	if stagingClock(t, s) != before {
		t.Fatal("expired activation advanced the clock")
	}
}

func TestLoadCommittedPlacementConcurrentCancellation(t *testing.T) {
	ctx := t.Context()
	s, p, ids := placementFixture(t)
	selection := p.accept(t, s)
	a := recordPlacementLaunch(t, s, p, ids)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			<-start
			caller, members, activation, raw, err := s.LoadCommittedPlacement(ctx, p.deployment, selection, p.v)
			if err == nil {
				if caller != p.caller || members != p.members || activation != a.digest || !bytes.Equal(raw, a.signed) {
					t.Error("mixed journal snapshots")
				}
			} else if !errors.Is(err, ErrIntentConflict) || caller != "" || members != [3]routing.SelectionMember{} || activation != [32]byte{} || raw != nil {
				t.Error("inconsistent cancellation", err)
			}
		})
	}
	close(start)
	_, err := s.CancelIntent(ctx, p.caller, p.deployment)
	wg.Wait()
	if err != nil {
		t.Fatal(err)
	}
	if err := p.rejectCommitted(t, ctx, s, selection); !errors.Is(err, ErrIntentConflict) {
		t.Fatal(err)
	}
}
