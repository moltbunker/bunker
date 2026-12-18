//go:build darwin || linux

package storage

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"errors"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/storage/statedb"
)

// Use signed claims for the fixed fixture and a disposable owner. This
// exercises the requester's journal without asserting worker execution.
func (a *placementLaunch) review(t *testing.T, s *Store, p placementCase, ids [3]*peer.Identity) routing.LaunchReview {
	t.Helper()
	_, _, signed := signedPlacementRelease(t, 1, [32]byte{}, p.v.Issued())
	var claims [3]routing.Claims
	for j, m := range a.schedule.Members {
		probe := peer.Probe{Slot: m.Slot, Receipt: m.Receipt, Endpoint: m.Endpoint,
			Challenge: [32]byte{byte(j + 1)}, IssuedMS: a.schedule.IssuedMS}
		ready, err := ids[j].SignReadiness(probe, []byte("p002\np003"), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		claims[j].Ready = routing.Observation{Probe: probe, Signed: ready}
		if j > 0 {
			probe.Challenge[1] = 1
			retained, err := ids[j].SignRetention(probe, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			claims[j].Retained = routing.Observation{Probe: probe, Signed: retained}
		}
	}
	ctx := t.Context()
	r, err := s.ReviewLaunch(ctx, p.caller, p.v, signed, a.schedule, claims)
	if err != nil || r.Digest() != a.digest || r.ValidUntilMS() != min(a.schedule.ExpiresMS, a.schedule.IssuedMS+15000) {
		t.Fatal("wrong review or deadline", err)
	}
	a.sign(t, p, sha256.Sum256(r.Packet()))
	if _, err := r.Approval(ctx, a.digest, a.signed); err != nil {
		t.Fatal("fixture approval", err)
	}
	return r
}

func TestLaunchWindowCoversPacketUntilFirstCommit(t *testing.T) {
	for _, tc := range []struct {
		name        string
		planSeconds int64
		offsetMS    int64
		allow       bool
	}{
		{"schedule before plan", 10, -1, true},
		{"same exclusive deadline", 10, 0, true},
		{"schedule one millisecond late", 10, 1, false},
		{"proof extends beyond plan", 10, 60000, false},
		{"proof ends before plan", 30, 60000, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, first, ids := placementFixture(t)
			ctx := t.Context()
			q := statedb.New(s.db)
			until := time.Unix(time.Now().Unix()+tc.planSeconds, 0)
			p := anotherPlacement(t, s, first, until)
			a := stagePlacementLaunch(t, s, p, ids, until.UnixMilli()+tc.offsetMS)
			r := a.review(t, s, p, ids)
			before := stagingClock(t, s)
			packet, err := s.PrepareLaunch(ctx, p.caller, r, a.digest)
			if tc.allow {
				if err != nil || !bytes.Equal(packet, r.Packet()) {
					t.Fatal("rejected covered packet", err)
				}
				if err := s.CommitLaunch(ctx, p.caller, r, a.digest, a.signed); err != nil {
					t.Fatal(err)
				}
				if err := s.CheckActivation(ctx, p.v.Pin(), a.digest); err != nil {
					t.Fatal(err)
				}
				return
			}
			if !errors.Is(err, ErrIntentConflict) || packet != nil {
				t.Fatal("returned packet beyond local authorization", err)
			}
			if count, err := q.LaunchRecorded(ctx, p.deployment); err != nil || count != 0 || stagingClock(t, s) != before {
				t.Fatal("rejected preparation left a proposal or advanced the clock", err)
			}
			// A prior version could have recorded this unsigned proposal.
			// The first commit must independently enforce the same window.
			if err := q.SaveLaunchProposal(ctx, statedb.SaveLaunchProposalParams{
				DeploymentID: p.deployment, Digest: a.digest[:], Schedule: a.raw,
			}); err != nil {
				t.Fatal(err)
			}
			if err := s.CommitLaunch(ctx, p.caller, r, a.digest, a.signed); !errors.Is(err, ErrIntentConflict) {
				t.Fatal("first commit accepted an uncovered packet", err)
			}
			if _, err := q.GetLaunch(ctx, p.deployment); !errors.Is(err, sql.ErrNoRows) ||
				s.CheckActivation(ctx, p.v.Pin(), a.digest) == nil || stagingClock(t, s) != before {
				t.Fatal("rejected commit changed launch state", err)
			}
		})
	}
}

func TestLaunchWindowRejectsClockRollback(t *testing.T) {
	s, p, ids := placementFixture(t)
	ctx := t.Context()
	a := stagePlacementLaunch(t, s, p, ids, p.v.Expires()*1000)
	r := a.review(t, s, p, ids)
	if _, err := s.PrepareLaunch(ctx, p.caller, r, a.digest); err != nil {
		t.Fatal(err)
	}
	for _, clock := range []int64{0, a.schedule.IssuedMS - 1, time.Now().Add(time.Minute).UnixMilli()} {
		if _, err := s.db.ExecContext(ctx, "UPDATE provider_lease_clock SET observed_ms=?", clock); err != nil {
			t.Fatal(err)
		}
		if packet, err := s.PrepareLaunch(ctx, p.caller, r, a.digest); !errors.Is(err, ErrLeaseClock) || packet != nil {
			t.Fatal("reissued after clock regression", err)
		}
		if err := s.CommitLaunch(ctx, p.caller, r, a.digest, a.signed); !errors.Is(err, ErrLeaseClock) || stagingClock(t, s) != clock {
			t.Fatal("committed or overwrote a suspect clock", err)
		}
	}
}

func TestPreparedLaunchBeforeReleaseEnrollment(t *testing.T) {
	s, p, _ := coldPlacementFixture(t)
	p.accept(t, s)
	ctx := t.Context()
	before := stagingClock(t, s)
	plan, digest, err := s.PreparedLaunch(ctx, p.caller, p.deployment, p.v)
	if !errors.Is(err, ErrIntentMissing) || plan.Deployment != "" || digest != [32]byte{} {
		t.Fatal("unexpected result for a new selection", err)
	}
	if s.CheckRelease(ctx, p.v.Pin()) == nil || stagingClock(t, s) != before {
		t.Fatal("status read changed cold profile")
	}
	if _, err := s.CancelIntent(ctx, p.caller, p.deployment); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.PreparedLaunch(ctx, p.caller, p.deployment, p.v); !errors.Is(err, ErrIntentConflict) {
		t.Fatal("cancelled deployment looked unprepared", err)
	}
}
