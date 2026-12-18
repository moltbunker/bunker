package build

import (
	"context"
	"errors"
	"testing"
	"time"

	"bunker.local/node/internal/identity/workload"
	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/testkit"
)

func checkpointFixture(t *testing.T, s *Snapshot, clock policy.Clock) (*VerifiedPaper, func(uint64, policy.Digest) *VerifiedPaper) {
	t.Helper()
	owner, key := testKey(t)
	audience, _ := testKey(t)
	agentID := workload.AgentID{17}
	agent, err := workload.NewAgent("research", agentID)
	paperFixtureOK(t, err)
	t.Cleanup(func() { _ = agent.Close() })
	issue := func(n uint64, parent policy.Digest) *VerifiedPaper {
		t.Helper()
		pins := PaperPins{Owner: owner, Audience: audience, Generation: n, Previous: parent, Author: Author{agentID, policy.Key(agent.Public())}}
		now := clock.Now()
		r, err := s.NewPaperReview(pins, now.Unix()-1, now.Unix()+600, now)
		paperFixtureOK(t, err)
		packet, err := r.Propose(t.Context(), agent, paperGrant(t, r, key), clock)
		paperFixtureOK(t, err)
		v, err := s.VerifyPaper(t.Context(), pins, r.Digest(), r.Head(), packet, clock)
		paperFixtureOK(t, err)
		return v
	}
	return issue(1, policy.Digest{}), issue
}

func TestPaperCheckpointRotation(t *testing.T) {
	ctx := t.Context()
	plan, env, sources := project(t)
	snap, err := Freeze(ctx, plan, env, sources, cache(t))
	paperFixtureOK(t, err)
	clock := testkit.NewClock(time.Unix(1800000000, 0))
	first, issue := checkpointFixture(t, snap, clock)
	db := ledger(t, profileDir(t), first.anchor.Audience)
	wrong, _ := testKey(t)
	if first.AcceptCheckpoint(ctx, ledger(t, profileDir(t), wrong), clock) == nil {
		t.Fatal("admitted a different peer")
	}
	second := issue(2, first.anchor.Head)
	if second.AcceptCheckpoint(ctx, db, clock) == nil {
		t.Fatal("successor initialized empty policy")
	}
	paperFixtureOK(t, first.AcceptCheckpoint(ctx, db, clock))
	if issue(2, policy.Digest{4}).AcceptCheckpoint(ctx, db, clock) == nil {
		t.Fatal("wrong predecessor")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := second.AcceptCheckpoint(cancelled, db, clock); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	paperFixtureOK(t, second.AcceptCheckpoint(ctx, db, clock))
	paperFixtureOK(t, second.AcceptCheckpoint(ctx, db, clock))
	if first.AcceptCheckpoint(ctx, db, clock) == nil {
		t.Fatal("rolled back to genesis")
	}
	clock.Advance(601 * time.Second)
	third := issue(3, second.anchor.Head)
	paperFixtureOK(t, third.AcceptCheckpoint(ctx, db, clock))
	e, err := db.LoadBuildAuthority(ctx, third.Checkpoint(), clock)
	paperFixtureOK(t, err)
	r, ticket, err := third.Admit(ctx, db, e)
	if err != nil || ticket == nil || r.Ordinal != 1 || r.Replay {
		t.Fatal("checkpoint spent an attempt", err)
	}
}
