//go:build darwin && arm64 && cgo

package workflow

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/storage"
)

func TestWorkflowReviewCountsAndExpiry(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t)
	s, _, _ := f.open(t)
	expires := time.Now().Unix() + 120
	for i, phase := range []string{Pending, Queued, Uncertain, Completed} {
		q := f.call(t, []int{1, 2, 1, 0}[i], byte(i+1))
		if phase != Queued {
			q.Expires = expires
		}
		packet := f.signed(t, q)
		_, err := s.Do(ctx, "submit", q.Operation, packet)
		check(t, err)
		if phase == Pending || phase == Queued {
			continue
		}
		entry := storage.WorkflowEntry{Phase: Uncertain, Request: packet}
		if phase == Uncertain {
			entry.Approval = f.approve(t, packet)
			_, err = s.Do(ctx, "approve", q.Operation, entry.Approval)
			check(t, err)
		}
		op, err := s.inspect(ctx, q.Operation, packet)
		check(t, err)
		check(t, s.change(ctx, op, policy.Dispatch, Queued, entry))
		if phase == Completed {
			wire, err := s.dispatchPacket(op, entry)
			check(t, err)
			receipt := seal(t, f.receipt[Model], canonical(t, Completion{"bunker/workflow-completion", 1, sha256.Sum256(wire), []byte(privateMarker)}))
			_, err = s.Do(ctx, "reconcile", q.Operation, receipt)
			check(t, err)
		}
	}
	got, err := s.Review(ctx)
	check(t, err)
	want := Review{Grants: []GrantStatus{{Email, "current", uint64(f.expiry)}, {Model, "current", uint64(f.expiry)}, {Repository, "current", uint64(f.expiry)}},
		Pending: 1, Queued: 1, Uncertain: 1, Completed: 1}
	if !reflect.DeepEqual(got, want) {
		t.Fatal("bad grant or phase projection")
	}
	body, err := json.Marshal(got)
	check(t, err)
	for _, hidden := range []string{privateMarker, "summarize", "editor", "reviewed-tree", "Operation", "Head", "Target", "Owner", "Reply", "GrantID"} {
		if strings.Contains(string(body), hidden) {
			t.Fatal("private detail in review")
		}
	}
	again, err := s.Review(ctx)
	if err != nil || !reflect.DeepEqual(again, want) {
		t.Fatal("read changed journal", err)
	}
	later, err := authorize(ctx, f.dir, f.enroll, testClock(expires))
	check(t, err)
	later.journal = s.journal
	got, err = later.Review(ctx)
	check(t, err)
	want.Pending, want.Uncertain, want.Completed = 0, 0, 0
	if !reflect.DeepEqual(got, want) {
		t.Fatal("expired operations included")
	}
}

func TestWorkflowReviewGrantStates(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t)
	s, _, _ := f.open(t)
	now := time.Now().Unix()
	for i := 0; i < 2; i++ {
		b := &f.enroll.Bindings[i]
		scope, err := b.Scope()
		check(t, err)
		g := policy.Grant{Network: f.enroll.Network, Audience: f.enroll.Audience, Head: f.enroll.Head,
			Generation: 1, ID: policy.Digest{byte(i + 1)}, Issuer: f.enroll.Owner, Subject: f.enroll.Subject,
			NotBefore: now + int64(i*120), Expires: now + int64(i*120) + 60,
			Permission: policy.Binding{Scope: scope, Phases: 15, Maximum: policy.Limits{InputBytes: 64, ReplyBytes: 64, WallMS: 2500}}}
		raw, err := g.Payload()
		check(t, err)
		b.Grant = seal(t, f.owner, raw)
	}
	clock := testClock(now + 60)
	later, err := authorize(ctx, f.dir, f.enroll, &clock)
	check(t, err)
	later.journal = s.journal
	got, err := later.Review(ctx)
	check(t, err)
	if !reflect.DeepEqual(got.Grants, []GrantStatus{{Email, "future", uint64(now + 180)}, {Model, "expired", uint64(now + 60)}, {Repository, "current", uint64(f.expiry)}}) {
		t.Fatal("wrong time classification")
	}
	clock--
	if _, err := later.Review(ctx); err != ErrDenied {
		t.Fatal("clock regression accepted", err)
	}
	clock = testClock(f.expiry)
	if _, err := later.Review(ctx); err != ErrDenied {
		t.Fatal("expired head accepted", err)
	}
}

func TestWorkflowReviewNoPartialDisclosure(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t)
	s, _, _ := f.open(t)
	deny := func(ctx context.Context, want error) {
		t.Helper()
		got, err := s.Review(ctx)
		if !errors.Is(err, want) || !reflect.DeepEqual(got, Review{}) {
			t.Fatal("unexpected data or error", err)
		}
	}
	s.review <- struct{}{}
	deny(ctx, ErrLimit)
	<-s.review
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	deny(cancelled, context.Canceled)
	q := f.call(t, 0, 1)
	_, err := s.Do(ctx, "submit", q.Operation, f.signed(t, q))
	check(t, err)
	// A valid journal MAC alone cannot establish an owner's email approval.
	mail := f.call(t, 1, 2)
	bad := storage.WorkflowEntry{Phase: Queued, Request: f.signed(t, mail), Approval: []byte("fake")}
	check(t, s.journal.Change(ctx, mail.Operation, "", bad, (*sql.Tx).Commit))
	deny(ctx, ErrDenied)
}
