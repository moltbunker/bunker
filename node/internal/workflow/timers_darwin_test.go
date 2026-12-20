//go:build darwin && cgo

package workflow

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/storage"
)

func TestWorkflowRecipientSingleUse(t *testing.T) {
	f := newFixture(t)
	dir := filepath.Join(f.dir, "recipient")
	check(t, os.Mkdir(dir, 0700))
	q := f.call(t, 0, 1)
	q.Version, q.NotBefore = 2, time.Now().Add(time.Minute).Unix()
	packet := func(c Call) []byte {
		return canonical(t, Dispatch{"bunker/workflow-dispatch", 1, f.signed(t, c), nil})
	}
	good := packet(q)
	altered := q
	altered.Destination[0] ^= 1
	other := q
	// Use a valid unrelated key so the signer accepts the proposal and
	// the recipient must reject its audience. Flipping a bit can make
	// the public key itself invalid before redemption is exercised.
	other.Audience, _ = key(t)
	for _, tc := range []struct {
		at   int64
		raw  []byte
		name string
	}{
		{q.NotBefore - 1, good, Model}, {q.Expires, good, Model},
		{q.NotBefore, packet(altered), Model}, {q.NotBefore, packet(other), Model},
		{q.NotBefore, good, Email},
	} {
		if _, err := RedeemDelivery(t.Context(), f.enroll, tc.name, tc.raw, testClock(tc.at), dir); !errors.Is(err, ErrDenied) {
			t.Fatal("invalid delegation consumed the operation", err)
		}
	}
	// Each attempt opens an independent handle. Exactly one process can
	// claim this operation, and reopening it cannot reauthorize an effect.
	redeem := func() error {
		_, err := RedeemDelivery(t.Context(), f.enroll, Model, good, testClock(q.NotBefore), dir)
		return err
	}
	attempts := make(chan error, 6)
	var wg sync.WaitGroup
	for range cap(attempts) {
		wg.Go(func() { attempts <- redeem() })
	}
	wg.Wait()
	close(attempts)
	winners := 0
	for err := range attempts {
		if err == nil {
			winners++
		} else if err != ErrConflict {
			t.Fatal("unexpected recipient outcome", err)
		}
	}
	if winners != 1 || redeem() != ErrConflict {
		t.Fatal("recipient authorization was reusable")
	}
	files, err := os.ReadDir(dir)
	check(t, err)
	if len(files) != 1 {
		t.Fatal("expected a single redemption marker")
	}
	info, err := files[0].Info()
	check(t, err)
	if info.Mode() != 0600 || info.Size() != 0 {
		t.Fatal("marker retained private content or granted access")
	}
}

func TestWorkflowTimerAuthorityAndCapacity(t *testing.T) {
	f := newFixture(t)
	s, _, _ := f.open(t)
	ctx := t.Context()
	due := time.Now().Add(2 * time.Minute).Unix()
	request := func(index int, id byte) Call {
		q := f.call(t, index, id)
		q.Version, q.NotBefore = 2, due
		return q
	}
	submit := func(q Call) error {
		_, err := s.Do(ctx, "schedule", q.Operation, f.signed(t, q))
		return err
	}
	early := request(0, 30)
	early.NotBefore = time.Now().Add(20 * time.Second).Unix()
	if submit(early) != ErrDenied {
		t.Fatal("accepted a timer below the minimum delay")
	}
	mail := request(1, 21)
	check(t, submit(mail))
	first := request(0, 1)
	first.Expires = due + 1
	check(t, submit(first))
	for id := byte(2); id < maxTimers; id++ {
		check(t, submit(request(0, id)))
	}
	if submit(request(0, 20)) != ErrLimit {
		t.Fatal("pending approval did not count toward the active limit")
	}
	_, err := s.Do(ctx, "cancel", mail.Operation, nil)
	check(t, err)
	if _, err := s.Do(ctx, "approve", mail.Operation, f.approve(t, f.signed(t, mail))); err != ErrDenied {
		t.Fatal("approval revived a cancelled message")
	}
	check(t, submit(request(0, 20)))
	review, err := s.Review(ctx)
	check(t, err)
	if review.Pending != 0 || review.Queued != maxTimers {
		t.Fatal("cancelled timers were included as live work")
	}
	expired, err := authorize(ctx, f.dir, f.enroll, testClock(first.Expires))
	check(t, err)
	expired.journal = s.journal
	if _, err = expired.Do(ctx, "cancel", first.Operation, nil); err != ErrDenied {
		t.Fatal("expired authority cancelled a pending timer")
	}
	if state, err := s.Do(ctx, "status", request(0, 1).Operation, nil); err != nil || state.Phase != Queued {
		t.Fatal("expired cancellation changed the journal")
	}
}

func TestWorkflowTimerCancellationRacesClaim(t *testing.T) {
	f := newFixture(t)
	s, _, _ := f.open(t)
	ctx := t.Context()
	q := f.call(t, 0, 7)
	q.Version, q.NotBefore = 2, time.Now().Add(2*time.Minute).Unix()
	raw := f.signed(t, q)
	_, err := s.Do(ctx, "schedule", q.Operation, raw)
	check(t, err)
	due, err := authorize(ctx, f.dir, f.enroll, testClock(q.NotBefore))
	check(t, err)
	due.journal = s.journal
	op, err := due.inspect(ctx, q.Operation, raw)
	check(t, err)
	claim := make(chan error, 1)
	go func() {
		claim <- due.change(ctx, op, policy.Dispatch, Queued, storage.WorkflowEntry{Phase: Uncertain, Request: raw})
	}()
	_, cancelled := due.Do(ctx, "cancel", q.Operation, nil)
	claimed := <-claim
	if (cancelled == nil) == (claimed == nil) {
		t.Fatal("dispatch and cancellation must be mutually exclusive", claimed, cancelled)
	}
	state, err := due.Do(ctx, "status", q.Operation, nil)
	check(t, err)
	if (claimed == nil && state.Phase != Uncertain) || (cancelled == nil && state.Phase != Cancelled) {
		t.Fatal("winner did not match persisted state")
	}
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	due.RunTimers(stopped, func(context.Context, policy.Digest) { t.Fatal("dispatch after shutdown") })
}
