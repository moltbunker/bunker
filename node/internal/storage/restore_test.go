package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"strconv"
	"testing"
	"time"

	"bunker.local/node/internal/recovery"
	"bunker.local/node/internal/testkit"
)

// Keep the trusted pins outside both databases. The destination has the same
// owner and program but a fresh key for its local journal.
type restoreFixture struct {
	source   *Writer
	base     OwnerMessage
	permit   testkit.RecoveryFixture
	links    []recovery.Link
	receipts []Receipt
	key      [32]byte
}

func restoreSource(t *testing.T) *restoreFixture {
	t.Helper()
	w, m, _, permit := checkpointFixture(t, privateDir(t), writerSeed())
	f := &restoreFixture{source: w, base: m, permit: permit, key: writerSeed()}
	for range 3 {
		f.append(t, w)
	}
	return f
}

func (f *restoreFixture) message(revision int) OwnerMessage {
	m := f.base
	m.ID = "input-" + strconv.Itoa(revision)
	m.Payload = []byte(m.ID)
	return m
}

func (f *restoreFixture) head() RestoreHead {
	last := f.links[len(f.links)-1]
	return RestoreHead{Stream: f.source.scope.Destination, Revision: last.Pin.Revision, Envelope: sha256.Sum256(last.Object.Signature)}
}

func (f *restoreFixture) append(t *testing.T, w *Writer) {
	t.Helper()
	n := len(f.links) + 1
	receipt, err := w.Apply(t.Context(), f.message(n))
	if err != nil || receipt.Replayed || receipt.Revision != uint64(n) || len(receipt.Commands) != 1 {
		t.Fatal("commit", n, err)
	}
	prev := recovery.Genesis(w.scope.Destination)
	if n > 1 {
		prev = f.head().Envelope
	}
	pin := recovery.Pin{Event: receipt.Event, Previous: prev, Revision: receipt.Revision, Authority: f.permit.Digest}
	draft, err := w.FreezeCheckpoint(t.Context(), pin, f.permit.Approval)
	if err != nil {
		t.Fatal("freeze", n, err)
	}
	obj, err := w.SignCheckpoint(t.Context(), pin, f.permit.Approval, draft, f.permit.Signer)
	if err != nil {
		t.Fatal("sign", n, err)
	}
	f.links = append(f.links, recovery.Link{Pin: pin, Approval: f.permit.Approval, Object: obj})
	f.receipts = append(f.receipts, receipt)
}

func (f *restoreFixture) target(t *testing.T, dir string, handler OwnerHandler) *Writer {
	t.Helper()
	w, err := mustOpen(t, dir).NewWriter(f.source.evaluator, f.source.program, f.source.limits, f.key, handler)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func checkRestoreRows(t *testing.T, w *Writer, n int) {
	t.Helper()
	var events, commands, checkpoints int
	err := w.store.db.QueryRowContext(t.Context(), `SELECT
	 (SELECT count(*) FROM owner_event),
	 (SELECT count(*) FROM owner_outbox),
	 (SELECT count(*) FROM owner_checkpoint)`).Scan(&events, &commands, &checkpoints)
	if err != nil || events != n || commands != n || checkpoints != n {
		t.Fatalf("want %d rows per table, got %d,%d,%d (%v)", n, events, commands, checkpoints, err)
	}
}

func TestOwnerRestoreRejects(t *testing.T) {
	f := restoreSource(t)
	ctx := t.Context()
	w := f.target(t, privateDir(t), func(context.Context, OwnerInvocation) (OwnerChange, error) {
		t.Fatal("handler ran without an authenticated head")
		return OwnerChange{}, ErrDecision
	})
	badHead := f.head()
	badHead.Envelope = sha256.Sum256(f.links[0].Object.Signature)
	gap := slices.Clone(f.links)
	gap[1].Pin.Previous[0] ^= 1
	// Force failure after two events were staged inside the transaction.
	damaged := slices.Clone(f.links)
	damaged[2].Object.Ciphertext = bytes.Clone(damaged[2].Object.Ciphertext)
	damaged[2].Object.Ciphertext[0] ^= 1
	for _, tc := range []struct {
		name  string
		head  RestoreHead
		links []recovery.Link
	}{
		{"unknown head", RestoreHead{}, f.links},
		{"stale signed prefix", f.head(), f.links[:2]},
		{"different signed head", badHead, f.links},
		{"broken predecessor", f.head(), gap},
		{"missing revision", f.head(), []recovery.Link{f.links[0], f.links[2]}},
		{"altered ciphertext", f.head(), damaged},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := w.Restore(ctx, tc.head, tc.links, f.permit.Readers[0]); err == nil {
				t.Fatal("invalid chain accepted")
			}
			if _, err := w.Apply(ctx, f.message(4)); err == nil {
				t.Fatal("writes remained enabled")
			}
			checkRestoreRows(t, w, 0)
		})
	}
	cancelled, stop := context.WithCancel(ctx)
	stop()
	if err := w.Restore(cancelled, f.head(), f.links, f.permit.Readers[0]); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation", err)
	}
	checkRestoreRows(t, w, 0)
	if err := w.Restore(ctx, f.head(), f.links, f.permit.Readers[1]); err != nil {
		t.Fatal("retry", err)
	}
	checkRestoreRows(t, w, 3)
	// A valid earlier head and matching older chain may never erase a
	// newer local commit. Its row counts and receipts must survive.
	stale := RestoreHead{Stream: f.head().Stream, Revision: 2, Envelope: sha256.Sum256(f.links[1].Object.Signature)}
	if err := w.Restore(ctx, stale, f.links[:2], f.permit.Readers[0]); err == nil {
		t.Fatal("rollback accepted")
	}
	checkRestoreRows(t, w, 3)
	if err := w.Restore(ctx, f.head(), f.links, f.permit.Readers[0]); err != nil {
		t.Fatal("prior history damaged", err)
	}
	if got, err := w.Apply(ctx, f.message(3)); err != nil || !got.Replayed || got.Event != f.receipts[2].Event {
		t.Fatal("lost prior receipt", err)
	}
}

func TestOwnerRestoreReplayAndExtend(t *testing.T) {
	f := restoreSource(t)
	ctx, dir := t.Context(), privateDir(t)
	calls := 0
	handler := func(ctx context.Context, in OwnerInvocation) (OwnerChange, error) {
		calls++
		return propose(ctx, in)
	}
	w := f.target(t, dir, handler)
	first := RestoreHead{Stream: f.head().Stream, Revision: 1, Envelope: sha256.Sum256(f.links[0].Object.Signature)}
	if err := w.Restore(ctx, first, f.links[:1], f.permit.Readers[0]); err != nil {
		t.Fatal(err)
	}
	if err := w.Restore(ctx, f.head(), f.links, f.permit.Readers[0]); err != nil {
		t.Fatal("extend restored prefix", err)
	}
	if err := w.store.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	w = f.target(t, dir, handler)
	if _, err := w.Apply(ctx, f.message(4)); err == nil {
		t.Fatal("cold writer skipped head check")
	}
	if err := w.Restore(ctx, f.head(), f.links, f.permit.Readers[1]); err != nil {
		t.Fatal("reauthorize", err)
	}
	for i, original := range f.receipts {
		got, err := w.Apply(ctx, f.message(i+1))
		if err != nil || !got.Replayed || got.Revision != original.Revision || got.Event != original.Event ||
			!bytes.Equal(got.Reply, original.Reply) || !slices.Equal(got.Commands, original.Commands) {
			t.Fatal("changed restored outcome", i+1, err)
		}
		if _, _, err = w.Command(ctx, w.anchor, original.Commands[0]); !errors.Is(err, ErrDelivery) {
			t.Fatal("restored command", err)
		}
	}
	if calls != 0 {
		t.Fatal("historical work ran again")
	}
	if _, err := w.store.db.ExecContext(ctx, "UPDATE owner_outbox SET phase='pending' WHERE revision=1"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := w.Command(ctx, w.anchor, f.receipts[0].Commands[0]); err == nil {
		t.Fatal("mutable phase enabled historical dispatch")
	}
	if _, err := w.store.db.ExecContext(ctx, "UPDATE owner_outbox SET phase='reconcile' WHERE revision=1"); err != nil {
		t.Fatal(err)
	}
	f.append(t, w)
	last := f.receipts[3]
	if calls != 1 || !bytes.Equal(last.Reply, []byte("input-1input-2input-3input-4")) {
		t.Fatal("new event did not use restored snapshot")
	}
	if _, body, err := w.Command(ctx, w.anchor, last.Commands[0]); err != nil || !bytes.Equal(body, last.Reply) {
		t.Fatal("new command unavailable", err)
	}
	// Rebind the locally appended fourth revision once its signature is
	// independently pinned. Subsequent recovery must leave it inert too.
	if err := w.Restore(ctx, f.head(), f.links, f.permit.Readers[0]); err != nil {
		t.Fatal("rebind", err)
	}
	if _, _, err := w.Command(ctx, w.anchor, last.Commands[0]); !errors.Is(err, ErrDelivery) {
		t.Fatal("rebound command", err)
	}
	checkRestoreRows(t, w, 4)
}

func TestOwnerRestoreExpired(t *testing.T) {
	seed := writerSeed()
	w, m, clock, permit := checkpointFixture(t, privateDir(t), seed)
	f := &restoreFixture{source: w, base: m, permit: permit, key: writerSeed()}
	f.append(t, w)
	// Only the dedicated recovery permission expires at this boundary.
	clock.Advance(40 * time.Second)
	dst := f.target(t, privateDir(t), propose)
	if err := dst.Restore(t.Context(), f.head(), f.links, permit.Readers[0]); err == nil {
		t.Fatal("expired authority accepted")
	}
	checkRestoreRows(t, dst, 0)
}
