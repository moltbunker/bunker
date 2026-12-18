package storage

import (
	"context"
	"errors"
	"testing"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/recovery"
)

func TestOwnerRestoreLocalTail(t *testing.T) {
	f := restoreSource(t)
	ctx, dir := t.Context(), privateDir(t)
	w := f.target(t, dir, propose)
	if err := w.Restore(ctx, f.head(), f.links, f.permit.Readers[0]); err != nil {
		t.Fatal(err)
	}
	tail, err := w.Apply(ctx, f.message(4))
	if err != nil || tail.Replayed || tail.Revision != 4 {
		t.Fatal("append local", err)
	}
	op := tail.Commands[0]
	if err = w.store.StageDelivery(ctx, op, []byte("disposable"), 1); err != nil {
		t.Fatal(err)
	}
	// The new local commit is durable but the peer holding revision three
	// cannot know about it. Recover through the independent live receipt.
	if err = w.store.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	handler := func(context.Context, OwnerInvocation) (OwnerChange, error) {
		t.Fatal("historical execution")
		return OwnerChange{}, ErrDecision
	}
	w = f.target(t, dir, handler)
	other, err := w.store.NewWriter(w.evaluator, w.program, w.limits, f.key, handler)
	if err != nil {
		t.Fatal(err)
	}
	head := f.head()
	if err = w.Restore(ctx, head, f.links, f.permit.Readers[0]); !errors.Is(err, ErrWriterStale) {
		t.Fatal("unreviewed tail", err)
	}
	if _, err = other.Apply(ctx, f.message(5)); !errors.Is(err, ErrWriterStale) {
		t.Fatal("other handle passed gate", err)
	}
	head.Local = []policy.Digest{tail.Event}
	head.Local[0][0] ^= 1
	if err = w.Restore(ctx, head, f.links, f.permit.Readers[0]); !errors.Is(err, ErrWriterStale) {
		t.Fatal("wrong tail", err)
	}
	d, err := w.store.Delivery(ctx, op)
	if err != nil || d.Phase != "ready" {
		t.Fatal("failure changed delivery", err)
	}
	head.Local[0] = tail.Event
	if err = w.Restore(ctx, head, f.links, f.permit.Readers[0]); err != nil {
		t.Fatal(err)
	}
	got, err := other.Apply(ctx, f.message(4))
	if err != nil || !got.Replayed || got.Event != tail.Event || got.Revision != 4 {
		t.Fatal("missing local suffix", err)
	}
	d, err = w.store.Delivery(ctx, op)
	if err != nil || d.Phase != "reconcile" || d.Attempts != 0 {
		t.Fatal("attempts reset or action ready", err)
	}
	if err = w.store.StageDelivery(ctx, op, []byte("disposable"), 2); !errors.Is(err, ErrReconcile) {
		t.Fatal("staged restored action", err)
	}
	if _, _, err = other.Command(ctx, w.anchor, op); !errors.Is(err, ErrDelivery) {
		t.Fatal("proposal escaped", err)
	}
	// A later backup can still use the correct predecessor. Reauthorizing
	// with its new signed head rebinds the former local row in place.
	p := recovery.Pin{Event: tail.Event, Previous: head.Envelope, Revision: 4, Authority: f.permit.Digest}
	draft, err := other.FreezeCheckpoint(ctx, p, f.permit.Approval)
	if err != nil {
		t.Fatal(err)
	}
	if err = w.Restore(ctx, head, f.links, f.permit.Readers[0]); err != nil {
		t.Fatal("unsigned draft", err)
	}
	obj, err := w.SignCheckpoint(ctx, p, f.permit.Approval, draft, f.permit.Signer)
	if err != nil {
		t.Fatal(err)
	}
	f.links = append(f.links, recovery.Link{Object: obj, Pin: p, Approval: f.permit.Approval})
	if err = w.Restore(ctx, head, f.links[:3], f.permit.Readers[0]); err == nil {
		t.Fatal("signed tail downgraded")
	}
	if err = w.Restore(ctx, f.head(), f.links, f.permit.Readers[0]); err != nil {
		t.Fatal("rebind", err)
	}
	got, err = w.Apply(ctx, f.message(4))
	if err != nil || got.Event != tail.Event || !got.Replayed {
		t.Fatal("rebound local receipt", err)
	}
}

func TestOwnerRestoreGenerationFencesHandler(t *testing.T) {
	f := restoreSource(t)
	ctx := t.Context()
	started := make(chan struct{})
	release := make(chan struct{})
	w := f.target(t, privateDir(t), func(ctx context.Context, i OwnerInvocation) (OwnerChange, error) {
		close(started)
		select {
		case <-ctx.Done():
			return OwnerChange{}, ctx.Err()
		case <-release:
		}
		return propose(ctx, i)
	})
	done := make(chan error, 1)
	go func() { _, err := w.Apply(ctx, f.message(4)); done <- err }()
	select {
	case <-started:
	case err := <-done:
		t.Fatal("handler failed", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	err := w.Restore(ctx, f.head(), f.links, f.permit.Readers[1])
	close(release)
	if err != nil {
		t.Fatal(err)
	}
	if err = <-done; !errors.Is(err, ErrWriterStale) {
		t.Fatal("old proposal accepted", err)
	}
	checkRestoreRows(t, w, 3)
}
