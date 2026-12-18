package storage

import (
	"context"
	"errors"
	"sync"
	"testing"

	"bunker.local/node/internal/release"
)

func TestReaderScopeAndRecovery(t *testing.T) {
	ctx, dir := t.Context(), privateDir(t)
	s := mustOpen(t, dir)
	first := signedRelease(t, 1, [32]byte{}, 1, 1)
	p := first.Pin()
	next := signedRelease(t, 2, p.Digest, 1, 2)
	a, b := [32]byte{12}, [32]byte{13}
	deny := func(err error) {
		t.Helper()
		if !errors.Is(err, release.ErrInvalid) {
			t.Fatal("expected invalid checkpoint", err)
		}
	}
	ok := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := s.AuthorizeReader(canceled, first, a); !errors.Is(err, context.Canceled) {
		t.Fatal("cancel", err)
	}
	deny(s.CheckReader(ctx, p, a))
	deny(s.AuthorizeReader(ctx, next, b))
	deny(s.AuthorizeReader(ctx, first, p.Digest))
	deny(s.AuthorizeReader(ctx, first, [32]byte{}))
	deny(s.AuthorizeReader(ctx, release.Verified{}, a))
	var group sync.WaitGroup
	for _, d := range [][32]byte{a, b, b, a} {
		group.Go(func() {
			if err := s.AuthorizeReader(ctx, first, d); err != nil && !errors.Is(err, release.ErrInvalid) {
				t.Error(err)
			}
		})
	}
	group.Wait()
	if s.CheckReader(ctx, p, b) == nil {
		a, b = b, a
	}
	ok(s.CheckReader(ctx, p, a))
	deny(s.CheckReader(ctx, p, b))
	deny(s.CheckActivation(ctx, p, a))
	deny(s.CheckRelease(ctx, p))
	deny(s.PinActivation(ctx, p, a))
	ok(s.Shutdown(ctx))
	s = mustOpen(t, dir)
	ok(s.AuthorizeReader(ctx, first, a))
	deny(s.AuthorizeReader(ctx, first, b))
	deny(s.AuthorizeReader(ctx, signedRelease(t, 1, [32]byte{}, 2, 1), a))
	deny(s.AuthorizeReader(ctx, signedRelease(t, 2, [32]byte{1}, 1, 2), b))
	deny(s.AuthorizeReader(ctx, signedRelease(t, 2, p.Digest, 2, 2), b))
	deny(s.RevokeReader(ctx, p, b))
	ok(s.CheckReader(ctx, p, a))
	ok(s.RevokeReader(ctx, p, a))
	ok(s.RevokeReader(ctx, p, a))
	ok(s.Shutdown(ctx))
	s = mustOpen(t, dir)
	deny(s.AuthorizeReader(ctx, first, a))
	deny(s.CheckReader(ctx, p, a))
	ok(s.AuthorizeReader(ctx, next, b))
	deny(s.AuthorizeReader(ctx, first, a))
	deny(s.RevokeReader(ctx, p, a))
	ok(s.CheckReader(ctx, next.Pin(), b))
	deny(s.CheckRelease(ctx, next.Pin()))
}

func TestReaderCannotOverrideProviderDecision(t *testing.T) {
	ctx, dir := t.Context(), privateDir(t)
	s := mustOpen(t, dir)
	first := signedRelease(t, 1, [32]byte{}, 1, 1)
	p := first.Pin()
	a, b := [32]byte{12}, [32]byte{13}
	if err := s.AuthorizeRelease(ctx, first); err != nil {
		t.Fatal(err)
	}
	if err := s.PinActivation(ctx, p, b); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(s.AuthorizeReader(ctx, first, a), release.ErrInvalid) {
		t.Fatal("conflicting pin")
	}
	// If the conflicting write was not rolled back the matching one will fail.
	if err := s.AuthorizeReader(ctx, first, b); err != nil {
		t.Fatal(err)
	}
	if s.CheckActivation(ctx, p, b) != nil || s.CheckReader(ctx, p, b) != nil {
		t.Fatal("independent decisions lost")
	}
	if err := s.RevokeRelease(ctx, p); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(s.CheckReader(ctx, p, b), release.ErrInvalid) || !errors.Is(s.AuthorizeReader(ctx, first, b), release.ErrInvalid) {
		t.Fatal("reader ignored provider tombstone")
	}
	if _, err := s.db.ExecContext(ctx, "DROP TABLE reader_head"); err != nil {
		t.Fatal(err)
	}
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(ctx, dir)
	if reopened != nil {
		_ = reopened.Close()
		t.Fatal("missing reader ledger was recreated")
	}
	if !errors.Is(err, ErrState) {
		t.Fatal("missing reader ledger", err)
	}
}
