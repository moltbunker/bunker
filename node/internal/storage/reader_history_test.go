package storage

import (
	"context"
	"errors"
	"testing"
	"time"

	"bunker.local/node/internal/release"
)

func TestReaderRejectsBackdatedSuccessor(t *testing.T) {
	ctx, dir := t.Context(), privateDir(t)
	s := mustOpen(t, dir)
	first, plan, one := signedReleaseRecord(t, 1, [32]byte{}, 1, 1)
	a, b := [32]byte{1}, [32]byte{2}
	if err := s.AuthorizeReader(ctx, first, a); err != nil {
		t.Fatal(err)
	}
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, dir)
	p := first.Pin()
	early, _, _ := signedReleaseAt(t, 2, p.Digest, 1, 2, first.Issued()-1)
	if _, err := release.VerifyHistory(ctx, plan, early, p.Digest, [][]byte{one}, time.Unix(first.Issued(), 0)); !errors.Is(err, release.ErrInvalid) {
		t.Fatal("backdated history accepted", err)
	}
	if !errors.Is(s.AuthorizeReader(ctx, early, b), release.ErrInvalid) || s.CheckReader(ctx, p, a) != nil {
		t.Fatal("backdated successor advanced checkpoint")
	}
	current := signedRelease(t, 2, p.Digest, 1, 3)
	if err := s.AuthorizeReader(ctx, current, b); err != nil {
		t.Fatal("same-second review", err)
	}
}

func TestVerifiedReaderHistory(t *testing.T) {
	ctx := t.Context()
	first, plan, one := signedReleaseRecord(t, 1, [32]byte{}, 1, 1)
	second, _, two := signedReleaseRecord(t, 2, first.Pin().Digest, 1, 2)
	third := signedRelease(t, 3, second.Pin().Digest, 1, 3)
	head := third.Pin()
	history, err := release.VerifyHistory(ctx, plan, third, first.Pin().Digest, [][]byte{one, two}, time.Unix(third.Issued(), 0))
	if err != nil {
		t.Fatal(err)
	}
	a, b := [32]byte{1}, [32]byte{2}
	for _, before := range []string{"fresh", "ancestor", "revoked ancestor", "fork", "newer", "interrupted"} {
		t.Run(before, func(t *testing.T) {
			dir := privateDir(t)
			s := mustOpen(t, dir)
			ok := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			deny := func(err error) {
				t.Helper()
				if !errors.Is(err, release.ErrInvalid) {
					t.Fatal("unexpected reader decision", err)
				}
			}
			deny(s.ImportReader(ctx, third, a, release.History{}))
			deny(s.ImportReader(ctx, second, a, history))
			switch before {
			case "ancestor", "revoked ancestor":
				ok(s.AuthorizeReader(ctx, first, a))
				if before == "revoked ancestor" {
					ok(s.RevokeReader(ctx, first.Pin(), a))
				}
				deny(s.AuthorizeReader(ctx, third, b))
			case "interrupted":
				child, cancel := context.WithCancel(ctx)
				cancel()
				if err := s.ImportReader(child, third, b, history); !errors.Is(err, context.Canceled) {
					t.Fatal("lost cancellation", err)
				}
				deny(s.CheckReader(ctx, head, b))

			case "fork":
				ok(s.AuthorizeReader(ctx, first, a))
				fork := signedRelease(t, 2, first.Pin().Digest, 1, 7)
				ok(s.AuthorizeReader(ctx, fork, a))
				deny(s.ImportReader(ctx, third, b, history))
				ok(s.CheckReader(ctx, fork.Pin(), a))
				return
			case "newer":
				ok(s.ImportReader(ctx, third, b, history))
				fourth := signedRelease(t, 4, head.Digest, 1, 4)
				ok(s.AuthorizeReader(ctx, fourth, a))
				deny(s.ImportReader(ctx, third, b, history))
				ok(s.CheckReader(ctx, fourth.Pin(), a))
				return
			}
			ok(s.ImportReader(ctx, third, b, history))
			deny(s.CheckReader(ctx, first.Pin(), a))
			deny(s.CheckReader(ctx, second.Pin(), a))
			deny(s.CheckRelease(ctx, head))
			ok(s.Shutdown(ctx))
			s = mustOpen(t, dir)
			ok(s.ImportReader(ctx, third, b, history))
			deny(s.ImportReader(ctx, third, a, history))
			ok(s.CheckReader(ctx, head, b))
			ok(s.RevokeReader(ctx, head, b))
			deny(s.ImportReader(ctx, third, b, history))
			deny(s.CheckReader(ctx, head, b))
		})
	}
}
