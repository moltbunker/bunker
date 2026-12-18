package storage

import (
	"context"
	"errors"
	"io/fs"
	"sync"
	"testing"
	"testing/fstest"

	"bunker.local/node/internal/release"
)

func TestActivationConflictsAndRevocation(t *testing.T) {
	ctx, dir := t.Context(), privateDir(t)
	s := mustOpen(t, dir)
	first := signedRelease(t, 1, [32]byte{}, 1, 1)
	p := first.Pin()
	a, b := [32]byte{20}, [32]byte{21}
	if s.PinActivation(ctx, p, a) == nil || s.CheckActivation(ctx, p, a) == nil {
		t.Fatal("no current release")
	}
	if err := s.AuthorizeRelease(ctx, first); err != nil {
		t.Fatal(err)
	}
	child, cancel := context.WithCancel(ctx)
	cancel()
	if err := s.PinActivation(child, p, a); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if s.PinActivation(ctx, p, [32]byte{}) == nil || s.PinActivation(ctx, p, p.Digest) == nil {
		t.Fatal("bad activation")
	}
	var group sync.WaitGroup
	for _, digest := range [][32]byte{a, b, a, b} {
		group.Go(func() {
			if err := s.PinActivation(ctx, p, digest); err != nil && !errors.Is(err, release.ErrInvalid) {
				t.Error(err)
			}
		})
	}
	group.Wait()
	if s.CheckActivation(ctx, p, a) != nil {
		a, b = b, a
	}
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, dir)
	if s.CheckActivation(ctx, p, a) != nil || s.PinActivation(ctx, p, a) != nil || s.PinActivation(ctx, p, b) == nil ||
		s.CheckActivation(ctx, p, b) == nil {
		t.Fatal("lost immutable schedule pin")
	}
	if s.RevokeRelease(ctx, p) != nil || s.CheckActivation(ctx, p, a) == nil || s.PinActivation(ctx, p, a) == nil {
		t.Fatal("revocation bypass")
	}
	next := signedRelease(t, 2, p.Digest, 1, 2)
	if err := s.AuthorizeRelease(ctx, next); err != nil {
		t.Fatal(err)
	}
	if s.CheckActivation(ctx, next.Pin(), a) == nil || s.CheckActivation(ctx, p, a) == nil || s.PinActivation(ctx, next.Pin(), b) != nil {
		t.Fatal("wrong schedule after succession")
	}
}

func TestActivationUpgradeIsInitiallyInactive(t *testing.T) {
	ctx, dir := t.Context(), privateDir(t)
	prior := fstest.MapFS{}
	names, err := fs.Glob(schema, "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if name >= "00012_" {
			continue
		}
		data, err := fs.ReadFile(schema, name)
		if err != nil {
			t.Fatal(err)
		}
		prior[name] = &fstest.MapFile{Data: data}
	}
	old, err := open(ctx, dir, prior)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	p := signedRelease(t, 1, [32]byte{}, 1, 1).Pin()
	if _, err := old.db.ExecContext(ctx, "INSERT INTO release_head (network,agent,owner,generation,digest,revoked) VALUES (?,?,?,1,?,0)", p.Network, p.Agent[:], p.Owner[:], p.Digest[:]); err != nil {
		t.Fatal(err)
	}
	if err := old.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	s := mustOpen(t, dir)
	if s.CheckRelease(ctx, p) != nil || s.CheckActivation(ctx, p, [32]byte{1}) == nil {
		t.Fatal("upgraded activation")
	}
	if _, err := s.db.ExecContext(ctx, "ALTER TABLE release_head DROP COLUMN activation"); err != nil {
		t.Fatal(err)
	}
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if db, err := Open(ctx, dir); !errors.Is(err, ErrState) {
		if db != nil {
			_ = db.Close()
		}
		t.Fatal("missing activation column", err)
	}
}
