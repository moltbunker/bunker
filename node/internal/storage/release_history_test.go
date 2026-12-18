//go:build darwin || linux

package storage

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"testing"

	"bunker.local/node/internal/release"
)

func releaseLog(t *testing.T, s *Store, agents uint32, want ...string) ReleaseHistory {
	t.Helper()
	h, err := s.ReleaseHistory(t.Context())
	if err != nil || h.Agents != agents || len(h.Entries) != len(want) {
		t.Fatalf("release report: %d agents, %d events, %v", h.Agents, len(h.Entries), err)
	}
	for i, k := range want {
		if h.Entries[i].Kind != k {
			t.Fatalf("event %d has kind %s, expected %s", i, h.Entries[i].Kind, k)
		}
	}
	return h
}

func TestReleaseHistoryRestartAndRetries(t *testing.T) {
	ctx, dir := t.Context(), privateDir(t)
	s := mustOpen(t, dir)
	releaseLog(t, s, 0)
	v := signedRelease(t, 1, [32]byte{}, 1, 1)
	p := v.Pin()
	for _, op := range []func() error{
		func() error { return s.AuthorizeRelease(ctx, v) },
		func() error { return s.PinActivation(ctx, p, [32]byte{99}) },
		func() error { return s.RevokeRelease(ctx, p) },
	} {
		var group sync.WaitGroup
		for range 4 {
			group.Go(func() {
				if err := op(); err != nil {
					t.Error(err)
				}
			})
		}
		group.Wait()
	}
	if err := s.AuthorizeRelease(ctx, v); !errors.Is(err, release.ErrInvalid) {
		t.Fatal("revoked release regained authority", err)
	}
	next := signedRelease(t, 2, p.Digest, 1, 2)
	if err := s.AuthorizeRelease(ctx, next); err != nil {
		t.Fatal(err)
	}
	before := releaseLog(t, s, 1, "approved", "revoked", "activated", "approved")
	for i, e := range before.Entries {
		want := p
		if i == 0 {
			want = next.Pin()
		}
		if e.Network != want.Network || e.Agent != want.Agent || e.Generation != want.Generation || e.Digest != want.Digest {
			t.Fatal("release metadata changed")
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, dir)
	if after, err := s.ReleaseHistory(ctx); err != nil || !s.Recovered() || !reflect.DeepEqual(before, after) {
		t.Fatal("lost release history after interrupted boot", err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.ReleaseHistory(cancelled); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled read succeeded", err)
	}
}

func TestReleaseHistoryMigrationAndBound(t *testing.T) {
	ctx, dir := t.Context(), privateDir(t)
	s := mustOpen(t, dir)
	if _, err := slotMigrations(t, s).DownTo(ctx, 22); err != nil {
		t.Fatal(err)
	}
	// The v22 profile retained only checkpoints, including a revoked pin.
	p := signedRelease(t, 1, [32]byte{}, 1, 1).Pin()
	for i := byte(1); i <= 3; i++ {
		p.Agent[0] = i
		var activation []byte
		if i == 2 {
			activation = append([]byte{9}, make([]byte, 31)...)
		}
		if _, err := s.db.ExecContext(ctx, `INSERT INTO release_head (network,agent,owner,generation,digest,revoked,activation)
			VALUES (?,?,?,7,?,?,?)`, p.Network, p.Agent[:], p.Owner[:], p.Digest[:], i == 3, activation); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, dir)
	checkSlotVersion(t, slotMigrations(t, s), 24)
	h := releaseLog(t, s, 3, "revoked", "activated", "imported")
	if h.Entries[2].Generation != 7 || s.CheckRelease(ctx, p) == nil {
		t.Fatal("migration invented an earlier approval or erased a revocation")
	}
	var previous [32]byte
	for n := uint64(1); n <= 19; n++ {
		v := signedRelease(t, n, previous, 1, byte(n))
		if err := s.AuthorizeRelease(ctx, v); err != nil {
			t.Fatal(err)
		}
		previous = v.Pin().Digest
	}
	h, err := s.ReleaseHistory(ctx)
	if err != nil || h.Agents != 4 || len(h.Entries) != 16 {
		t.Fatal("eviction changed agent count or exceeded retention", err)
	}
	for i, e := range h.Entries {
		if e.Generation != uint64(19-i) || e.Kind != "approved" {
			t.Fatal("unexpected ordering or retention")
		}
	}
}

func TestReleaseHistoryLaunchAndRetirement(t *testing.T) {
	ctx := t.Context()
	s, _ := fixedResume(t, false)
	releaseLog(t, s, 1, "approved")
	s, _ = fixedResume(t, true)
	releaseLog(t, s, 1, "activated", "approved")
	_, s, v, h, pin := prefetchFixture(t)
	if err := s.SealProviderProof(ctx, h, h.StartsMS); err != nil {
		t.Fatal(err)
	}
	if _, err := decidePrefetch(ctx, s.db, v, pin, remoteRetirement(t, v), prefetchTime(h.StartsMS)); err != nil {
		t.Fatal(err)
	}
	releaseLog(t, s, 1, "revoked", "approved")
}

func TestReleaseHistoryDamagedAndRollback(t *testing.T) {
	ctx, dir := t.Context(), privateDir(t)
	s := mustOpen(t, dir)
	exec := func(statement string) {
		t.Helper()
		if _, err := s.db.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	v := signedRelease(t, 1, [32]byte{}, 1, 1)
	exec("CREATE TEMP TRIGGER fail_event BEFORE INSERT ON release_event BEGIN SELECT RAISE(IGNORE); END")
	if s.AuthorizeRelease(ctx, v) == nil || !errors.Is(s.CheckRelease(ctx, v.Pin()), release.ErrInvalid) {
		t.Fatal("failed event committed release")
	}
	releaseLog(t, s, 0)
	exec("DROP TRIGGER fail_event")
	if err := s.AuthorizeRelease(ctx, v); err != nil {
		t.Fatal(err)
	}
	if err := s.PinActivation(ctx, v.Pin(), [32]byte{1}); err != nil {
		t.Fatal(err)
	}
	for _, mutation := range []string{
		"UPDATE release_event SET network='untrusted name'",
		"UPDATE release_event SET digest=randomblob(32)",
		"UPDATE release_event SET kind='revoked'",
		"UPDATE release_event SET kind='activated' WHERE kind='approved'",
		"DELETE FROM release_event WHERE kind='activated'",
		"DELETE FROM release_event WHERE kind='approved'",
		"UPDATE release_event SET sequence=99 WHERE kind='activated'",
	} {
		exec("SAVEPOINT damage")
		exec(mutation)
		if got, err := s.ReleaseHistory(ctx); !errors.Is(err, ErrState) || got.Agents != 0 || got.Entries != nil {
			t.Fatal("damaged release history returned", mutation, err)
		}
		exec("ROLLBACK TO damage")
		exec("RELEASE damage")
	}
	exec("DROP TABLE release_event")
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if reopened, err := Open(ctx, dir); !errors.Is(err, ErrState) || reopened != nil {
		if reopened != nil {
			reopened.Close()
		}
		t.Fatal("missing history schema accepted", err)
	}
}
