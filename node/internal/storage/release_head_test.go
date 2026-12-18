package storage

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"io/fs"
	"math"
	"os"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/release"
)

// Disposable signed records exercise the release checkpoint only. The bytes
// have a component header but are never passed to a worker.
func signedRelease(t *testing.T, generation uint64, previous [32]byte, owner, variant byte) release.Verified {
	t.Helper()
	v, _, _ := signedReleaseRecord(t, generation, previous, owner, variant)
	return v
}

func signedReleaseRecord(t *testing.T, generation uint64, previous [32]byte, owner, variant byte) (release.Verified, manifest.Plan, []byte) {
	t.Helper()
	return signedReleaseAt(t, generation, previous, owner, variant, 1_800_000_000)
}

func signedReleaseAt(t *testing.T, generation uint64, previous [32]byte, owner, variant byte, issued int64) (release.Verified, manifest.Plan, []byte) {
	t.Helper()
	raw, err := os.ReadFile("../../../paper-index.yaml")
	if err != nil {
		t.Fatal(err)
	}
	plan, err := manifest.ParseYAML(raw)
	if err != nil {
		t.Fatal(err)
	}
	seed := sha256.Sum256(append([]byte("disposable release signer "), owner))
	key := ed25519.NewKeyFromSeed(seed[:])
	r := release.Review{
		Generation: generation, Previous: previous, Owner: [32]byte(key.Public().(ed25519.PublicKey)),
		Agent: sha256.Sum256([]byte("checkpoint agent")), Evidence: sha256.Sum256([]byte{variant}),
		Issued: issued, Expires: issued + 60,
	}
	body, err := release.ForReview(t.Context(), plan, r, []byte{0, 'a', 's', 'm', 13, 0, 1, 0, variant})
	if err != nil {
		t.Fatal(err)
	}
	raw, err = records.Seal(key, body)
	if err != nil {
		t.Fatal(err)
	}
	p := release.Pin{Network: plan.Network.Alias, Agent: r.Agent, Owner: r.Owner, Generation: generation, Digest: sha256.Sum256(body)}
	v, err := release.Verify(t.Context(), plan, p, raw, time.Unix(r.Issued, 0))
	if err != nil {
		t.Fatal(err)
	}
	return v, plan, raw
}

func TestReleaseHeadChain(t *testing.T) {
	ctx, dir := t.Context(), privateDir(t)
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
			t.Fatal("expected release rejection", err)
		}
	}
	first := signedRelease(t, 1, [32]byte{}, 1, 1)
	second := signedRelease(t, 2, first.Pin().Digest, 1, 2)
	third := signedRelease(t, 3, second.Pin().Digest, 1, 3)
	deny(s.AuthorizeRelease(ctx, release.Verified{}))
	deny(s.AuthorizeRelease(ctx, second))
	deny(s.CheckRelease(ctx, first.Pin()))
	deny(s.RevokeRelease(ctx, first.Pin()))
	ok(s.AuthorizeRelease(ctx, first))
	ok(s.AuthorizeRelease(ctx, first))
	p := first.Pin()
	for _, change := range []func(*release.Pin){
		func(p *release.Pin) { p.Network = "other" },
		func(p *release.Pin) { p.Owner = signedRelease(t, 1, [32]byte{}, 2, 1).Pin().Owner },
		func(p *release.Pin) { p.Agent[0] ^= 1 },
		func(p *release.Pin) { p.Generation++ },
		func(p *release.Pin) { p.Generation = math.MaxUint64 },
		func(p *release.Pin) { p.Digest[0] ^= 1 },
	} {
		wrong := p
		change(&wrong)
		deny(s.CheckRelease(ctx, wrong))
		deny(s.RevokeRelease(ctx, wrong))
	}
	deny(s.AuthorizeRelease(ctx, signedRelease(t, 1, [32]byte{}, 1, 99)))
	deny(s.AuthorizeRelease(ctx, signedRelease(t, 1, [32]byte{}, 2, 1)))
	deny(s.AuthorizeRelease(ctx, signedRelease(t, 2, p.Digest, 2, 2)))
	deny(s.AuthorizeRelease(ctx, signedRelease(t, 2, [32]byte{99}, 1, 2)))
	deny(s.AuthorizeRelease(ctx, signedRelease(t, 3, p.Digest, 1, 3)))
	ok(s.CheckRelease(ctx, p))
	ok(s.AuthorizeRelease(ctx, second))
	ok(s.Shutdown(ctx))

	s = mustOpen(t, dir)
	deny(s.CheckRelease(ctx, p))
	deny(s.AuthorizeRelease(ctx, first))
	deny(s.RevokeRelease(ctx, p))
	ok(s.CheckRelease(ctx, second.Pin()))
	ok(s.AuthorizeRelease(ctx, second))
	ok(s.RevokeRelease(ctx, second.Pin()))
	ok(s.RevokeRelease(ctx, second.Pin()))
	ok(s.Close())

	s = mustOpen(t, dir)
	if !s.Recovered() {
		t.Fatal("expected dirty restart")
	}
	deny(s.CheckRelease(ctx, second.Pin()))
	deny(s.AuthorizeRelease(ctx, second))
	deny(s.AuthorizeRelease(ctx, signedRelease(t, 2, p.Digest, 1, 99)))
	deny(s.AuthorizeRelease(ctx, signedRelease(t, 3, p.Digest, 1, 3)))
	ok(s.AuthorizeRelease(ctx, third))
	deny(s.RevokeRelease(ctx, second.Pin()))
	ok(s.CheckRelease(ctx, third.Pin()))
}

func TestReleaseHeadConcurrentDecisions(t *testing.T) {
	ctx, dir := t.Context(), privateDir(t)
	s := mustOpen(t, dir)
	var head release.Pin
	var current release.Verified
	for _, generation := range []uint64{1, 2} {
		const competitors = 8
		var results [competitors]error
		var forks [competitors]release.Verified
		for i := range forks {
			forks[i] = signedRelease(t, generation, head.Digest, 1, byte(i))
		}
		var group sync.WaitGroup
		start := make(chan struct{})
		for i := range forks {
			group.Go(func() {
				<-start
				results[i] = s.AuthorizeRelease(ctx, forks[i])
			})
		}
		close(start)
		group.Wait()
		winners := 0
		for i, err := range results {
			if err == nil {
				winners++
				current = forks[i]
				head = current.Pin()
			} else if !errors.Is(err, release.ErrInvalid) {
				t.Fatal(err)
			}
		}
		if winners != 1 || s.CheckRelease(ctx, head) != nil {
			t.Fatal("fork accepted", winners)
		}
	}
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, dir)
	if err := s.CheckRelease(ctx, head); err != nil {
		t.Fatal(err)
	}
	// An authorization retry may observe the old active head before revoke,
	// but must never re-enable that generation after the revocation wins.
	var group sync.WaitGroup
	start := make(chan struct{})
	for range 8 {
		group.Go(func() {
			<-start
			if err := s.AuthorizeRelease(ctx, current); err != nil && !errors.Is(err, release.ErrInvalid) {
				t.Error(err)
			}
		})
	}
	close(start)
	err := s.RevokeRelease(ctx, head)
	group.Wait()
	if err != nil || !errors.Is(s.CheckRelease(ctx, head), release.ErrInvalid) {
		t.Fatal("revocation lost to concurrent retry", err)
	}
}

func TestReleaseHeadCancellationAndRollback(t *testing.T) {
	s := mustOpen(t, privateDir(t))
	first := signedRelease(t, 1, [32]byte{}, 1, 1)
	next := signedRelease(t, 2, first.Pin().Digest, 1, 2)
	if err := s.AuthorizeRelease(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, err := range []error{s.CheckRelease(ctx, first.Pin()), s.RevokeRelease(ctx, first.Pin()), s.AuthorizeRelease(ctx, next)} {
		if !errors.Is(err, context.Canceled) {
			t.Fatal("ignored cancellation", err)
		}
	}
	// A write that appears to succeed but installs an unexpected head must
	// roll back before the caller can observe a successful decision.
	if _, err := s.db.ExecContext(t.Context(), "CREATE TRIGGER damage_head AFTER UPDATE OF generation ON release_head BEGIN UPDATE release_head SET revoked=1; END"); err != nil {
		t.Fatal(err)
	}
	if err := s.AuthorizeRelease(t.Context(), next); !errors.Is(err, release.ErrInvalid) {
		t.Fatal("unexpected head committed", err)
	}
	if err := s.CheckRelease(t.Context(), first.Pin()); err != nil {
		t.Fatal(err)
	}
}

func TestReleaseHeadUpgradeAndLoss(t *testing.T) {
	ctx, dir := t.Context(), privateDir(t)
	files, err := fs.Glob(schema, "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	old := fstest.MapFS{}
	for _, name := range files {
		if name >= "00011_" {
			continue
		}
		raw, err := fs.ReadFile(schema, name)
		if err != nil {
			t.Fatal(err)
		}
		old[name] = &fstest.MapFile{Data: raw}
	}
	s, err := open(ctx, dir, old)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	prior, err := s.BeginIntent(ctx, "cli:fixture", "prior", buildHash("plan"), testApproval)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, dir)
	got, err := s.InspectIntent(ctx, "cli:fixture", prior.ID)
	if err != nil || got.Digest != prior.Digest || s.Generation() != 2 || s.Recovered() {
		t.Fatal("migration lost prior intent", err)
	}
	first := signedRelease(t, 1, [32]byte{}, 1, 1)
	if err := s.AuthorizeRelease(ctx, first); err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeRelease(ctx, first.Pin()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, "DROP TABLE release_head"); err != nil {
		t.Fatal(err)
	}
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if db, err := Open(ctx, dir); !errors.Is(err, ErrState) {
		if db != nil {
			_ = db.Close()
		}
		t.Fatal("lost release ledger not detected", err)
	}
}
