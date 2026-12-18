//go:build darwin || linux

package storage

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"errors"
	"sync"
	"testing"
	"time"

	"bunker.local/node/internal/records"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/storage/statedb"
)

func stagingClock(t *testing.T, s *Store) int64 {
	t.Helper()
	var ms int64
	if err := s.db.QueryRowContext(t.Context(), "SELECT observed_ms FROM provider_lease_clock WHERE singleton = 1").Scan(&ms); err != nil {
		t.Fatal(err)
	}
	return ms
}

func TestStagingRequiresLiveStartableApproval(t *testing.T) {
	ctx := t.Context()
	s := mustOpen(t, privateDir(t))
	now := time.Now().Unix()
	genesis, plan, _ := signedReleaseAt(t, 1, [32]byte{}, 1, 1, now-1)
	expired, _, _ := signedReleaseAt(t, 1, [32]byte{}, 1, 1, now-90)
	future, _, _ := signedReleaseAt(t, 1, [32]byte{}, 1, 1, now+90)
	plan.Author.RequestableEffects = []string{"build", "propose-release"}
	seed := sha256.Sum256([]byte("disposable proposal only"))
	key := ed25519.NewKeyFromSeed(seed[:])
	p := genesis.Pin()
	p.Owner = [32]byte(key.Public().(ed25519.PublicKey))
	body, err := release.ForReview(ctx, plan, release.Review{
		Owner: p.Owner, Agent: p.Agent, Generation: 1, Evidence: [32]byte{1}, Issued: now - 1, Expires: now + 60,
	}, []byte("\x00asm\x0d\x00\x01\x00"))
	if err != nil {
		t.Fatal(err)
	}
	approval, err := records.Seal(key, body)
	if err != nil {
		t.Fatal(err)
	}
	p.Digest = sha256.Sum256(body)
	proposeOnly, err := release.Verify(ctx, plan, p, approval, time.Now())
	if err != nil || proposeOnly.CanStart() {
		t.Fatal("expected proposal approval without start authority", err)
	}
	for _, invalid := range []release.Verified{{}, expired, future, proposeOnly} {
		if err := s.AuthorizeStaging(ctx, invalid, release.History{}); !errors.Is(err, release.ErrInvalid) {
			t.Fatal("accepted invalid staging authority", err)
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := s.AuthorizeStaging(canceled, genesis, release.History{}); !errors.Is(err, context.Canceled) {
		t.Fatal("lost cancellation", err)
	}
	if err := (*Store)(nil).AuthorizeStaging(ctx, genesis, release.History{}); !errors.Is(err, ErrState) {
		t.Fatal("accepted missing store", err)
	}
	if stagingClock(t, s) != 0 || !errors.Is(s.CheckRelease(ctx, p), release.ErrInvalid) {
		t.Fatal("failed admission persisted state")
	}
	if err := s.AuthorizeStaging(ctx, genesis, release.History{}); err != nil {
		t.Fatal("fresh staging", err)
	}
	if err := s.CheckRelease(ctx, genesis.Pin()); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(s.CheckActivation(ctx, genesis.Pin(), [32]byte{1}), release.ErrInvalid) ||
		!errors.Is(s.CheckReader(ctx, genesis.Pin(), [32]byte{1}), release.ErrInvalid) {
		t.Fatal("staging granted activation or reader rights")
	}
}

func TestStagingSignedChainAndTombstones(t *testing.T) {
	ctx := t.Context()
	now := time.Now().Unix()
	first, plan, one := signedReleaseAt(t, 1, [32]byte{}, 1, 1, now-12)
	second, _, two := signedReleaseAt(t, 2, first.Pin().Digest, 1, 2, now-10)
	third, _, _ := signedReleaseAt(t, 3, second.Pin().Digest, 1, 3, now-10)
	history := func(v release.Verified, prior ...[]byte) release.History {
		t.Helper()
		h, err := release.VerifyHistory(ctx, plan, v, first.Pin().Digest, prior, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	h2, h3 := history(second, one), history(third, one, two)
	for _, scenario := range []string{"fresh", "advance", "fork", "other-owner", "withdrawn", "activated", "rollback"} {
		t.Run(scenario, func(t *testing.T) {
			dir := privateDir(t)
			s := mustOpen(t, dir)
			ok := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			deny := func(v release.Verified, h release.History) {
				t.Helper()
				before := stagingClock(t, s)
				if err := s.AuthorizeStaging(ctx, v, h); !errors.Is(err, release.ErrInvalid) {
					t.Fatal("expected staging refusal", err)
				}
				if stagingClock(t, s) != before {
					t.Fatal("failed update committed clock")
				}
			}
			empty := release.History{}
			deny(second, empty)
			deny(third, h2)
			deny(second, h3)
			switch scenario {
			case "fresh":
				// Full history on a fresh machine, without first enrolling
				// either a provider or reader checkpoint for an ancestor.
			case "advance":
				ok(s.AuthorizeStaging(ctx, first, empty))
				ok(s.AuthorizeStaging(ctx, first, empty))
				deny(second, empty)
				deny(third, empty)
				ok(s.AuthorizeStaging(ctx, second, h2))
				deny(second, empty)
				ok(s.CheckRelease(ctx, second.Pin()))
			case "fork":
				fork, _, _ := signedReleaseAt(t, 2, first.Pin().Digest, 1, 9, now-10)
				ok(s.AuthorizeStaging(ctx, fork, history(fork, one)))
				deny(second, h2)
				deny(third, h3)
				ok(s.CheckRelease(ctx, fork.Pin()))
				return
			case "other-owner":
				wrong, _, _ := signedReleaseAt(t, 1, [32]byte{}, 2, 1, now-12)
				ok(s.AuthorizeStaging(ctx, wrong, empty))
				deny(first, empty)
				deny(third, h3)
				ok(s.CheckRelease(ctx, wrong.Pin()))
				return
			case "withdrawn":
				ok(s.AuthorizeStaging(ctx, first, empty))
				ok(s.RevokeRelease(ctx, first.Pin()))
				deny(first, empty)
			case "activated":
				ok(s.AuthorizeStaging(ctx, second, h2))
				ok(s.PinActivation(ctx, second.Pin(), [32]byte{1}))
				deny(second, h2)
				ok(s.CheckActivation(ctx, second.Pin(), [32]byte{1}))
			case "rollback":
				// A last-step failure must undo every intermediate write.
				_, err := s.db.ExecContext(ctx, "CREATE TRIGGER damage_staging AFTER UPDATE OF generation ON release_head WHEN NEW.generation = 3 BEGIN UPDATE release_head SET activation=randomblob(32); END")
				ok(err)
				deny(third, h3)
				genesis := first.Pin()
				if _, err := statedb.New(s.db).GetReleaseHead(ctx, statedb.GetReleaseHeadParams{Network: genesis.Network, Agent: genesis.Agent[:]}); !errors.Is(err, sql.ErrNoRows) {
					t.Fatal("partial staging escaped rollback", err)
				}
				return
			}
			ok(s.AuthorizeStaging(ctx, third, h3))
			ok(s.CheckRelease(ctx, third.Pin()))
			ok(s.Close())
			s = mustOpen(t, dir)
			ok(s.AuthorizeStaging(ctx, third, h3))
			deny(first, empty)
			deny(second, h2)
			ok(s.RevokeRelease(ctx, third.Pin()))
			ok(s.Shutdown(ctx))
			s = mustOpen(t, dir)
			deny(third, h3)
			if !errors.Is(s.CheckRelease(ctx, third.Pin()), release.ErrInvalid) {
				t.Fatal("revived withdrawn staging")
			}
		})
	}
}

func TestStagingConcurrentForks(t *testing.T) {
	ctx := t.Context()
	s := mustOpen(t, privateDir(t))
	now := time.Now().Unix()
	first, plan, one := signedReleaseAt(t, 1, [32]byte{}, 1, 1, now-120)
	var forks [2]release.Verified
	var proofs [2]release.History
	for i := range forks {
		forks[i], _, _ = signedReleaseAt(t, 2, first.Pin().Digest, 1, byte(i+1), now-1)
		h, err := release.VerifyHistory(ctx, plan, forks[i], first.Pin().Digest, [][]byte{one}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		proofs[i] = h
	}
	var outcomes [12]error
	var group sync.WaitGroup
	start := make(chan struct{})
	for i := range outcomes {
		group.Go(func() {
			<-start
			outcomes[i] = s.AuthorizeStaging(ctx, forks[i%2], proofs[i%2])
		})
	}
	close(start)
	group.Wait()
	winner := 0
	if s.CheckRelease(ctx, forks[1].Pin()) == nil {
		winner = 1
	}
	if s.CheckRelease(ctx, forks[winner].Pin()) != nil {
		t.Fatal("neither release committed")
	}
	for i, err := range outcomes {
		if i%2 == winner && err != nil || i%2 != winner && !errors.Is(err, release.ErrInvalid) {
			t.Fatal("inconsistent branch or retry", i, err)
		}
	}
}
