//go:build darwin || linux

package storage

import (
	"context"
	"crypto/sha256"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"bunker.local/node/internal/release"
	"bunker.local/node/internal/storage/statedb"
)

func prefetchFixture(t *testing.T) (string, *Store, release.Verified, LeaseRecord, PrefetchPin) {
	t.Helper()
	ctx := t.Context()
	dir, provider := stagingPeer(t)
	_, requester := stagingPeer(t)
	s := mustOpen(t, dir)
	if err := s.BindPeer(ctx, provider.Public()); err != nil {
		t.Fatal(err)
	}
	v, _, _ := signedReleaseAt(t, 1, [32]byte{}, 1, 1, time.Now().Unix()-2)
	if err := s.AuthorizeStaging(ctx, v, release.History{}); err != nil {
		t.Fatal(err)
	}
	h := signedStagingHold(t, provider, requester, v)
	if err := s.HoldLease(ctx, h, h.Reserved); err != nil {
		t.Fatal(err)
	}
	pin := PrefetchPin{
		Provider: h.Provider, Requester: h.Requester, Receipt: sha256.Sum256(h.Receipt),
		Deployment: h.Deployment, Lease: h.ID, Slot: h.Slot,
	}
	return dir, s, v, h, pin
}

func prefetchTime(ms int64) func() time.Time {
	return func() time.Time { return time.UnixMilli(ms) }
}

func TestReleasePrefetchRetryAndRestart(t *testing.T) {
	ctx := t.Context()
	dir, s, v, h, pin := prefetchFixture(t)
	var fresh atomic.Int32
	var group sync.WaitGroup
	for range 6 {
		group.Go(func() {
			retry, err := releasePrefetch(ctx, s.db, v, pin, prefetchTime(h.AcceptedMS))
			if err != nil {
				t.Error(err)
			} else if !retry {
				fresh.Add(1)
			}
		})
	}
	group.Wait()
	if fresh.Load() != 1 {
		t.Fatal("expected one transition", fresh.Load())
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, dir)
	if err := s.HoldLease(ctx, h, h.Reserved); !errors.Is(err, ErrLeaseConflict) {
		t.Fatal("released lease revived after restart", err)
	}
	// An unissued hold can be withdrawn after the serving window starts.
	last := h.EndsMS - 1
	if retry, err := releasePrefetch(ctx, s.db, v, pin, prefetchTime(last)); !retry || err != nil {
		t.Fatal("lost release response", retry, err)
	}
	if stagingClock(t, s) != last {
		t.Fatal("retry failed to fence the observed clock")
	}
	got, terminal, err := prefetchRecord(ctx, statedb.New(s.db), h.ID)
	if err != nil || !terminal || !got.Equal(h) {
		t.Fatal("signed reservation history changed", err)
	}
	wrong := pin
	wrong.Receipt[0] ^= 1
	if retry, err := releasePrefetch(ctx, s.db, v, wrong, prefetchTime(last)); err == nil || retry {
		t.Fatal("unrelated release treated as a retry")
	}
	if retry, err := releasePrefetch(ctx, s.db, v, pin, prefetchTime(h.EndsMS)); err == nil || retry {
		t.Fatal("expired retry accepted")
	}
	if err := s.PinActivation(ctx, v.Pin(), [32]byte{1}); err != nil {
		t.Fatal(err)
	}
	if retry, err := releasePrefetch(ctx, s.db, v, pin, prefetchTime(last)); err == nil || retry {
		t.Fatal("retry ignored a changed checkpoint")
	}
}

func TestReleasePrefetchClock(t *testing.T) {
	ctx := t.Context()
	_, s, v, h, pin := prefetchFixture(t)
	at := h.AcceptedMS + 10
	if _, err := s.HeldLeases(ctx, at); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		name        string
		first, last int64
		want        error
	}{
		{"entry rollback", at - 1, at, ErrLeaseClock},
		{"final rollback", at + 2, at + 1, ErrLeaseClock},
		{"crossing end", h.EndsMS - 1, h.EndsMS, ErrLeaseConflict},
		{"expiry", h.EndsMS, h.EndsMS, release.ErrInvalid},
	} {
		t.Run(step.name, func(t *testing.T) {
			ms := step.first
			retry, err := releasePrefetch(ctx, s.db, v, pin, func() time.Time {
				current := ms
				ms = step.last
				return time.UnixMilli(current)
			})
			if retry || !errors.Is(err, step.want) {
				t.Fatal("invalid window", retry, err)
			}
			got, terminal, err := prefetchRecord(ctx, statedb.New(s.db), h.ID)
			if err != nil || terminal || !h.Equal(got) || stagingClock(t, s) != at {
				t.Fatal("rejection changed reservation or clock", err)
			}
		})
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	calls := 0
	retry, err := releasePrefetch(cancelCtx, s.db, v, pin, func() time.Time {
		calls++
		if calls == 2 {
			cancel()
		}
		return time.UnixMilli(at + 1)
	})
	if retry || !errors.Is(err, context.Canceled) || stagingClock(t, s) != at {
		t.Fatal("lost cancellation", retry, err)
	}
	if retry, err := releasePrefetch(ctx, s.db, v, pin, prefetchTime(at)); err != nil || retry {
		t.Fatal("cancellation consumed the reservation", retry, err)
	}
}

func TestReleasePrefetchScope(t *testing.T) {
	ctx := t.Context()
	_, s, v, h, pin := prefetchFixture(t)
	_, other := stagingPeer(t)
	key := [32]byte(other.Public())
	now := prefetchTime(h.AcceptedMS + 1)
	for name, change := range map[string]func(*PrefetchPin){
		"provider":   func(p *PrefetchPin) { p.Provider = key },
		"requester":  func(p *PrefetchPin) { p.Requester = key },
		"receipt":    func(p *PrefetchPin) { p.Receipt[0] ^= 1 },
		"missing":    func(p *PrefetchPin) { p.Receipt = [32]byte{} },
		"hybrid":     func(p *PrefetchPin) { p.Requester = p.Provider },
		"owner":      func(p *PrefetchPin) { p.Requester = v.Pin().Owner },
		"slot":       func(p *PrefetchPin) { p.Slot = 3 },
		"local":      func(p *PrefetchPin) { p.Slot = 1 },
		"deployment": func(p *PrefetchPin) { p.Deployment = "dep-ffffffffffffffffffffffffffffffff" },
		"lease":      func(p *PrefetchPin) { p.Lease = "another" },
	} {
		t.Run(name, func(t *testing.T) {
			wrong := pin
			change(&wrong)
			if retry, err := releasePrefetch(ctx, s.db, v, wrong, now); err == nil || retry {
				t.Fatal("unrelated release accepted")
			}
		})
	}
	fork, _, _ := signedReleaseAt(t, 1, [32]byte{}, 1, 2, v.Issued())
	for _, wrong := range []release.Verified{{}, fork} {
		if retry, err := releasePrefetch(ctx, s.db, wrong, pin, now); !errors.Is(err, release.ErrInvalid) || retry {
			t.Fatal("unapproved release accepted", err)
		}
	}
	if stagingClock(t, s) != h.AcceptedMS {
		t.Fatal("rejected pin advanced the clock")
	}
	if retry, err := releasePrefetch(ctx, s.db, v, pin, now); err != nil || retry {
		t.Fatal("rejected pin consumed the reservation", retry, err)
	}
}

func TestReleasePrefetchRejectsInvalidState(t *testing.T) {
	for _, failure := range []string{"peer", "clock", "proposal", "receipt", "index", "revoked", "superseded", "activated", "expired", "readback"} {
		t.Run(failure, func(t *testing.T) {
			ctx := t.Context()
			_, s, v, h, pin := prefetchFixture(t)
			exec := func(statement string, args ...any) {
				t.Helper()
				if _, err := s.db.ExecContext(ctx, statement, args...); err != nil {
					t.Fatal(err)
				}
			}
			switch failure {
			case "peer":
				exec("UPDATE peer_pin SET public_key = ?", h.Requester[:])
			case "clock":
				exec("UPDATE provider_lease_clock SET observed_ms = ?", h.AcceptedMS-1)
			case "proposal":
				h.Proposal[0] ^= 1
				exec("UPDATE provider_lease SET proposal = ?", h.Proposal)
			case "receipt":
				h.Receipt[0] ^= 1
				pin.Receipt = sha256.Sum256(h.Receipt)
				exec("UPDATE provider_lease SET receipt = ?", h.Receipt)
			case "index":
				exec("UPDATE provider_lease SET storage_bytes = storage_bytes + 1")
			case "revoked":
				if err := s.RevokeRelease(ctx, v.Pin()); err != nil {
					t.Fatal(err)
				}
			case "superseded":
				next, _, _ := signedReleaseAt(t, 2, v.Pin().Digest, 1, 2, v.Issued()+1)
				if err := s.AuthorizeRelease(ctx, next); err != nil {
					t.Fatal(err)
				}
			case "activated":
				if err := s.PinActivation(ctx, v.Pin(), [32]byte{1}); err != nil {
					t.Fatal(err)
				}
			case "expired":
				exec("UPDATE provider_lease SET phase = 'expired'")
			case "readback":
				exec("CREATE TEMP TRIGGER alter_debit AFTER UPDATE OF phase ON provider_lease BEGIN UPDATE provider_lease SET jobs = jobs + 1; END")
			}
			before := stagingClock(t, s)
			q := statedb.New(s.db)
			row, err := q.GetProviderLease(ctx, h.ID)
			if err != nil {
				t.Fatal(err)
			}
			retry, err := releasePrefetch(ctx, s.db, v, pin, prefetchTime(h.AcceptedMS+1))
			if err == nil || retry || stagingClock(t, s) != before {
				t.Fatal("invalid state accepted or clock advanced", err)
			}
			after, err := q.GetProviderLease(ctx, h.ID)
			if err != nil || after.Phase != row.Phase || after.Jobs != row.Jobs {
				t.Fatal("invalid state consumed the reservation", err)
			}
		})
	}
}
