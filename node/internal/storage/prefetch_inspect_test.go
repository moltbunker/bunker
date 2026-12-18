//go:build darwin || linux

package storage

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"bunker.local/node/internal/release"
	"bunker.local/node/internal/storage/statedb"
)

func lookupPin(pin PrefetchPin) PrefetchPin {
	pin.Receipt = [32]byte{}
	return pin
}

func inspectClock(t *testing.T, dir string) int64 {
	t.Helper()
	db, err := connect(t.Context(), filepath.Join(dir, stateFile))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	at, err := statedb.New(db).SelectionClock(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return at
}

func TestInspectPrefetchLostReceipt(t *testing.T) {
	dir, s, v, held, pin := prefetchFixture(t)
	ctx := t.Context()
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	lookup := lookupPin(pin)
	want := PrefetchStatus{Receipt: pin.Receipt, StartsMS: held.StartsMS}
	if retry, err := ReleasePrefetch(ctx, dir, v, lookup); err == nil || retry {
		t.Fatal("withdrawal without an explicit receipt")
	}
	for range 2 {
		got, err := InspectPrefetch(ctx, dir, v, lookup)
		if err != nil || got != want {
			t.Fatal("missing inspection result", err)
		}
		checkPrefetchSession(t, dir, held.ID, "held", 1, 1)
		if inspectClock(t, dir) != held.AcceptedMS {
			t.Fatal("inspection advanced clock")
		}
	}
	// Simulate losing the response after a successful operator withdrawal.
	if _, err := ReleasePrefetch(ctx, dir, v, pin); err != nil {
		t.Fatal(err)
	}
	clock := inspectClock(t, dir)
	want.Released = true
	got, err := InspectPrefetch(ctx, dir, v, lookup)
	if err != nil || got != want || inspectClock(t, dir) != clock {
		t.Fatal("lost release response or changed clock", err)
	}
	checkPrefetchSession(t, dir, held.ID, "released", 1, 1)
	lookup.Receipt = got.Receipt
	if retry, err := ReleasePrefetch(ctx, dir, v, lookup); err != nil || !retry {
		t.Fatal("exact retry", err)
	}
}

func TestInspectPrefetchScope(t *testing.T) {
	dir, s, v, held, pin := prefetchFixture(t)
	ctx := t.Context()
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	_, other := stagingPeer(t)
	key := [32]byte(other.Public())
	for name, change := range map[string]func(*PrefetchPin){
		"provider":   func(p *PrefetchPin) { p.Provider = key },
		"requester":  func(p *PrefetchPin) { p.Requester = key },
		"receipt":    func(p *PrefetchPin) { p.Receipt = pin.Receipt },
		"slot":       func(p *PrefetchPin) { p.Slot = 3 },
		"local":      func(p *PrefetchPin) { p.Slot = 1 },
		"deployment": func(p *PrefetchPin) { p.Deployment = "dep-ffffffffffffffffffffffffffffffff" },
		"lease":      func(p *PrefetchPin) { p.Lease = "another" },
	} {
		t.Run(name, func(t *testing.T) {
			bad := lookupPin(pin)
			change(&bad)
			if got, err := InspectPrefetch(ctx, dir, v, bad); err == nil || got != (PrefetchStatus{}) {
				t.Fatal("disclosed unrelated receipt")
			}
		})
	}
	fork, _, _ := signedReleaseAt(t, 1, [32]byte{}, 1, 2, v.Issued())
	for _, invalid := range []release.Verified{{}, fork} {
		if got, err := InspectPrefetch(ctx, dir, invalid, lookupPin(pin)); err == nil || got != (PrefetchStatus{}) {
			t.Fatal("disclosed receipt for another release")
		}
	}
	if inspectClock(t, dir) != held.AcceptedMS {
		t.Fatal("failed inspection changed clock")
	}
	checkPrefetchSession(t, dir, held.ID, "held", 1, 1)
}

func TestInspectPrefetchWindow(t *testing.T) {
	dir, s, v, h, pin := prefetchFixture(t)
	ctx := t.Context()
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	for _, at := range []int64{h.AcceptedMS, h.StartsMS - 1, h.StartsMS, h.StartsMS + 1, h.EndsMS - 1} {
		got, err := inspectPrefetch(ctx, dir, v, lookupPin(pin), prefetchTime(at))
		if err != nil || got != (PrefetchStatus{Receipt: pin.Receipt, StartsMS: h.StartsMS}) {
			t.Fatal("valid unissued hold", at, err)
		}
	}
	for _, timing := range []struct{ first, last int64 }{
		{h.AcceptedMS - 1, h.AcceptedMS},
		{h.StartsMS, h.StartsMS - 1},
		{h.EndsMS - 1, h.EndsMS},
		{h.EndsMS, h.EndsMS},
	} {
		ms := timing.first
		got, err := inspectPrefetch(ctx, dir, v, lookupPin(pin), func() time.Time {
			at := ms
			ms = timing.last
			return time.UnixMilli(at)
		})
		if err == nil || got != (PrefetchStatus{}) {
			t.Fatal("disclosed receipt across invalid time", timing)
		}
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	calls := 0
	got, err := inspectPrefetch(cancelCtx, dir, v, lookupPin(pin), func() time.Time {
		calls++
		if calls == 2 {
			cancel()
		}
		return time.UnixMilli(h.StartsMS)
	})
	if !errors.Is(err, context.Canceled) || got != (PrefetchStatus{}) || inspectClock(t, dir) != h.AcceptedMS {
		t.Fatal("late cancellation or clock change", err)
	}
	checkPrefetchSession(t, dir, h.ID, "held", 1, 1)
}

func TestPrefetchSessionProofRequired(t *testing.T) {
	for _, terminal := range []bool{false, true} {
		phase := "held"
		if terminal {
			phase = "released"
		}
		for _, change := range []struct{ name, statement string }{
			{"legacy", "DELETE FROM provider_proof"},
			{"sealed", "UPDATE provider_proof SET status='sealed'"},
			{"wrong-digest", "UPDATE provider_proof SET receipt_sha256=randomblob(32)"},
			{"altered-signature", "UPDATE provider_lease SET proposal=randomblob(length(proposal))"},
		} {
			t.Run(phase+"/"+change.name, func(t *testing.T) {
				dir, s, v, held, pin := prefetchFixture(t)
				ctx := t.Context()
				if terminal {
					if _, err := releasePrefetch(ctx, s.db, v, pin, prefetchTime(held.AcceptedMS)); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := s.db.ExecContext(ctx, change.statement); err != nil {
					t.Fatal(err)
				}
				for _, ms := range []int64{held.AcceptedMS, held.StartsMS + 1} {
					if replay, err := releasePrefetch(ctx, s.db, v, pin, prefetchTime(ms)); err == nil || replay {
						t.Fatal("withdrawal without proof of non-issuance")
					}
				}
				if err := s.Shutdown(ctx); err != nil {
					t.Fatal(err)
				}
				if replay, err := ReleasePrefetch(ctx, dir, v, pin); err == nil || replay {
					t.Fatal("unverified offline withdrawal")
				}
				for _, ms := range []int64{held.AcceptedMS, held.StartsMS + 1} {
					got, err := inspectPrefetch(ctx, dir, v, lookupPin(pin), prefetchTime(ms))
					if err == nil || got != (PrefetchStatus{}) {
						t.Fatal("unverified receipt disclosed")
					}
				}
				if inspectClock(t, dir) != held.AcceptedMS {
					t.Fatal("denial changed clock")
				}
				checkPrefetchSession(t, dir, held.ID, phase, 1, 1)
			})
		}
	}
}

func TestReleasePrefetchDuringServingWindow(t *testing.T) {
	_, s, v, h, pin := prefetchFixture(t)
	ctx := t.Context()
	if replay, err := releasePrefetch(ctx, s.db, v, pin, prefetchTime(h.StartsMS)); err != nil || replay {
		t.Fatal("fresh withdrawal at start", err)
	}
	if err := s.SealProviderProof(ctx, h, h.StartsMS+1); !errors.Is(err, ErrLeaseConflict) {
		t.Fatal("released reservation could still issue a proof", err)
	}
	if replay, err := releasePrefetch(ctx, s.db, v, pin, prefetchTime(h.EndsMS-1)); err != nil || !replay {
		t.Fatal("late exact retry", err)
	}
}
