//go:build darwin || linux

package storage

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"bunker.local/node/internal/records"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/storage/statedb"
)

func testRetirement(t *testing.T, p release.Pin, key ed25519.PrivateKey) *retirementRecord {
	t.Helper()
	fields := map[uint64]any{1: "bunker/retire-release", 2: 1, 3: p.Network, 4: p.Owner, 5: p.Agent, 6: p.Generation, 7: p.Digest}
	payload, err := records.Canonical(fields)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := records.Seal(key, payload)
	if err != nil {
		t.Fatal(err)
	}
	return &retirementRecord{signed}
}
func remoteRetirement(t *testing.T, v release.Verified) *retirementRecord {
	seed := sha256.Sum256(append([]byte("disposable release signer "), 1))
	return testRetirement(t, v.Pin(), ed25519.NewKeyFromSeed(seed[:]))
}

func TestRetireSealedHold(t *testing.T) {
	ctx := t.Context()
	dir, s, v, h, pin := prefetchFixture(t)
	cert := remoteRetirement(t, v)
	if err := s.SealProviderProof(ctx, h, h.StartsMS); err != nil {
		t.Fatal(err)
	}
	var first atomic.Int32
	var group sync.WaitGroup
	at := prefetchTime(h.StartsMS)
	for range 8 {
		group.Go(func() {
			replay, err := decidePrefetch(ctx, s.db, v, pin, cert, at)
			if err != nil {
				t.Error(err)
			} else if !replay {
				first.Add(1)
			}
		})
	}
	group.Wait()
	if first.Load() != 1 {
		t.Fatal("retirement was not serialized", first.Load())
	}
	requireProviderPhase(t, s, h, "released")
	q := statedb.New(s.db)
	if status, err := providerProofStatus(ctx, q, h); err != nil || status != "sealed" {
		t.Fatal("lost proof history", err)
	}
	if err := s.PinActivation(ctx, v.Pin(), [32]byte{1}); err == nil {
		t.Fatal("retired release activated")
	}
	if err := s.AuthorizeRelease(ctx, v); err == nil {
		t.Fatal("resurrected retirement")
	}
	if err := s.SealProviderProof(ctx, h, h.StartsMS); err == nil {
		t.Fatal("issued fresh proof after retirement")
	}
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	other := stagingSlot(t, h)
	other.Slot, other.ID, other.Job = 3, "another-slot", "another-job"
	if opened, err := OpenStaging(ctx, dir, v, release.History{}, other); opened != nil || !errors.Is(err, ErrStagingSlot) {
		t.Fatal("retired generation staged again", err)
	}
	checkPrefetchSession(t, dir, h.ID, "released", 1, 1)
	if status, err := inspectStaging(ctx, dir, v, lookupPin(pin), cert, at); err != nil || !status.Released || status.Receipt != pin.Receipt {
		t.Fatal("lost terminal receipt", err)
	}
	if _, err := inspectPrefetch(ctx, dir, v, lookupPin(pin), at); err == nil {
		t.Fatal("confused retirement and voluntary withdrawal")
	}
	if _, err := RetireStaging(ctx, dir, v, pin, nil); err == nil {
		t.Fatal("missing certificate accepted")
	}
	s = mustOpen(t, dir)
	next, _, _ := signedReleaseAt(t, 2, v.Pin().Digest, 1, 2, time.Now().Unix()-1)
	if err := s.AuthorizeRelease(ctx, next); err != nil {
		t.Fatal("direct successor blocked", err)
	}
	if _, err := decidePrefetch(ctx, s.db, v, pin, cert, at); err == nil {
		t.Fatal("stale certificate accepted")
	}
	if err := matchRelease(ctx, statedb.New(s.db), next.Pin(), false, nil); err != nil {
		t.Fatal(err)
	}
}

func TestRetireRollback(t *testing.T) {
	ctx := t.Context()
	_, s, v, h, pin := prefetchFixture(t)
	cert := remoteRetirement(t, v)
	q := statedb.New(s.db)
	before := stagingClock(t, s)
	unchanged := func() {
		t.Helper()
		requireProviderPhase(t, s, h, "held")
		if stagingClock(t, s) != before {
			t.Fatal("denial changed clock")
		}
		if _, err := q.GetProviderRetirement(ctx, h.ID); !errors.Is(err, sql.ErrNoRows) {
			t.Fatal("partial retirement", err)
		}
		if err := s.CheckRelease(ctx, v.Pin()); err != nil {
			t.Fatal("partial revocation", err)
		}
	}
	at := prefetchTime(h.AcceptedMS + 1)
	for _, changed := range [][]byte{nil, {}, bytes.Repeat([]byte{1}, release.MaxRetirement+1), append(bytes.Clone(cert.envelope), 0), cert.envelope[1:], pin.Provider[:]} {
		if replay, err := decidePrefetch(ctx, s.db, v, pin, &retirementRecord{changed}, at); err == nil || replay {
			t.Fatal("bad certificate")
		}
		unchanged()
	}
	for _, statement := range []string{
		"BEFORE INSERT ON provider_retirement BEGIN SELECT RAISE(FAIL,'denied'); END",
		"AFTER UPDATE ON release_head BEGIN UPDATE release_head SET revoked=0; END",
		"AFTER INSERT ON provider_retirement BEGIN UPDATE provider_retirement SET envelope=X'01'; END",
		"BEFORE UPDATE ON provider_lease BEGIN SELECT RAISE(IGNORE); END",
		"AFTER UPDATE ON provider_lease BEGIN UPDATE provider_retirement SET receipt_sha256=randomblob(32); END",
	} {
		if _, err := s.db.ExecContext(ctx, "CREATE TEMP TRIGGER fail_retire "+statement); err != nil {
			t.Fatal(err)
		}
		if replay, err := decidePrefetch(ctx, s.db, v, pin, cert, at); err == nil || replay {
			t.Fatal("partial commit", statement)
		}
		if _, err := s.db.ExecContext(ctx, "DROP TRIGGER fail_retire"); err != nil {
			t.Fatal(err)
		}
		unchanged()
	}

	for _, end := range []int64{h.AcceptedMS - 1, h.EndsMS} {
		n := 0
		if _, err := decidePrefetch(ctx, s.db, v, pin, cert, func() time.Time {
			n++
			if n == 1 {
				return at()
			}
			return time.UnixMilli(end)
		}); err == nil {
			t.Fatal("lost clock bound")
		}
		unchanged()
	}
	stop, cancel := context.WithCancel(ctx)
	defer cancel()
	n := 0
	if _, err := decidePrefetch(stop, s.db, v, pin, cert, func() time.Time {
		n++
		if n == 2 {
			cancel()
		}
		return at()
	}); !errors.Is(err, context.Canceled) {
		t.Fatal("lost cancellation", err)
	}
	unchanged()
	if err := s.PinActivation(ctx, v.Pin(), [32]byte{3}); err != nil {
		t.Fatal(err)
	}
	if _, err := decidePrefetch(ctx, s.db, v, pin, cert, at); err == nil {
		t.Fatal("retirement overrode activation")
	}
	requireProviderPhase(t, s, h, "held")
}

func TestRetireInvalidHistory(t *testing.T) {
	for _, tc := range []struct{ name, change string }{
		{"legacy", "DELETE FROM provider_proof"},
		{"unrelated-revocation", "UPDATE release_head SET revoked=1"},
		{"invalid-proof", "UPDATE provider_proof SET receipt_sha256=randomblob(32)"},
		{"receipt", "UPDATE provider_lease SET receipt=randomblob(length(receipt))"},
		{"wrong-budget", "UPDATE provider_lease SET jobs=jobs+1"},
		{"reset-clock", "UPDATE provider_lease_clock SET observed_ms=observed_ms-1"},
		{"other-terminal", "UPDATE provider_lease SET phase='released'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			_, s, v, h, pin := prefetchFixture(t)
			if _, err := s.db.ExecContext(ctx, tc.change); err != nil {
				t.Fatal(err)
			}
			if replay, err := decidePrefetch(ctx, s.db, v, pin, remoteRetirement(t, v), prefetchTime(h.StartsMS)); err == nil || replay {
				t.Fatal("treated broken state as retirement")
			}
		})
	}
}

func TestRetireHybrid(t *testing.T) {
	for _, mode := range []string{"pending", "cancelled", "committed", "failure", "expired-plan", "missing-request"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			s, p, ids := placementFixture(t)
			expiry := time.Unix(time.Now().Unix()+3, 0)
			if mode == "expired-plan" {
				p = anotherPlacement(t, s, p, expiry)
			}
			k, h := stageHybrid(t, s, p, ids[0])
			if err := s.HoldLease(ctx, h, h.Reserved); err != nil {
				t.Fatal(err)
			}
			if err := s.ConfirmLease(ctx, k, h.Proposal, h.Receipt); err != nil {
				t.Fatal(err)
			}
			q := statedb.New(s.db)
			digest := [32]byte{3}
			if err := q.SaveLaunchProposal(ctx, statedb.SaveLaunchProposalParams{DeploymentID: p.deployment, Digest: digest[:], Schedule: []byte{123}}); err != nil {
				t.Fatal(err)
			}
			pin := PrefetchPin{Provider: h.Provider, Requester: h.Requester, Slot: h.Slot, Lease: h.ID, Deployment: h.Deployment, Receipt: sha256.Sum256(h.Receipt)}
			cert := testRetirement(t, p.v.Pin(), placementOwner())
			switch mode {
			case "cancelled":
				if _, err := s.CancelIntent(ctx, p.caller, p.deployment); err != nil {
					t.Fatal(err)
				}
				requireProviderPhase(t, s, h, "held")
			case "committed":
				if err := q.RecordLaunch(ctx, statedb.RecordLaunchParams{DeploymentID: p.deployment, Envelope: []byte{42}}); err != nil {
					t.Fatal(err)
				}
			case "failure":
				if _, err := s.db.ExecContext(ctx, "CREATE TEMP TRIGGER fail_release BEFORE UPDATE ON provider_lease BEGIN SELECT RAISE(FAIL,'denied'); END"); err != nil {
					t.Fatal(err)
				}
			case "missing-request":
				if _, err := s.db.ExecContext(ctx, "DELETE FROM requester_lease"); err != nil {
					t.Fatal(err)
				}
			case "expired-plan":
				sel, err := routing.SelectPlacement(p.v, p.deployment, p.members)
				if err != nil {
					t.Fatal(err)
				}
				dir := s.dir
				if err := s.Shutdown(ctx); err != nil {
					t.Fatal(err)
				}
				timer := time.NewTimer(time.Until(expiry))
				defer timer.Stop()
				select {
				case <-timer.C:
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
				if opened, err := OpenRequester(ctx, dir, p.deployment, sel, p.v); opened != nil || !errors.Is(err, ErrStagingSlot) {
					t.Fatal("expired plan changed boot record", err)
				}
				checkPrefetchSession(t, dir, h.ID, "held", 1, 1)
				if retry, err := RetireStaging(ctx, dir, p.v, pin, cert.envelope); retry || err != nil {
					t.Fatal("lost cleanup after plan expiry", err)
				}
				s = mustOpen(t, dir)
				q = statedb.New(s.db)
			}

			if mode == "failure" || mode == "committed" || mode == "missing-request" {
				if _, err := decidePrefetch(ctx, s.db, p.v, pin, cert, time.Now); err == nil {
					t.Fatal("retired inconsistent or committed placement")
				}
				i, err := byDeployment(ctx, q, p.caller, p.deployment)
				if err != nil || i.Phase != IntentPending || i.Revision != 2 {
					t.Fatal("partial cancellation", err)
				}
				if err := s.CheckRelease(ctx, p.v.Pin()); err != nil {
					t.Fatal("partial revocation", err)
				}
				requireProviderPhase(t, s, h, "held")
				return
			}
			for n := 0; n < 2; n++ {
				retry, err := decidePrefetch(ctx, s.db, p.v, pin, cert, time.Now)
				if err != nil || retry != (n == 1 || mode == "expired-plan") {
					t.Fatal("lost hybrid cleanup", retry, err)
				}
				i, err := byDeployment(ctx, q, p.caller, p.deployment)
				if err != nil || i.Phase != IntentCancelled || i.Revision != 3 {
					t.Fatal("non-idempotent cancellation", err)
				}
				row, err := q.GetLaunchProposal(ctx, p.deployment)
				if err != nil || !bytes.Equal(row.Digest, digest[:]) || !bytes.Equal(row.Schedule, []byte{123}) {
					t.Fatal("lost proposal", err)
				}
				requireProviderPhase(t, s, h, "released")
			}
		})
	}
}
