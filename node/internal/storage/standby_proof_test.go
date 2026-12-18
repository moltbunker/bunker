//go:build darwin || linux

package storage

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"sync"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/storage/statedb"
)

// D signs a remote slot-one receipt while A still has the serving window.
// Leave the record uncommitted for tests of the exact admission transaction.
func standbyReceipt(t *testing.T) (string, *Store, release.Verified, LeaseRecord, PrefetchPin) {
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
	req, err := peer.OpenLeaseRequest(h.Proposal, requester.Public())
	if err != nil {
		t.Fatal(err)
	}
	h.Slot, h.ID, h.Job = 1, "standby-lease", "standby-job"
	req.Slot.Slot, req.Slot.ID, req.Slot.Job = h.Slot, h.ID, h.Job
	at := time.UnixMilli(h.AcceptedMS)
	h.Proposal, err = requester.ProposeLease(req.Slot, req.Offer, req.Nonce, at)
	if err != nil {
		t.Fatal(err)
	}
	h.Receipt, err = provider.AcceptLease(req.Slot, h.Proposal, at)
	if err != nil {
		t.Fatal(err)
	}
	if !matchesStagingLease(h, v, at, &req.Slot) || h.AcceptedMS >= h.StartsMS {
		t.Fatal("missing authentic prefetch receipt")
	}
	return dir, s, v, h, PrefetchPin{Provider: h.Provider, Requester: h.Requester, Receipt: sha256.Sum256(h.Receipt), Deployment: h.Deployment, Lease: h.ID, Slot: h.Slot}
}

func TestStandbyReceiptRecoveryAndRetirement(t *testing.T) {
	ctx := t.Context()
	dir, s, v, h, pin := standbyReceipt(t)
	cert := remoteRetirement(t, v)
	var group sync.WaitGroup
	for range 8 {
		group.Go(func() {
			if err := s.HoldLease(ctx, h, h.Reserved); err != nil {
				t.Error(err)
			}
		})
	}
	group.Wait()
	checkProviderProof(t, s, h, "sealed")
	if _, err := releasePrefetch(ctx, s.db, v, pin, prefetchTime(h.AcceptedMS)); err == nil {
		t.Fatal("voluntary withdrawal before handover")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, dir)
	rows, err := s.HeldLeases(ctx, h.AcceptedMS)
	if err != nil || len(rows) != 1 || !rows[0].Equal(h) || !s.Recovered() {
		t.Fatal("lost standby debit after crash", err)
	}
	checkProviderProof(t, s, h, "sealed")
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectPrefetch(ctx, dir, v, lookupPin(pin)); err == nil {
		t.Fatal("ordinary inspection permitted")
	}
	if _, err := ReleasePrefetch(ctx, dir, v, pin); err == nil {
		t.Fatal("ordinary release permitted")
	}
	wrong := pin
	wrong.Receipt[0] ^= 1
	if _, err := RetireStaging(ctx, dir, v, wrong, cert.envelope); err == nil {
		t.Fatal("wrong receipt retired D")
	}
	for _, retry := range []bool{false, true} {
		status, err := InspectRetirement(ctx, dir, v, lookupPin(pin), cert.envelope)
		if err != nil || status.Receipt != pin.Receipt || status.Released != retry {
			t.Fatal("retirement lookup", err)
		}
		if replay, err := RetireStaging(ctx, dir, v, pin, cert.envelope); err != nil || replay != retry {
			t.Fatal("standby retirement", retry, err)
		}
	}
	checkPrefetchSession(t, dir, h.ID, "released", 2, 1)
	s = mustOpen(t, dir)
	checkProviderProof(t, s, h, "sealed")
	if err := s.CheckRelease(ctx, v.Pin()); !errors.Is(err, release.ErrInvalid) {
		t.Fatal("release checkpoint revived", err)
	}
	if rows, err := s.HeldLeases(ctx, time.Now().UnixMilli()); err != nil || len(rows) != 0 {
		t.Fatal("retired capacity still held", err)
	}
}

func TestStandbyReceiptSealIsAtomic(t *testing.T) {
	ctx := t.Context()
	_, s, _, h, _ := standbyReceipt(t)
	before := stagingClock(t, s)
	q := statedb.New(s.db)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := s.HoldLease(cancelled, h, h.Reserved); !errors.Is(err, context.Canceled) {
		t.Fatal("lost cancellation", err)
	}
	for _, change := range []string{
		"DELETE FROM provider_proof",
		"UPDATE provider_proof SET status='unissued'",
		"UPDATE provider_proof SET receipt_sha256=randomblob(32)",
		"UPDATE provider_lease SET phase='released'",
		"UPDATE provider_lease SET jobs=jobs+1",
	} {
		if _, err := s.db.ExecContext(ctx, "CREATE TEMP TRIGGER fail_standby AFTER INSERT ON provider_proof BEGIN "+change+"; END"); err != nil {
			t.Fatal(err)
		}
		if err := s.HoldLease(ctx, h, h.Reserved); !errors.Is(err, ErrState) {
			t.Fatal("standby admitted with damaged seal or debit", change, err)
		}
		if _, err := q.GetProviderLease(ctx, h.ID); !errors.Is(err, sql.ErrNoRows) {
			t.Fatal("partial lease commit", err)
		}
		if _, err := q.GetProviderProof(ctx, h.ID); !errors.Is(err, sql.ErrNoRows) || stagingClock(t, s) != before {
			t.Fatal("partial seal commit", err)
		}
		if _, err := s.db.ExecContext(ctx, "DROP TRIGGER fail_standby"); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.HoldLease(ctx, h, h.Reserved); err != nil {
		t.Fatal(err)
	}
	checkProviderProof(t, s, h, "sealed")
}

func TestStandbyReceiptUncertainCommit(t *testing.T) {
	ctx := t.Context()
	dir, s, _, h, _ := standbyReceipt(t)
	before := stagingClock(t, s)
	// Force failure only at COMMIT, after successful debit and seal readback.
	if _, err := s.db.ExecContext(ctx, `
		CREATE TABLE test_deferred (lease TEXT REFERENCES provider_lease(lease_id) DEFERRABLE INITIALLY DEFERRED);
		CREATE TEMP TRIGGER fail_seal AFTER INSERT ON provider_proof
		BEGIN INSERT INTO test_deferred VALUES ('missing-lease'); END`); err != nil {
		t.Fatal(err)
	}
	if err := s.HoldLease(ctx, h, h.Reserved); !errors.Is(err, ErrLeaseCommit) {
		t.Fatal("commit error lost", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, dir)
	if _, err := statedb.New(s.db).GetProviderLease(ctx, h.ID); !errors.Is(err, sql.ErrNoRows) || stagingClock(t, s) != before {
		t.Fatal("partial acceptance persisted", err)
	}
	checkProviderProof(t, s, h, "")
	if err := s.HoldLease(ctx, h, h.Reserved); err != nil {
		t.Fatal(err)
	}
	checkProviderProof(t, s, h, "sealed")
}

func TestStandbyReceiptCannotRepairMissingOrInvalidSeal(t *testing.T) {
	for _, tc := range []struct{ name, change string }{
		{"legacy", "DELETE FROM provider_proof"},
		{"downgrade", "UPDATE provider_proof SET status='unissued'"},
		{"wrong-receipt", "UPDATE provider_proof SET receipt_sha256=randomblob(32)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			dir, s, v, h, pin := standbyReceipt(t)
			if err := s.HoldLease(ctx, h, h.Reserved); err != nil {
				t.Fatal(err)
			}
			if _, err := s.db.ExecContext(ctx, tc.change); err != nil {
				t.Fatal(err)
			}
			if err := s.Shutdown(ctx); err != nil {
				t.Fatal(err)
			}
			s = mustOpen(t, dir)
			if err := s.HoldLease(ctx, h, h.Reserved); !errors.Is(err, ErrState) {
				t.Fatal("duplicate repaired invalid proof", err)
			}
			if err := s.SealProviderProof(ctx, h, h.StartsMS); err == nil {
				t.Fatal("probe created a missing standby seal")
			}
			if _, err := s.HeldLeases(ctx, h.AcceptedMS+1); !errors.Is(err, ErrState) {
				t.Fatal("restored invalid proof", err)
			}
			if err := s.AuthorizeStaging(ctx, v, release.History{}); !errors.Is(err, ErrState) {
				t.Fatal("staged invalid proof", err)
			}
			if _, err := releasePrefetch(ctx, s.db, v, pin, prefetchTime(h.StartsMS)); err == nil {
				t.Fatal("ordinary withdrawal allowed")
			}
			if _, err := decidePrefetch(ctx, s.db, v, pin, remoteRetirement(t, v), prefetchTime(h.StartsMS)); err == nil {
				t.Fatal("retired damaged hold")
			}
			requireProviderPhase(t, s, h, "held")
			if stagingClock(t, s) != h.AcceptedMS {
				t.Fatal("clock advanced on rejected operation")
			}
			// The durable expiry still frees capacity without authorizing the old receipt.
			if rows, err := s.HeldLeases(ctx, h.EndsMS); err != nil || len(rows) != 0 {
				t.Fatal("expiry failed", err)
			}
		})
	}
}

func TestStandbyReceiptActivationExcludesRetirement(t *testing.T) {
	ctx := t.Context()
	_, s, v, h, pin := standbyReceipt(t)
	if err := s.HoldLease(ctx, h, h.Reserved); err != nil {
		t.Fatal(err)
	}
	if err := s.PinActivation(ctx, v.Pin(), [32]byte{4}); err != nil {
		t.Fatal(err)
	}
	if _, err := decidePrefetch(ctx, s.db, v, pin, remoteRetirement(t, v), prefetchTime(h.AcceptedMS)); err == nil {
		t.Fatal("retired activated standby")
	}
	requireProviderPhase(t, s, h, "held")
	checkProviderProof(t, s, h, "sealed")
}
