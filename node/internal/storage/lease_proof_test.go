//go:build darwin || linux

package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"io/fs"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/storage/statedb"
)

func checkProviderProof(t *testing.T, s *Store, h LeaseRecord, want string) {
	t.Helper()
	ctx, q := t.Context(), statedb.New(s.db)
	unissued, err := proofUnissued(ctx, q, h)
	if err != nil || unissued != (want == "unissued") {
		t.Fatal("wrong withdrawal eligibility", unissued, err)
	}
	row, err := q.GetProviderProof(ctx, h.ID)
	if want == "" && errors.Is(err, sql.ErrNoRows) {
		return
	}
	digest := sha256.Sum256(h.Receipt)
	if err != nil || row.Status != want || row.LeaseID != h.ID || !bytes.Equal(row.ReceiptSha256, digest[:]) {
		t.Fatal("wrong provider proof record", row.Status, err)
	}
}

func TestProviderProofSealAndRestart(t *testing.T) {
	ctx := t.Context()
	dir, s, _, h, _ := prefetchFixture(t)
	checkProviderProof(t, s, h, "unissued")
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := s.SealProviderProof(cancelled, h, h.StartsMS); !errors.Is(err, context.Canceled) {
		t.Fatal("lost cancellation", err)
	}
	for _, invalid := range []int64{h.StartsMS - 1, h.EndsMS} {
		if err := s.SealProviderProof(ctx, h, invalid); !errors.Is(err, ErrLeaseConflict) {
			t.Fatal("sealed outside lease window", err)
		}
	}
	if stagingClock(t, s) != h.AcceptedMS {
		t.Fatal("denied seal advanced the clock")
	}
	checkProviderProof(t, s, h, "unissued")

	var attempts sync.WaitGroup
	for range 8 {
		attempts.Go(func() {
			if err := s.SealProviderProof(ctx, h, h.StartsMS); err != nil {
				t.Error(err)
			}
		})
	}
	attempts.Wait()
	checkProviderProof(t, s, h, "sealed")
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, dir)
	if !s.Recovered() || stagingClock(t, s) != h.StartsMS {
		t.Fatal("lost clock after interrupted signing")
	}
	checkProviderProof(t, s, h, "sealed")
	if err := s.SealProviderProof(ctx, h, h.EndsMS-1); err != nil {
		t.Fatal("failed to retry sealed proof", err)
	}
	if err := s.SealProviderProof(ctx, h, h.StartsMS); !errors.Is(err, ErrLeaseClock) {
		t.Fatal("sealed proof bypassed clock rollback", err)
	}
	rows, err := s.HeldLeases(ctx, h.EndsMS-1)
	if err != nil || len(rows) != 1 || !rows[0].Equal(h) {
		t.Fatal("proof changed the reservation", err)
	}
}

func TestProviderProofAdmissionIsAtomic(t *testing.T) {
	ctx := t.Context()
	dir, provider := stagingPeer(t)
	_, requester := stagingPeer(t)
	s := mustOpen(t, dir)
	if err := s.BindPeer(ctx, provider.Public()); err != nil {
		t.Fatal(err)
	}
	v, _, _ := signedReleaseAt(t, 1, [32]byte{}, 1, 1, time.Now().Unix()-2)
	h := signedStagingHold(t, provider, requester, v)
	// A slot-three reservation accepted at its serving start permits a
	// duplicate acceptance at exactly the first proof's timestamp.
	request, err := peer.OpenLeaseRequest(h.Proposal, requester.Public())
	if err != nil {
		t.Fatal(err)
	}
	at := time.UnixMilli(h.AcceptedMS)
	h.Slot, h.StartsMS = 3, h.AcceptedMS
	request.Slot.Slot, request.Slot.StartsMS = h.Slot, h.StartsMS
	h.Proposal, err = requester.ProposeLease(request.Slot, request.Offer, request.Nonce, at)
	if err != nil {
		t.Fatal(err)
	}
	h.Receipt, err = provider.AcceptLease(request.Slot, h.Proposal, at)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `CREATE TEMP TRIGGER lose_insert AFTER INSERT ON provider_proof
		BEGIN DELETE FROM provider_proof WHERE lease_id=NEW.lease_id; END`); err != nil {
		t.Fatal(err)
	}
	if err := s.HoldLease(ctx, h, h.Reserved); !errors.Is(err, ErrState) {
		t.Fatal("accepted a reservation without its marker", err)
	}
	if _, err := statedb.New(s.db).GetProviderLease(ctx, h.ID); !errors.Is(err, sql.ErrNoRows) || stagingClock(t, s) != 0 {
		t.Fatal("partial acceptance persisted", err)
	}
	if _, err := s.db.ExecContext(ctx, "DROP TRIGGER lose_insert"); err != nil {
		t.Fatal(err)
	}
	if err := s.HoldLease(ctx, h, h.Reserved); err != nil {
		t.Fatal(err)
	}
	checkProviderProof(t, s, h, "unissued")
	if err := s.SealProviderProof(ctx, h, h.StartsMS); err != nil {
		t.Fatal(err)
	}
	if err := s.HoldLease(ctx, h, h.Reserved); err != nil {
		t.Fatal("identical acceptance retry failed", err)
	}
	checkProviderProof(t, s, h, "sealed")
}

func TestProviderProofScope(t *testing.T) {
	for name, change := range map[string]func(*LeaseRecord){
		"slot-one": func(h *LeaseRecord) { h.Slot = 1 },
		"other":    func(h *LeaseRecord) { h.Slot = 4 },
		"hybrid":   func(h *LeaseRecord) { h.Requester = h.Provider },
		"network":  func(h *LeaseRecord) { h.Network = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			s := mustOpen(t, privateDir(t))
			h := leaseRow(t)
			h.Slot = 2
			change(&h)
			if err := s.BindPeer(ctx, h.Provider[:]); err != nil {
				t.Fatal(err)
			}
			if err := s.HoldLease(ctx, h, h.Reserved); err != nil {
				t.Fatal(err)
			}
			if err := s.SealProviderProof(ctx, h, h.StartsMS); err == nil {
				t.Fatal("sealed outside remote research scope")
			}
			want := ""
			if name == "slot-one" {
				// Remote slot one seals at acceptance, never at probe time.
				want = "sealed"
			}
			checkProviderProof(t, s, h, want)
		})
	}
}

func TestProviderProofContendsWithWithdrawal(t *testing.T) {
	ctx := t.Context()
	_, s, v, h, pin := prefetchFixture(t)
	var sealErr, releaseErr error
	var operations sync.WaitGroup
	operations.Go(func() {
		sealErr = s.SealProviderProof(ctx, h, h.StartsMS)
	})
	operations.Go(func() {
		_, releaseErr = releasePrefetch(ctx, s.db, v, pin, prefetchTime(h.StartsMS))
	})
	operations.Wait()
	if (sealErr == nil) == (releaseErr == nil) {
		t.Fatal("expected exactly one committed decision", sealErr, releaseErr)
	}
	got, terminal, err := prefetchRecord(ctx, statedb.New(s.db), h.ID)
	if err != nil || !h.Equal(got) || terminal != (releaseErr == nil) {
		t.Fatal("wrong durable decision", err)
	}
	if terminal {
		checkProviderProof(t, s, h, "unissued")
	} else {
		checkProviderProof(t, s, h, "sealed")
	}
}

func TestProviderProofUncertainCommit(t *testing.T) {
	ctx := t.Context()
	dir, s, _, h, _ := prefetchFixture(t)
	// A deferred foreign key fails only at COMMIT, after successful readback.
	_, err := s.db.ExecContext(ctx, `
		CREATE TABLE test_deferred (lease TEXT REFERENCES provider_lease(lease_id) DEFERRABLE INITIALLY DEFERRED);
		CREATE TEMP TRIGGER fail_seal AFTER UPDATE OF status ON provider_proof
		BEGIN INSERT INTO test_deferred VALUES ('missing-lease'); END`)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SealProviderProof(ctx, h, h.StartsMS); !errors.Is(err, ErrLeaseCommit) {
		t.Fatal("failed commit did not stop signing", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, dir)
	checkProviderProof(t, s, h, "unissued")
	if err := s.SealProviderProof(ctx, h, h.StartsMS); err != nil {
		t.Fatal("failed to seal after reconciliation", err)
	}
	checkProviderProof(t, s, h, "sealed")
}

func TestProviderProofDenials(t *testing.T) {
	for _, reason := range []string{"peer", "index", "proposal", "receipt", "digest", "reset", "released", "readback"} {
		t.Run(reason, func(t *testing.T) {
			ctx := t.Context()
			_, s, _, h, _ := prefetchFixture(t)
			expected := h
			exec := func(statement string, args ...any) {
				t.Helper()
				if _, err := s.db.ExecContext(ctx, statement, args...); err != nil {
					t.Fatal(err)
				}
			}
			switch reason {
			case "peer":
				exec("UPDATE peer_pin SET public_key=?", h.Requester[:])
			case "index":
				expected.Reserved.StorageBytes++
			case "proposal":
				expected.Proposal = bytes.Clone(h.Proposal)
				expected.Proposal[0] ^= 1
			case "receipt":
				expected.Receipt = bytes.Clone(h.Receipt)
				expected.Receipt[0] ^= 1
			case "digest":
				exec("UPDATE provider_proof SET receipt_sha256=?", h.Agent[:])
			case "reset":
				exec("UPDATE provider_lease_clock SET observed_ms=?", h.AcceptedMS-1)
			case "released":
				if err := s.ReleaseLease(ctx, h.ID, h.Receipt, h.AcceptedMS); err != nil {
					t.Fatal(err)
				}
			case "readback":
				exec(`CREATE TEMP TRIGGER undo_seal AFTER UPDATE OF status ON provider_proof
					BEGIN UPDATE provider_proof SET status='unissued' WHERE lease_id=NEW.lease_id; END`)
			}
			before := stagingClock(t, s)
			if err := s.SealProviderProof(ctx, expected, h.StartsMS); err == nil || stagingClock(t, s) != before {
				t.Fatal("invalid seal accepted or clock advanced", err)
			}
			if reason == "digest" {
				if ok, err := proofUnissued(ctx, statedb.New(s.db), h); ok || !errors.Is(err, ErrState) {
					t.Fatal("mismatched receipt was repaired", err)
				}
				return
			}
			checkProviderProof(t, s, h, "unissued")
		})
	}
}

func TestProviderProofLegacyUpgrade(t *testing.T) {
	ctx := t.Context()
	names, err := fs.Glob(schema, "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	v15 := fstest.MapFS{}
	for _, name := range names {
		if name < "00016_" {
			data, err := fs.ReadFile(schema, name)
			if err != nil {
				t.Fatal(err)
			}
			v15[name] = &fstest.MapFile{Data: data}
		}
	}
	dir, provider := stagingPeer(t)
	_, requester := stagingPeer(t)
	old, err := open(ctx, dir, v15)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	if err := old.BindPeer(ctx, provider.Public()); err != nil {
		t.Fatal(err)
	}
	v, _, _ := signedReleaseAt(t, 1, [32]byte{}, 1, 1, time.Now().Unix()-2)
	h := signedStagingHold(t, provider, requester, v)
	// Write the v15 acceptance directly. The current HoldLease requires v16.
	err = old.leaseTx(ctx, h.AcceptedMS, func(q *statedb.Queries) error {
		_, err := q.InsertProviderLease(ctx, statedb.InsertProviderLeaseParams{
			LeaseID: h.ID, NetworkID: h.Network, Provider: h.Provider[:], Requester: h.Requester[:], Agent: h.Agent[:],
			DeploymentID: h.Deployment, JobID: h.Job, Slot: int64(h.Slot), Generation: int64(h.Generation),
			StartsMs: h.StartsMS, EndsMs: h.EndsMS, AcceptedMs: h.AcceptedMS, Jobs: int64(h.Reserved.MaxJobs),
			MemoryBytes: int64(h.Reserved.MemoryBytes), StorageBytes: int64(h.Reserved.StorageBytes),
			TrafficBps: int64(h.Reserved.TrafficBytesPerSecond), OfferHash: h.OfferHash[:], Proposal: h.Proposal, Receipt: h.Receipt,
		})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := old.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	s := mustOpen(t, dir)
	if s.Generation() != 2 || s.Recovered() {
		t.Fatal("upgrade changed lifecycle")
	}
	checkProviderProof(t, s, h, "")
	if err := s.HoldLease(ctx, h, h.Reserved); err != nil {
		t.Fatal(err)
	}
	checkProviderProof(t, s, h, "")
	if err := s.SealProviderProof(ctx, h, h.StartsMS); err != nil {
		t.Fatal("legacy hold could not sign", err)
	}
	checkProviderProof(t, s, h, "sealed")
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if db, err := open(ctx, dir, v15); !errors.Is(err, ErrState) {
		if db != nil {
			_ = db.Close()
		}
		t.Fatal("accepted downgrade", err)
	}
	s = mustOpen(t, dir)
	checkProviderProof(t, s, h, "sealed")
}

func TestProviderProofSchemaLoss(t *testing.T) {
	ctx := t.Context()
	dir, s, _, _, _ := prefetchFixture(t)
	if _, err := s.db.ExecContext(ctx, "DROP TABLE provider_proof"); err != nil {
		t.Fatal(err)
	}
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if db, err := Open(ctx, dir); !errors.Is(err, ErrState) {
		if db != nil {
			_ = db.Close()
		}
		t.Fatal("recreated missing proof journal", err)
	}
}
