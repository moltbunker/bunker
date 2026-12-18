//go:build darwin || linux

package storage

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"

	"bunker.local/node/internal/storage/statedb"
)

func refuseBackupDowngrade(t *testing.T, s *Store) {
	t.Helper()
	migrations := slotMigrations(t, s)
	if _, err := migrations.DownTo(t.Context(), 19); err == nil {
		t.Fatal("downgrade discarded backup data")
	}
	checkSlotVersion(t, migrations, 20)
}

// Commit and sign a real checkpoint on v19. Upgrading cannot infer a
// provider hold or a remote observation from the local signature.
func TestBackupMigration(t *testing.T) {
	ctx, dir, seed := t.Context(), privateDir(t), writerSeed()
	w, msg, _, f := checkpointFixture(t, dir, seed)
	migrations := slotMigrations(t, w.store)
	if _, err := migrations.DownTo(ctx, 19); err != nil {
		t.Fatal(err)
	}
	checkSlotVersion(t, migrations, 19)
	p := pinnedCheckpoint(t, w, msg, f)
	draft, err := w.FreezeCheckpoint(ctx, p, f.Approval)
	if err != nil {
		t.Fatal(err)
	}
	original, err := w.SignCheckpoint(ctx, p, f.Approval, draft, f.Signer)
	if err != nil {
		t.Fatal(err)
	}
	generation := w.store.Generation()
	if err := w.store.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	s := mustOpen(t, dir)
	checkSlotVersion(t, slotMigrations(t, s), 24)
	if s.Recovered() || s.Generation() != generation+1 {
		t.Fatal("unexpected upgrade lifecycle")
	}
	w, _, _ = ownerFixture(t, s, seed, propose)
	if retry, err := w.SignCheckpoint(ctx, p, f.Approval, draft, f.Signer); err != nil || !reflect.DeepEqual(retry, original) {
		t.Fatal("upgrade changed signed checkpoint", err)
	}
	q := statedb.New(s.db)
	key := statedb.BackupEvidenceForParams{Stream: w.scope.Destination[:], Revision: int64(p.Revision)}
	if rows, err := q.BackupEvidenceFor(ctx, key); err != nil || len(rows) != 0 {
		t.Fatal("upgrade inferred evidence", err)
	}
	if usage, err := q.BackupUsage(ctx); err != nil || usage != (statedb.BackupUsageRow{}) {
		t.Fatal("upgrade inferred a provider copy", usage, err)
	}
	// Exercise the requester-only downgrade guard and its transactional
	// rollback of the first ALTER. The receipt bytes are SQL fixtures.
	observation := observationRow(key.Stream, 2, 1)
	if n, err := q.RecordBackupEvidence(ctx, observation); n != 1 || err != nil {
		t.Fatal("save observation", n, err)
	}
	refuseBackupDowngrade(t, s)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, dir)
	rows, err := statedb.New(s.db).BackupEvidenceFor(ctx, key)
	if !s.Recovered() || err != nil || !reflect.DeepEqual(rows, []statedb.BackupEvidence{statedb.BackupEvidence(observation)}) {
		t.Fatal("lost observation on restart", err)
	}
}

func TestBackupMigrationProvider(t *testing.T) {
	ctx, dir := t.Context(), privateDir(t)
	s := mustOpen(t, dir)
	q := statedb.New(s.db)
	small := statedb.StoreBackupCopyParams{Hold: make([]byte, 32), Object: make([]byte, 46), Expires: 1}
	for _, invalid := range []statedb.StoreBackupCopyParams{
		{Hold: make([]byte, 31), Object: small.Object, Expires: 1},
		{Hold: make([]byte, 33), Object: small.Object, Expires: 1},
		{Hold: small.Hold, Object: make([]byte, 45), Expires: 1},
		{Hold: small.Hold, Object: make([]byte, 3569515), Expires: 1},
		{Hold: small.Hold, Object: small.Object, Expires: 0},
	} {
		if err := q.StoreBackupCopy(ctx, invalid); err == nil {
			t.Fatal("accepted malformed provider row")
		}
	}
	if err := q.StoreBackupCopy(ctx, small); err != nil {
		t.Fatal(err)
	}
	other := statedb.StoreBackupCopyParams{Hold: small.Hold, Object: bytes.Repeat([]byte{1}, 3569514), Expires: 2}
	if err := q.StoreBackupCopy(ctx, other); err == nil {
		t.Fatal("replaced existing hold")
	}
	other.Hold = bytes.Repeat([]byte{2}, 32)
	if err := q.StoreBackupCopy(ctx, other); err != nil {
		t.Fatal(err)
	}
	refuseBackupDowngrade(t, s)
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, dir)
	q = statedb.New(s.db)
	if usage, err := q.BackupUsage(ctx); err != nil || usage.Copies != 2 || usage.Used != 46+3569514 {
		t.Fatal("incorrect accounting", usage, err)
	}
	for _, want := range []statedb.StoreBackupCopyParams{small, other} {
		if got, err := q.GetBackupCopy(ctx, want.Hold); err != nil || !reflect.DeepEqual(got, statedb.BackupCopy(want)) {
			t.Fatal("changed hold on restart", err)
		}
	}
	if _, err := s.db.ExecContext(ctx, `PRAGMA ignore_check_constraints=ON;
UPDATE backup_copy SET object=zeroblob(3569515) WHERE expires=1;
PRAGMA ignore_check_constraints=OFF`); err != nil {
		t.Fatal(err)
	}
	if _, err := q.GetBackupCopy(ctx, small.Hold); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("loaded oversized provider payload", err)
	}
	if usage, err := q.BackupUsage(ctx); err != nil || usage.Copies != 2 || usage.Used != 3569515+3569514 {
		t.Fatal("malformed hold escaped accounting", usage, err)
	}
}

func observationRow(stream []byte, slot, observed int64) statedb.RecordBackupEvidenceParams {
	return statedb.RecordBackupEvidenceParams{
		Stream: stream, Revision: 1, Slot: slot, Observed: observed,
		Placement: bytes.Repeat([]byte{byte(slot)}, 32),
		Challenge: bytes.Repeat([]byte{byte(observed)}, 32), Receipt: []byte{byte(observed)},
	}
}

func TestBackupMigrationEvidence(t *testing.T) {
	ctx := t.Context()
	w, msg, _, f := checkpointFixture(t, privateDir(t), writerSeed())
	p := pinnedCheckpoint(t, w, msg, f)
	key := statedb.BackupEvidenceForParams{Stream: w.scope.Destination[:], Revision: int64(p.Revision)}
	q := statedb.New(w.store.db)
	second := observationRow(key.Stream, 2, 1)
	if _, err := q.RecordBackupEvidence(ctx, second); err == nil {
		t.Fatal("committed event without checkpoint accepted")
	}
	if _, err := w.FreezeCheckpoint(ctx, p, f.Approval); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*statedb.RecordBackupEvidenceParams){
		"wrong stream":    func(a *statedb.RecordBackupEvidenceParams) { a.Stream = make([]byte, 32) },
		"wrong revision":  func(a *statedb.RecordBackupEvidenceParams) { a.Revision = 2 },
		"local slot":      func(a *statedb.RecordBackupEvidenceParams) { a.Slot = 1 },
		"fourth slot":     func(a *statedb.RecordBackupEvidenceParams) { a.Slot = 4 },
		"short placement": func(a *statedb.RecordBackupEvidenceParams) { a.Placement = make([]byte, 31) },
		"long challenge":  func(a *statedb.RecordBackupEvidenceParams) { a.Challenge = make([]byte, 33) },
		"empty receipt":   func(a *statedb.RecordBackupEvidenceParams) { a.Receipt = []byte{} },
		"long receipt":    func(a *statedb.RecordBackupEvidenceParams) { a.Receipt = make([]byte, 1025) },
		"invalid time":    func(a *statedb.RecordBackupEvidenceParams) { a.Observed = 0 },
	} {
		bad := second
		change(&bad)
		if n, err := q.RecordBackupEvidence(ctx, bad); n != 0 || err == nil {
			t.Fatal("accepted", name, n, err)
		}
	}
	third := observationRow(key.Stream, 3, 5)
	for _, input := range []statedb.RecordBackupEvidenceParams{third, second} {
		if n, err := q.RecordBackupEvidence(ctx, input); n != 1 || err != nil {
			t.Fatal(n, err)
		}
	}
	third.Receipt = make([]byte, 1024)
	third.Placement, third.Challenge = make([]byte, 32), make([]byte, 32)
	if n, err := q.RecordBackupEvidence(ctx, third); n != 1 || err != nil {
		t.Fatal("equal timestamp retry rejected", n, err)
	}
	if n, err := q.RecordBackupEvidence(ctx, observationRow(key.Stream, 3, 4)); n != 0 || err != nil {
		t.Fatal("stale observation replaced newer receipt", n, err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if n, err := q.RecordBackupEvidence(canceled, observationRow(key.Stream, 2, 9)); n != 0 || !errors.Is(err, context.Canceled) {
		t.Fatal("ignored cancellation", n, err)
	}
	var wg sync.WaitGroup
	for observed := int64(2); observed <= 8; observed++ {
		wg.Go(func() {
			if _, err := q.RecordBackupEvidence(ctx, observationRow(key.Stream, 2, observed)); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	want := []statedb.BackupEvidence{statedb.BackupEvidence(observationRow(key.Stream, 2, 8)), statedb.BackupEvidence(third)}
	if got, err := q.BackupEvidenceFor(ctx, key); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatal("incorrect slots or receipt order", err)
	}
	if _, err := w.store.db.ExecContext(ctx, `PRAGMA ignore_check_constraints=ON;
UPDATE backup_evidence SET receipt=zeroblob(1025) WHERE slot=2;
PRAGMA ignore_check_constraints=OFF`); err != nil {
		t.Fatal(err)
	}
	if got, err := q.BackupEvidenceFor(ctx, key); err != nil || !reflect.DeepEqual(got, want[1:]) {
		t.Fatal("loaded malformed receipt or lost valid peer", err)
	}
}

func TestBackupMigrationSchemaLoss(t *testing.T) {
	for _, change := range []string{"missing copies", "missing evidence", "copy bounds", "receipt bounds", "orphan"} {
		t.Run(change, func(t *testing.T) {
			ctx, dir := t.Context(), privateDir(t)
			s := mustOpen(t, dir)
			var mutation string
			switch change {
			case "missing copies":
				mutation = "DROP TABLE backup_copy"
			case "missing evidence":
				mutation = "DROP TABLE backup_evidence"
			case "orphan":
				mutation = `PRAGMA foreign_keys=OFF;
INSERT INTO backup_evidence VALUES (zeroblob(32),1,2,zeroblob(32),zeroblob(32),x'01',1);
PRAGMA foreign_keys=ON`
			case "copy bounds", "receipt bounds":
				table, bound := "backup_copy", "3569514"
				if change == "receipt bounds" {
					table, bound = "backup_evidence", "1024"
				}
				var ddl string
				if err := s.db.QueryRowContext(ctx, "SELECT sql FROM sqlite_schema WHERE name=?", table).Scan(&ddl); err != nil {
					t.Fatal(err)
				}
				mutation = "DROP TABLE " + table + "; " + strings.Replace(ddl, bound, bound+"0", 1)
			}
			if _, err := s.db.ExecContext(ctx, mutation); err != nil {
				t.Fatal(err)
			}
			if err := s.Shutdown(ctx); err != nil {
				t.Fatal(err)
			}
			if bad, err := Open(ctx, dir); bad != nil || !errors.Is(err, ErrState) {
				if bad != nil {
					_ = bad.Close()
				}
				t.Fatal("boot accepted damaged backup schema", err)
			}
		})
	}
}
