//go:build darwin || linux

package storage

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"bunker.local/node/internal/storage/statedb"
)

// Commit a real encrypted event and pending command on v18. The SQL-only
// checkpoint fixtures below exercise persistence, not signature validation.
func TestOwnerCheckpointMigration(t *testing.T) {
	ctx, dir, seed := t.Context(), privateDir(t), writerSeed()
	s := mustOpen(t, dir)
	if _, err := slotMigrations(t, s).DownTo(ctx, 18); err != nil {
		t.Fatal(err)
	}
	w, msg, _ := ownerFixture(t, s, seed, propose)
	receipt, err := w.Apply(ctx, msg)
	if err != nil || receipt.Revision != 1 || len(receipt.Commands) != 1 {
		t.Fatal("commit event before upgrade", err)
	}
	stream := w.scope.Destination[:]
	q := statedb.New(s.db)
	before, err := q.OwnerHead(ctx, stream)
	if err != nil {
		t.Fatal(err)
	}
	generation := s.Generation()
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, dir)
	q = statedb.New(s.db)
	if s.Recovered() || s.Generation() != generation+1 {
		t.Fatal("unexpected upgrade lifecycle")
	}
	if after, err := q.OwnerHead(ctx, stream); err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("upgrade changed committed boxes", err)
	}
	key := statedb.CheckpointByRevisionParams{Stream: stream, Revision: 1}
	if _, err := q.CheckpointByRevision(ctx, key); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("upgrade inferred a checkpoint", err)
	}
	if _, err := q.LatestCheckpoint(ctx, stream); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("upgrade inferred a watermark", err)
	}
	draft := statedb.FreezeCheckpointParams{
		Stream: stream, Revision: 1, Proposal: []byte{1}, Ciphertext: bytes.Repeat([]byte{2}, 41), Seal: bytes.Repeat([]byte{3}, 40),
	}
	if err := q.FreezeCheckpoint(ctx, draft); err != nil {
		t.Fatal(err)
	}
	refuseDowngrade := func(s *Store) {
		t.Helper()
		migrations := slotMigrations(t, s)
		if _, err := migrations.DownTo(ctx, 18); err == nil {
			t.Fatal("downgrade discarded a frozen decision")
		}
		checkSlotVersion(t, migrations, 19)
	}
	refuseDowngrade(s)
	// Close without a clean lifecycle transition after persisting the draft.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, dir)
	q = statedb.New(s.db)
	want := statedb.OwnerCheckpoint{
		Stream: stream, Revision: 1, Proposal: draft.Proposal, Ciphertext: draft.Ciphertext, Seal: draft.Seal,
	}
	if frozen, err := q.CheckpointByRevision(ctx, key); err != nil || !s.Recovered() || !reflect.DeepEqual(frozen, want) {
		t.Fatal("restart changed an unsigned draft", err)
	}
	w, msg, _ = ownerFixture(t, s, seed, propose)
	if replay, err := w.Apply(ctx, msg); err != nil || !replay.Replayed || replay.Event != receipt.Event || !slices.Equal(replay.Commands, receipt.Commands) {
		t.Fatal("lost the original inbox or pending command", err)
	}
	draft.Proposal = []byte{9}
	if err := q.FreezeCheckpoint(ctx, draft); err == nil {
		t.Fatal("replaced a frozen proposal")
	}
	sign := statedb.SignCheckpointParams{Stream: stream, Revision: 1, Proposal: draft.Proposal, Signature: []byte{5}}
	if n, err := q.SignCheckpoint(ctx, sign); err != nil || n != 0 {
		t.Fatal("signed a different proposal", n, err)
	}
	sign.Proposal = want.Proposal
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	if n, err := q.SignCheckpoint(stopped, sign); n != 0 || !errors.Is(err, context.Canceled) {
		t.Fatal("ignored cancellation", n, err)
	}
	var wg sync.WaitGroup
	winners := make(chan []byte, 2)
	for _, signature := range [][]byte{{5}, {6}} {
		wg.Go(func() {
			attempt := sign
			attempt.Signature = signature
			n, err := q.SignCheckpoint(ctx, attempt)
			if err != nil || n < 0 || n > 1 {
				t.Error("sign checkpoint", n, err)
			} else if n == 1 {
				winners <- signature
			}
		})
	}
	wg.Wait()
	if len(winners) != 1 {
		t.Fatal("unexpected signature count", len(winners))
	}
	want.Signature = <-winners
	refuseDowngrade(s)
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	q = statedb.New(mustOpen(t, dir).db)
	if signed, err := q.CheckpointByRevision(ctx, key); err != nil || !reflect.DeepEqual(signed, want) {
		t.Fatal("signed checkpoint changed across restart", err)
	}
}

func TestOwnerCheckpointSchemaBounds(t *testing.T) {
	ctx := t.Context()
	s := mustOpen(t, privateDir(t))
	q := statedb.New(s.db)
	w, msg, _ := ownerFixture(t, s, writerSeed(), propose)
	for _, id := range []string{"m1", "m2"} {
		msg.ID = id
		if _, err := w.Apply(ctx, msg); err != nil {
			t.Fatal(err)
		}
	}
	stream := w.scope.Destination[:]
	draft := statedb.FreezeCheckpointParams{
		Stream: stream, Revision: 1, Proposal: []byte{1}, Ciphertext: make([]byte, 41), Seal: make([]byte, 40),
	}
	for name, change := range map[string]func(*statedb.FreezeCheckpointParams){
		"unknown stream": func(p *statedb.FreezeCheckpointParams) { p.Stream = make([]byte, 32) },
		"unknown event":  func(p *statedb.FreezeCheckpointParams) { p.Revision = 3 },
		"empty proposal": func(p *statedb.FreezeCheckpointParams) { p.Proposal = []byte{} },
		"long proposal":  func(p *statedb.FreezeCheckpointParams) { p.Proposal = make([]byte, 4097) },
		"short payload":  func(p *statedb.FreezeCheckpointParams) { p.Ciphertext = make([]byte, 40) },
		"long payload":   func(p *statedb.FreezeCheckpointParams) { p.Ciphertext = make([]byte, 3565159) },
		"short seal":     func(p *statedb.FreezeCheckpointParams) { p.Seal = make([]byte, 39) },
		"long seal":      func(p *statedb.FreezeCheckpointParams) { p.Seal = make([]byte, 41) },
	} {
		bad := draft
		change(&bad)
		if err := q.FreezeCheckpoint(ctx, bad); err == nil {
			t.Fatal("accepted", name)
		}
	}
	draft.Proposal, draft.Ciphertext = make([]byte, 4096), make([]byte, 3565158)
	if err := q.FreezeCheckpoint(ctx, draft); err != nil {
		t.Fatal("maximum draft rejected", err)
	}
	if _, err := s.db.ExecContext(ctx, "UPDATE owner_checkpoint SET signature=zeroblob(0)"); err == nil {
		t.Fatal("accepted an empty signature")
	}
	sign := statedb.SignCheckpointParams{Stream: stream, Revision: 1, Proposal: draft.Proposal, Signature: make([]byte, 4353)}
	if n, err := q.SignCheckpoint(ctx, sign); err == nil || n != 0 {
		t.Fatal("accepted oversized signature", n, err)
	}
	sign.Signature = sign.Signature[:4352]
	if n, err := q.SignCheckpoint(ctx, sign); err != nil || n != 1 {
		t.Fatal("maximum signature rejected", n, err)
	}
	draft.Revision, draft.Ciphertext = 2, draft.Ciphertext[:41]
	if err := q.FreezeCheckpoint(ctx, draft); err != nil {
		t.Fatal(err)
	}
	if n, err := q.LatestCheckpoint(ctx, stream); err != nil || n != 2 {
		t.Fatal("latest draft ignored", n, err)
	}
	if _, err := q.LatestCheckpoint(ctx, make([]byte, 32)); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("crossed stream boundary", err)
	}
	// A damaged row must stay visible to the watermark check, but its
	// unchecked fields must never be materialized by the generated reader.
	conn, err := s.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "PRAGMA ignore_check_constraints=ON"); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := conn.ExecContext(ctx, "PRAGMA ignore_check_constraints=OFF"); err != nil {
			t.Error(err)
		}
	}()
	for _, field := range []string{
		"proposal=zeroblob(0)", "proposal=zeroblob(4097)",
		"ciphertext=zeroblob(40)", "ciphertext=zeroblob(3565159)",
		"seal=zeroblob(39)", "seal=zeroblob(41)",
		"signature=zeroblob(0)", "signature=zeroblob(4353)",
	} {
		tx, err := conn.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, "UPDATE owner_checkpoint SET "+field+" WHERE revision=2"); err != nil {
			_ = tx.Rollback()
			t.Fatal(err)
		}
		rows := statedb.New(tx)
		_, readErr := rows.CheckpointByRevision(ctx, statedb.CheckpointByRevisionParams{Stream: stream, Revision: 2})
		n, headErr := rows.LatestCheckpoint(ctx, stream)
		if err := tx.Rollback(); err != nil {
			t.Fatal(err)
		}
		if !errors.Is(readErr, sql.ErrNoRows) || n != 2 || headErr != nil {
			t.Fatal("malformed checkpoint was read or hidden", field, readErr, n, headErr)
		}
	}
}

func TestOwnerCheckpointSchemaLoss(t *testing.T) {
	for _, change := range []string{"missing", "orphan", "bounds", "trigger", "unrelated trigger"} {
		t.Run(change, func(t *testing.T) {
			ctx, dir := t.Context(), privateDir(t)
			s := mustOpen(t, dir)
			var mutation string
			switch change {
			case "missing":
				mutation = "DROP TABLE owner_checkpoint"
			case "orphan":
				mutation = `PRAGMA foreign_keys=OFF;
INSERT INTO owner_checkpoint VALUES (zeroblob(32),1,x'01',zeroblob(41),zeroblob(40),NULL);
PRAGMA foreign_keys=ON`
			case "bounds":
				var ddl string
				if err := s.db.QueryRowContext(ctx, "SELECT sql FROM sqlite_schema WHERE name='owner_checkpoint'").Scan(&ddl); err != nil {
					t.Fatal(err)
				}
				mutation = "DROP TABLE owner_checkpoint; " + strings.Replace(ddl, "3565158", "3565159", 1)
			case "trigger":
				mutation = "CREATE TRIGGER skip_sign BEFORE UPDATE ON owner_checkpoint BEGIN SELECT RAISE(IGNORE); END"
			case "unrelated trigger":
				mutation = "CREATE TRIGGER reset_journal AFTER UPDATE OF generation ON lifecycle BEGIN DELETE FROM owner_checkpoint; END"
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
				t.Fatal("boot accepted damaged checkpoint journal", err)
			}
		})
	}
}
