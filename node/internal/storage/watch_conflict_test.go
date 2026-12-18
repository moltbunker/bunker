//go:build darwin || linux

package storage

import "testing"

func TestReaderConflictMigration(t *testing.T) {
	ctx, dir := t.Context(), privateDir(t)
	s := mustOpen(t, dir)
	first := signedRelease(t, 1, [32]byte{}, 1, 1)
	p := first.Pin()
	a, b := [32]byte{12}, [32]byte{13}
	if err := s.AuthorizeReader(ctx, first, a); err != nil {
		t.Fatal(err)
	}
	if _, err := slotMigrations(t, s).DownTo(ctx, 23); err != nil {
		t.Fatal(err)
	}
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, dir)
	migrations := slotMigrations(t, s)
	checkSlotVersion(t, migrations, 24)
	count := func(want int) {
		t.Helper()
		var got int
		if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM reader_conflict").Scan(&got); err != nil || got != want {
			t.Fatal("reader evidence count", got, err)
		}
	}
	count(0)
	// Simulate a damaged activation field. An exact approval retry cannot
	// silently erase the record before the proof verification step.
	wrong := [32]byte{50}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO reader_conflict(network,agent,activation,ordinal,observed_ms,clock_error_ms,evidence)
   VALUES (?,?,?,2,1000,0,x'01')`, p.Network, p.Agent[:], wrong[:]); err != nil {
		t.Fatal(err)
	}
	if err := s.AuthorizeReader(ctx, first, a); err != nil {
		t.Fatal(err)
	}
	if _, err := migrations.DownTo(ctx, 23); err == nil {
		t.Fatal("downgrade erased exclusion")
	}
	checkSlotVersion(t, migrations, 24)
	count(1)
	if err := s.AuthorizeReader(ctx, signedRelease(t, 2, p.Digest, 1, 2), b); err != nil {
		t.Fatal(err)
	}
	count(0)
	if _, err := s.db.ExecContext(ctx, "DROP TABLE reader_conflict"); err != nil {
		t.Fatal(err)
	}
	if checkReaderConflicts(ctx, s.db) == nil {
		t.Fatal("missing proof ledger accepted")
	}
}
