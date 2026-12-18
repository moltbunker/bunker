//go:build darwin || linux

package storage

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/storage/statedb"
	"github.com/pressly/goose/v3"
)

func slotMigrations(t *testing.T, s *Store) *goose.Provider {
	t.Helper()
	g, err := goose.NewProvider(goose.DialectSQLite3, s.db, schema)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func checkSlotVersion(t *testing.T, g *goose.Provider, want int64) {
	t.Helper()
	current, _, err := g.GetVersions(t.Context())
	if err != nil || current != want {
		t.Fatalf("schema %d, want %d: %v", current, want, err)
	}
}

// Exercise the normal private-copy boot upgrade with a live signed v1
// placement. No launch, receipt or selection is reconstructed on upgrade.
func TestHandoverMigrationPreservesLaunch(t *testing.T) {
	ctx := t.Context()
	s, p, ids := placementFixture(t)
	migrations := slotMigrations(t, s)
	if _, err := migrations.DownTo(ctx, 17); err != nil {
		t.Fatal(err)
	}
	checkSlotVersion(t, migrations, 17)
	digest := p.accept(t, s)
	launch := recordPlacementLaunch(t, s, p, ids)
	p.checkCommitted(t, s, digest, launch)
	fourth := statedb.ClaimSelectionSlotParams{LeaseID: "standby", DeploymentID: p.deployment, Ordinal: 4}
	if _, err := statedb.New(s.db).ClaimSelectionSlot(ctx, fourth); err == nil {
		t.Fatal("old schema accepted ordinal four")
	}
	before := s.Generation()
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, s.dir)
	if s.Recovered() || s.Generation() != before+1 {
		t.Fatal("unexpected boot transition")
	}
	p.checkCommitted(t, s, digest, launch)

	// An extra reservation cannot silently convert a legacy deployment.
	// Even a direct row injection must not make its old approval usable.
	q := statedb.New(s.db)
	if n, err := q.ClaimSelectionSlot(ctx, fourth); n != 1 || err != nil {
		t.Fatal("fourth reservation unavailable", n, err)
	}
	p.rejectCommitted(t, ctx, s, digest)
}

func TestHandoverMigrationSlotIntegrity(t *testing.T) {
	ctx := t.Context()
	s, p, _ := placementFixture(t)
	migrations := slotMigrations(t, s)
	if _, err := migrations.DownTo(ctx, 18); err != nil {
		t.Fatal(err)
	}
	p.accept(t, s)
	other := anotherPlacement(t, s, p, time.Unix(p.v.Expires()+45, 0))
	other.accept(t, s)
	q := statedb.New(s.db)
	claim := func(id, dep string, ordinal int64) (int64, error) {
		return q.ClaimSelectionSlot(ctx, statedb.ClaimSelectionSlotParams{LeaseID: id, DeploymentID: dep, Ordinal: ordinal})
	}
	for _, bad := range []struct {
		id, dep string
		ordinal int64
	}{
		{"empty", p.deployment, 0}, {"past-end", p.deployment, 5}, {"", p.deployment, 4},
		{strings.Repeat("x", 129), p.deployment, 4}, {"orphan", "missing", 4},
	} {
		if _, err := claim(bad.id, bad.dep, bad.ordinal); err == nil {
			t.Fatal("accepted malformed reservation", bad)
		}
	}
	if n, err := claim("standby", p.deployment, 4); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	for _, conflict := range []struct{ id, dep string }{
		{"standby", p.deployment}, {"substitute", p.deployment}, {"standby", other.deployment}, {p.members[0].Slot.ID, other.deployment},
	} {
		if n, err := claim(conflict.id, conflict.dep, 4); err != nil || n != 0 {
			t.Fatal("duplicate claim changed the journal", conflict, n, err)
		}
	}
	want := make([]statedb.SelectionSlotsRow, 0, 4)
	for i, m := range p.members {
		want = append(want, statedb.SelectionSlotsRow{LeaseID: m.Slot.ID, Ordinal: int64(i + 1)})
	}
	want = append(want, statedb.SelectionSlotsRow{LeaseID: "standby", Ordinal: 4})
	check := func(s *Store) {
		t.Helper()
		rows, err := statedb.New(s.db).SelectionSlots(ctx, p.deployment)
		if err != nil || !slices.Equal(rows, want) {
			t.Fatal("lost reservation", rows, err)
		}
		rows, err = statedb.New(s.db).SelectionSlots(ctx, other.deployment)
		if err != nil || len(rows) != 3 {
			t.Fatal("unexpected second deployment change", rows, err)
		}
	}
	check(s)
	if _, err := migrations.Down(ctx); err == nil {
		t.Fatal("downgrade discarded fourth reservation")
	}
	checkSlotVersion(t, migrations, 18)
	check(s)
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	check(mustOpen(t, s.dir))
}

func TestHandoverMigrationRollback(t *testing.T) {
	ctx := t.Context()
	s, p, _ := placementFixture(t)
	migrations := slotMigrations(t, s)
	if _, err := migrations.DownTo(ctx, 17); err != nil {
		t.Fatal(err)
	}
	p.accept(t, s)
	// A preexisting table with the temporary name must survive. Never
	// overwrite or delete it to make the rename succeed.
	if _, err := s.db.ExecContext(ctx, "CREATE TABLE placement_slot_v17 (preserved INTEGER); INSERT INTO placement_slot_v17 VALUES (42)"); err != nil {
		t.Fatal(err)
	}
	if _, err := migrations.UpTo(ctx, 18); err == nil {
		t.Fatal("overwrote prior table")
	}
	checkSlotVersion(t, migrations, 17)
	rows, err := statedb.New(s.db).SelectionSlots(ctx, p.deployment)
	if err != nil || len(rows) != 3 {
		t.Fatal("lost prior reservations", err)
	}
	var value int
	if err := s.db.QueryRowContext(ctx, "SELECT preserved FROM placement_slot_v17").Scan(&value); err != nil || value != 42 {
		t.Fatal("changed prior table", err)
	}
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if db, err := Open(ctx, s.dir); db != nil || !errors.Is(err, ErrMigration) {
		if db != nil {
			_ = db.Close()
		}
		t.Fatal("promoted failed migration", err)
	}
}

func TestHandoverMigrationRejectsDamagedJournal(t *testing.T) {
	for name, mutation := range map[string]string{
		"ordinal": "PRAGMA ignore_check_constraints=ON; UPDATE placement_slot SET ordinal=5 WHERE ordinal=3; PRAGMA ignore_check_constraints=OFF",
		"orphan":  "PRAGMA foreign_keys=OFF; UPDATE placement_slot SET deployment_id='missing' WHERE ordinal=3; PRAGMA foreign_keys=ON",
		"missing uniqueness": `DROP TABLE placement_slot;
 CREATE TABLE placement_slot (
 lease_id TEXT PRIMARY KEY NOT NULL CHECK (length(lease_id) BETWEEN 1 AND 128),
 deployment_id TEXT NOT NULL REFERENCES placement_selection(deployment_id),
 ordinal INTEGER NOT NULL CHECK (ordinal BETWEEN 1 AND 4)
 ) STRICT`,
	} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			s, p, _ := placementFixture(t)
			p.accept(t, s)
			if _, err := s.db.ExecContext(ctx, mutation); err != nil {
				t.Fatal(err)
			}
			if err := s.Shutdown(ctx); err != nil {
				t.Fatal(err)
			}
			if db, err := Open(ctx, s.dir); db != nil || !errors.Is(err, ErrState) {
				if db != nil {
					_ = db.Close()
				}
				t.Fatal("accepted damaged slot journal", err)
			}
		})
	}
}
