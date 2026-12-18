//go:build darwin || linux

package storage

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"bunker.local/node/internal/storage/statedb"
)

func checkPrefetchSession(t *testing.T, dir, lease, phase string, generation, clean int64) {
	t.Helper()
	db, err := connect(t.Context(), filepath.Join(dir, stateFile))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	q := statedb.New(db)
	row, err := q.GetLifecycle(t.Context())
	if err != nil || row.Generation != generation || row.Clean != clean {
		t.Fatal("changed boot state", row, err)
	}
	held, err := q.GetProviderLease(t.Context(), lease)
	if err != nil || held.Phase != phase {
		t.Fatal("unexpected reservation phase", held.Phase, err)
	}
}

func TestPrefetchSessionClean(t *testing.T) {
	dir, s, v, held, pin := prefetchFixture(t)
	ctx := t.Context()
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	// Only the boot path may discard an interrupted migration stage.
	stage := filepath.Join(dir, stateFile+".bunker-stage")
	if err := os.WriteFile(stage, []byte("unpublished"), 0600); err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if replay, err := ReleasePrefetch(cancelled, dir, v, pin); replay || !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation", err)
	}
	checkPrefetchSession(t, dir, held.ID, "held", 1, 1)
	for _, retry := range []bool{false, true} {
		if got, err := ReleasePrefetch(ctx, dir, v, pin); err != nil || got != retry {
			t.Fatal("offline release", retry, got, err)
		}
		if err := sidecars(filepath.Join(dir, stateFile), true); err != nil {
			t.Fatal("session retained SQLite sidecars", err)
		}
		checkPrefetchSession(t, dir, held.ID, "released", 1, 1)
		if data, err := os.ReadFile(stage); err != nil || string(data) != "unpublished" {
			t.Fatal("changed migration stage", err)
		}
	}
	boot := mustOpen(t, dir)
	if boot.Generation() != 2 || boot.Recovered() {
		t.Fatal("offline release changed the next boot")
	}
}

func TestPrefetchSessionDirty(t *testing.T) {
	dir, s, v, held, pin := prefetchFixture(t)
	for _, stopped := range []bool{false, true} {
		if stopped {
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
		}
		if replay, err := ReleasePrefetch(t.Context(), dir, v, pin); replay || err == nil {
			t.Fatal("accepted dirty profile")
		}
		if got, err := InspectPrefetch(t.Context(), dir, v, lookupPin(pin)); err == nil || got != (PrefetchStatus{}) {
			t.Fatal("inspected dirty profile")
		}
		checkPrefetchSession(t, dir, held.ID, "held", 1, 0)
	}
}

func TestPrefetchSessionTamper(t *testing.T) {
	for _, tc := range []struct{ name, change string }{
		{"missing-schema", "DROP TABLE goose_db_version"},
		{"upgrade-needed", "DELETE FROM goose_db_version WHERE version_id=(SELECT max(version_id) FROM goose_db_version)"},
		{"gap", "DELETE FROM goose_db_version WHERE version_id=1"},
		{"unapplied", "UPDATE goose_db_version SET is_applied=0 WHERE version_id=1"},
		{"duplicate", "INSERT INTO goose_db_version(version_id,is_applied) VALUES(1,1)"},
		{"future", "INSERT INTO goose_db_version(version_id,is_applied) SELECT max(version_id)+1,1 FROM goose_db_version"},
		{"trigger", "CREATE TRIGGER side_effect AFTER UPDATE ON provider_lease BEGIN UPDATE lifecycle SET clean=0; END"},
		{"view", "CREATE VIEW extra AS SELECT * FROM lifecycle"},
		{"fake-clock", "ALTER TABLE provider_lease_clock RENAME TO old_clock; CREATE VIEW provider_lease_clock AS SELECT * FROM old_clock"},
		{"missing-proofs", "DROP TABLE provider_proof"},
		{"no-peer", "DELETE FROM peer_pin"},
		{"activation", "UPDATE release_head SET activation=randomblob(32)"},
		{"new-checkpoint", "UPDATE release_head SET generation=generation+1"},
		{"no-boot", "UPDATE lifecycle SET generation=0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, s, v, held, pin := prefetchFixture(t)
			ctx := t.Context()
			if err := s.Shutdown(ctx); err != nil {
				t.Fatal(err)
			}
			db, err := connect(ctx, filepath.Join(dir, stateFile))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := db.ExecContext(ctx, tc.change); err != nil {
				_ = db.Close()
				t.Fatal(err)
			}
			before, err := statedb.New(db).GetLifecycle(ctx)
			if closeErr := db.Close(); err != nil || closeErr != nil {
				t.Fatal(err, closeErr)
			}
			if replay, err := ReleasePrefetch(ctx, dir, v, pin); replay || err == nil {
				t.Fatal("accepted altered profile")
			}
			if got, err := InspectPrefetch(ctx, dir, v, lookupPin(pin)); err == nil || got != (PrefetchStatus{}) {
				t.Fatal("inspected altered profile")
			}
			checkPrefetchSession(t, dir, held.ID, "held", before.Generation, before.Clean)
		})
	}
}

func TestPrefetchSessionPaths(t *testing.T) {
	for _, name := range []string{"absent", "missing-db", "empty-db", "no-marker", "legacy", "bad-marker", "wrong-provider",
		"db-link", "marker-link", "unsafe-wal", "unsafe-shm", "unsafe-journal", "public-dir", "relative"} {
		t.Run(name, func(t *testing.T) {
			dir, s, v, _, pin := prefetchFixture(t)
			ctx := t.Context()
			if err := s.Shutdown(ctx); err != nil {
				t.Fatal(err)
			}
			check := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			path, marker := filepath.Join(dir, stateFile), filepath.Join(dir, enrollmentFile)
			var absent string
			switch name {
			case "absent":
				dir = filepath.Join(dir, "absent")
				absent = dir
			case "missing-db", "empty-db", "db-link":
				check(os.Rename(path, path+".saved"))
				if name == "empty-db" {
					check(os.WriteFile(path, nil, 0600))
				} else if name == "db-link" {
					check(os.Link(path+".saved", path))
				} else {
					absent = path
				}
			case "no-marker", "legacy", "marker-link":
				check(os.Rename(marker, marker+".saved"))
				if name == "marker-link" {
					check(os.Symlink(marker+".saved", marker))
				} else {
					absent = marker
					if name == "legacy" {
						check(os.WriteFile(filepath.Join(dir, "control.sock"), nil, 0600))
					}
				}
			case "bad-marker":
				check(os.WriteFile(marker, make([]byte, 32), 0600))
			case "wrong-provider":
				pin.Provider = pin.Requester
			case "unsafe-wal", "unsafe-shm", "unsafe-journal":
				check(os.Symlink(path, path+name[len("unsafe"):]))
			case "public-dir":
				check(os.Chmod(dir, 0755))
			case "relative":
				dir = "."
			}
			if replay, err := ReleasePrefetch(ctx, dir, v, pin); replay || err == nil {
				t.Fatal("accepted unsafe or missing profile")
			}
			if got, err := InspectPrefetch(ctx, dir, v, lookupPin(pin)); err == nil || got != (PrefetchStatus{}) {
				t.Fatal("inspected unsafe or missing profile")
			}
			if absent != "" {
				if _, err := os.Lstat(absent); !os.IsNotExist(err) {
					t.Fatal("provisioned missing state", err)
				}
			}
			if name == "empty-db" {
				if info, err := os.Stat(path); err != nil || info.Size() != 0 {
					t.Fatal("initialized empty database", err)
				}
			}
		})
	}
}
