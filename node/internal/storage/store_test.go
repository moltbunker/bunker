package storage

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"testing/fstest"
	"time"
)

func privateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}
func mustOpen(t *testing.T, dir string) *Store {
	t.Helper()
	s, err := Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}
func TestLifecycle(t *testing.T) {
	dir := filepath.Join(privateDir(t), "profile ?a=#b%20")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	s := mustOpen(t, dir)
	if s.Generation() != 1 || s.Recovered() || s.db.Stats().MaxOpenConnections != 1 {
		t.Fatal("unexpected initial state")
	}
	for pragma, want := range map[string]string{"journal_mode": "wal", "synchronous": "2", "trusted_schema": "0", "foreign_keys": "1", "busy_timeout": "1500", "max_page_count": "65536"} {
		var got string
		if err := s.db.QueryRow("PRAGMA " + pragma).Scan(&got); err != nil || got != want {
			t.Errorf("%s got %s want %s: %v", pragma, got, want, err)
		}
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		info, err := checkPath(filepath.Join(dir, stateFile+suffix), false)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Errorf("insecure file %s: %v", suffix, err)
		}
	}
	conn, err := s.db.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
	defer cancel()
	if err := s.db.PingContext(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Error("unbounded pool", err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	if s.db.Stats().OpenConnections != 0 {
		t.Error("retained connection")
	}
	s = mustOpen(t, dir)
	if s.Generation() != 2 || s.Recovered() {
		t.Error("expected clean restart")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Shutdown(t.Context()); !errors.Is(err, ErrState) {
		t.Error("fabricated a clean shutdown")
	}
	s = mustOpen(t, dir)
	if s.Generation() != 3 || !s.Recovered() {
		t.Error("expected dirty restart")
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if err := s.Shutdown(t.Context()); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
}
func TestCancellation(t *testing.T) {
	dir := privateDir(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Open(ctx, dir); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
	s := mustOpen(t, dir)
	if err := s.Shutdown(ctx); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
	if next := mustOpen(t, dir); !next.Recovered() {
		t.Error("canceled shutdown recorded as clean")
	}
}
func TestRefuseUntrustedPaths(t *testing.T) {
	for _, kind := range []string{"directory", "symlink", "wal", "hardlink", "file", "corrupt", "empty", "oversize"} {
		t.Run(kind, func(t *testing.T) {
			dir := privateDir(t)
			path := filepath.Join(dir, stateFile)
			other := filepath.Join(privateDir(t), "other")
			if err := os.WriteFile(other, []byte("untouched"), 0600); err != nil {
				t.Fatal(err)
			}
			var err error
			switch kind {
			case "directory":
				err = os.Chmod(dir, 0755)
			case "symlink":
				err = os.Symlink(other, path)
			case "wal":
				err = os.Symlink(other, path+"-wal")
			case "hardlink":
				err = os.Link(other, path)
			case "file":
				err = os.WriteFile(path, []byte("bad"), 0644)
			case "corrupt":
				err = os.WriteFile(path, []byte("bad"), 0600)
			case "empty":
				err = os.WriteFile(path, nil, 0600)
			case "oversize":
				if err = os.WriteFile(path, nil, 0600); err == nil {
					err = os.Truncate(path, maxDBBytes+1)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if s, err := Open(t.Context(), dir); err == nil {
				_ = s.Close()
				t.Fatal("unsafe open")
			}
			if b, err := os.ReadFile(other); err != nil || string(b) != "untouched" {
				t.Error("modified unrelated file")
			}
		})
	}
}
func TestMigrationPreservesBackup(t *testing.T) {
	ctx := t.Context()
	dir := privateDir(t)
	s := mustOpen(t, dir)
	if _, err := s.db.ExecContext(ctx, "CREATE TABLE app_data (v TEXT); INSERT INTO app_data VALUES ('preserve me');"); err != nil {
		t.Fatal(err)
	}
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	sources, err := fs.Glob(schema, "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	changes := fstest.MapFS{
		"90002_change.sql": {Data: []byte("-- +goose Up\nUPDATE app_data SET v='upgraded';\n")},
		"90003_bad.sql":    {Data: []byte("-- +goose Up\nINSERT INTO missing_table VALUES(1);\n")},
	}
	for _, name := range sources {
		raw, err := fs.ReadFile(schema, name)
		if err != nil {
			t.Fatal(err)
		}
		changes[name] = &fstest.MapFile{Data: raw}
	}
	if s, err := open(ctx, dir, changes); !errors.Is(err, ErrMigration) {
		if s != nil {
			_ = s.Close()
		}
		t.Fatalf("expected migration failure: %v", err)
	}
	if files, err := filepath.Glob(filepath.Join(dir, ".upgrade-*")); err != nil || len(files) > 0 {
		t.Error("retained temporary state")
	}
	check := func(s *Store, want string, gen uint64) {
		t.Helper()
		var got string
		if err := s.db.QueryRowContext(ctx, "SELECT v FROM app_data").Scan(&got); err != nil || got != want || s.Generation() != gen || s.Recovered() {
			t.Errorf("unexpected state %q %d %v", got, s.Generation(), err)
		}
		if err := s.Shutdown(ctx); err != nil {
			t.Fatal(err)
		}
	}
	check(mustOpen(t, dir), "preserve me", 2)
	changes["90003_bad.sql"].Data = []byte("-- +goose Up\nALTER TABLE lifecycle RENAME TO inaccessible;\nCREATE VIEW lifecycle AS SELECT * FROM inaccessible;\n")
	if s, err := open(ctx, dir, changes); !errors.Is(err, ErrMigration) {
		if s != nil {
			_ = s.Close()
		}
		t.Fatal("activated a read-only lifecycle", err)
	}
	check(mustOpen(t, dir), "preserve me", 3)
	delete(changes, "90003_bad.sql")
	upgraded, err := open(ctx, dir, changes)
	if err != nil {
		t.Fatal(err)
	}
	check(upgraded, "upgraded", 4)
	if s, err := Open(ctx, dir); !errors.Is(err, ErrState) {
		if s != nil {
			_ = s.Close()
		}
		t.Fatal("allowed downgrade", err)
	}
}
func TestRefuseGenerationWrap(t *testing.T) {
	dir := privateDir(t)
	s := mustOpen(t, dir)
	if _, err := s.db.Exec("UPDATE lifecycle SET generation=9223372036854775807"); err != nil {
		t.Fatal(err)
	}
	if err := s.Shutdown(t.Context()); !errors.Is(err, ErrState) {
		t.Fatal(err)
	}
	if _, err := Open(t.Context(), dir); !errors.Is(err, ErrState) {
		t.Fatal(err)
	}
}

func TestMissingHistoryUntouched(t *testing.T) {
	dir := privateDir(t)
	s := mustOpen(t, dir)
	if _, err := s.db.Exec("DROP TABLE goose_db_version"); err != nil {
		t.Fatal(err)
	}
	if err := s.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, stateFile)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(t.Context(), dir); !errors.Is(err, ErrState) {
		t.Fatal(err)
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("modified unrecognized database", err)
	}
}

func TestInterruptedMigration(t *testing.T) {
	dir := privateDir(t)
	s := mustOpen(t, dir)
	if err := s.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	stage := filepath.Join(dir, stateFile+".bunker-stage")
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		if err := os.WriteFile(stage+suffix, []byte("partial"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	s = mustOpen(t, dir)
	if s.Generation() != 2 || s.Recovered() {
		t.Fatal("wrong recovery head")
	}
	if err := s.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	if files, err := filepath.Glob(stage + "*"); err != nil || len(files) != 0 {
		t.Fatal("stale upgrade files retained")
	}
	if err := os.Symlink(filepath.Join(dir, stateFile), stage); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(t.Context(), dir); !errors.Is(err, ErrUnsafe) {
		t.Fatal("followed unsafe stage", err)
	}
}
