// Package storage owns the profile database. The caller must hold the profile
// directory lock throughout Open, operation and shutdown.
package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"syscall"

	"bunker.local/node/internal/storage/statedb"
	_ "modernc.org/sqlite"
)

const stateFile = "node.sqlite"
const maxDBBytes = 256 << 20

var (
	ErrUnsafe    = errors.New("unsafe profile database path")
	ErrState     = errors.New("invalid or incompatible profile database")
	ErrMigration = errors.New("profile migration failed")
)

type Store struct {
	db            *sql.DB
	dir           string
	generation    int64
	recovered     bool
	closeOnce     sync.Once
	writerHistory sync.Map // stream digest to *atomic.Pointer[recoveredHistory]
	clean         bool
	closeErr      error
}

func (s *Store) Generation() uint64 { return uint64(s.generation) }
func (s *Store) Recovered() bool    { return s.recovered }

// Open accepts the absolute directory returned by profile.Open. It never
// resolves a database path, configuration or URI from a guest request.
func Open(ctx context.Context, dir string) (*Store, error) {
	return open(ctx, dir, schema)
}

// OpenExisting is for restoration under the exclusive profile lock.
// A missing database must never create a new boot generation here.
func OpenExisting(ctx context.Context, dir string) (*Store, error) {
	if err := requireExistingDB(ctx, dir); err != nil {
		return nil, err
	}
	return open(ctx, dir, schema)
}

func requireExistingDB(ctx context.Context, dir string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return ErrUnsafe
	}
	info, err := checkPath(filepath.Join(dir, stateFile), false)
	if err != nil || info.Size() == 0 {
		return ErrState
	}
	return nil
}

func open(ctx context.Context, dir string, migrations fs.FS) (*Store, error) {
	db, err := connectForBoot(ctx, dir, migrations)
	if err != nil {
		return nil, err
	}
	return beginStore(ctx, dir, db)
}

func connectForBoot(ctx context.Context, dir string, migrations fs.FS) (*sql.DB, error) {
	return connectProfile(ctx, dir, migrations, false)
}

func connectProfile(ctx context.Context, dir string, migrations fs.FS, simulation bool) (*sql.DB, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return nil, ErrUnsafe
	}
	if _, err := checkPath(dir, true); err != nil {
		return nil, err
	}
	if !simulation && !ordinaryProfile(dir) {
		return nil, ErrState
	}
	path := filepath.Join(dir, stateFile)
	if err := prepare(ctx, path, migrations); err != nil {
		return nil, err
	}
	return connect(ctx, path)
}

func beginStore(ctx context.Context, dir string, db *sql.DB) (*Store, error) {
	boot, err := begin(ctx, db)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{db: db, dir: dir, generation: boot.Generation + 1, recovered: boot.Clean == 0}, nil
}

func begin(ctx context.Context, db *sql.DB) (statedb.GetLifecycleRow, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return statedb.GetLifecycleRow{}, fmt.Errorf("open boot transaction: %w", err)
	}
	defer tx.Rollback()
	boot, err := advanceBoot(ctx, statedb.New(tx))
	if err != nil {
		return boot, err
	}
	return boot, tx.Commit()
}

func advanceBoot(ctx context.Context, q *statedb.Queries) (statedb.GetLifecycleRow, error) {
	boot, err := q.GetLifecycle(ctx)
	if err != nil {
		return boot, fmt.Errorf("read lifecycle: %w", err)
	}
	if boot.Generation < 0 || (boot.Clean != 0 && boot.Clean != 1) {
		return boot, ErrState
	}
	count, err := q.BeginBoot(ctx, boot.Generation)
	if err != nil {
		return boot, fmt.Errorf("advance boot: %w", err)
	}
	if count != 1 {
		return boot, ErrState
	}
	got, err := q.GetLifecycle(ctx)
	if err != nil {
		return boot, fmt.Errorf("confirm lifecycle: %w", err)
	}
	if got.Generation != boot.Generation+1 || got.Clean != 0 {
		return boot, ErrState
	}
	return boot, nil
}

// Shutdown is called only after draining all clients and jobs. An aborted
// shutdown retains the dirty marker. Close alone never marks a clean exit.
func (s *Store) Shutdown(ctx context.Context) error {
	ran := false
	s.closeOnce.Do(func() {
		ran = true
		n, err := statedb.New(s.db).EndBoot(ctx, s.generation)
		if err == nil && n != 1 {
			err = ErrState
		}
		s.closeErr = errors.Join(err, s.db.Close())
		s.clean = s.closeErr == nil
	})
	if !ran && s.closeErr == nil && !s.clean {
		return ErrState
	}
	return s.closeErr
}

func (s *Store) Close() error {
	s.closeOnce.Do(func() { s.closeErr = s.db.Close() })
	return s.closeErr
}

func checkPath(path string, dir bool) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	mode := os.FileMode(0600)
	if dir {
		mode = os.ModeDir | 0700
	}
	if !ok || stat.Uid != uint32(os.Geteuid()) || info.Mode() != mode ||
		(!dir && (!info.Mode().IsRegular() || stat.Nlink != 1 || info.Size() > maxDBBytes)) {
		return nil, ErrUnsafe
	}
	return info, nil
}
func sidecars(path string, mustBeAbsent bool) error {
	for _, suffix := range []string{"-shm", "-wal", "-journal"} {
		_, err := checkPath(path+suffix, false)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil || mustBeAbsent {
			return ErrUnsafe
		}
	}
	return nil
}

func connect(ctx context.Context, path string) (*sql.DB, error) {
	info, err := checkPath(path, false)
	if err != nil {
		return nil, err
	}
	if err := sidecars(path, false); err != nil {
		return nil, err
	}
	// A reconnect must apply the same limits and must never create a new DB.
	params := url.Values{"mode": {"rw"}, "_txlock": {"immediate"}, "_pragma": {
		"busy_timeout(1500)", "trusted_schema(OFF)", "foreign_keys(ON)", "temp_store(MEMORY)",
		"synchronous(FULL)", "wal_autocheckpoint(256)", "journal_size_limit(4194304)", "max_page_count(65536)",
	}}
	// Change persistent journal mode only when initializing an empty stage.
	if info.Size() == 0 {
		params.Add("_pragma", "journal_mode(WAL)")
	}
	uri := url.URL{Scheme: "file", Path: path, RawQuery: params.Encode()}
	db, err := sql.Open("sqlite", uri.String())
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	var mode string
	var pageSize, maxPages int
	for _, item := range []struct {
		name  string
		value any
	}{
		{"journal_mode", &mode}, {"page_size", &pageSize}, {"max_page_count", &maxPages},
	} {
		if err := db.QueryRowContext(ctx, "PRAGMA "+item.name).Scan(item.value); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("initialize database: %w", err)
		}
	}
	if mode != "wal" || pageSize != 4096 || maxPages > maxDBBytes/pageSize {
		_ = db.Close()
		return nil, ErrState
	}
	return db, nil
}
