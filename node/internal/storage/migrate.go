package storage

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"bunker.local/node/internal/storage/statedb"
	"github.com/pressly/goose/v3"
)

//go:embed migrations/*.sql
var files embed.FS
var schema = func() fs.FS {
	f, err := fs.Sub(files, "migrations")
	if err != nil {
		panic(err)
	}
	return f
}()

// Migrate a private copy. The previous checkpoint is the authoritative
// backup until an atomic rename. Interrupted work cannot select a different
// profile's backup or roll back a later boot.
func prepare(ctx context.Context, path string, migrations fs.FS) error {
	name := path + ".bunker-stage"
	dir := filepath.Dir(path)
	binding, err := enrollmentAt(dir)
	if err != nil {
		return err
	}
	info, err := checkPath(path, false)
	fresh := errors.Is(err, fs.ErrNotExist)
	if fresh && binding.established {
		return ErrState
	}
	if !fresh && err != nil {
		return err
	}
	if err := clearStage(name); err != nil {
		return err
	}
	var before statedbHead
	if !fresh {
		if info.Size() == 0 {
			return ErrState
		}
		db, err := connect(ctx, path)
		if err != nil {
			return err
		}
		head, upgrade, err := inspect(ctx, db, migrations)
		if err == nil {
			err = binding.verify(ctx, db, head)
		}
		if err == nil && upgrade {
			err = checkpoint(ctx, db)
		}
		if err = errors.Join(err, db.Close()); err != nil {
			return err
		}
		if !upgrade {
			return nil
		}
		before = head
	}
	if err := sidecars(path, true); err != nil {
		return err
	}
	stage, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return fmt.Errorf("create migration copy: %w", err)
	}
	defer func() {
		_ = stage.Close()
		_ = clearStage(name)
	}()
	var original [sha256.Size]byte
	if !fresh {
		original, err = copyDB(ctx, path, stage)
		if err != nil {
			return err
		}
	}
	if err := stage.Close(); err != nil {
		return err
	}
	if !fresh {
		sum, err := copyDB(ctx, name, io.Discard)
		if err != nil || sum != original {
			return ErrState
		}
	}
	if err := upgradeCopy(ctx, name, migrations, before, fresh, binding); err != nil {
		return errors.Join(ErrMigration, err)
	}
	if err := sidecars(name, true); err != nil {
		return err
	}
	if err := sidecars(path, true); err != nil {
		return err
	}
	if !fresh {
		sum, err := copyDB(ctx, path, io.Discard)
		if err != nil || sum != original {
			return ErrState
		}
	} else if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		return ErrUnsafe
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := syncPath(name); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return fmt.Errorf("activate migration: %w", err)
	}
	return syncPath(dir)
}

// These four paths are reserved exclusively for a single unpublished staging
// copy. Never follow links, enumerate arbitrary files or promote remnants.
func clearStage(name string) error {
	var stale []string
	for _, suffix := range []string{"-shm", "-wal", "-journal", ""} {
		path := name + suffix
		_, err := checkPath(path, false)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		stale = append(stale, path)
	}
	for _, path := range stale {
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("discard incomplete upgrade: %w", err)
		}
	}
	return nil
}

type statedbHead struct{ generation, clean int64 }

func inspect(ctx context.Context, db *sql.DB, migrations fs.FS) (statedbHead, bool, error) {
	var head statedbHead
	var integrity string
	if err := db.QueryRowContext(ctx, "PRAGMA quick_check(1)").Scan(&integrity); err != nil {
		return head, false, fmt.Errorf("check integrity: %w", err)
	}
	if integrity != "ok" {
		return head, false, ErrState
	}
	// Goose's version inspection can initialize a missing table. A live
	// source must already have both real tables before calling the provider.
	var count int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM sqlite_schema WHERE type='table' AND name IN ('goose_db_version','lifecycle')").Scan(&count); err != nil {
		return head, false, fmt.Errorf("check lifecycle schema: %w", err)
	}
	if count != 2 {
		return head, false, ErrState
	}
	if err := db.QueryRowContext(ctx, "SELECT generation, clean FROM lifecycle WHERE singleton=1").Scan(&head.generation, &head.clean); err != nil {
		return head, false, fmt.Errorf("check lifecycle row: %w", err)
	}
	p, err := goose.NewProvider(goose.DialectSQLite3, db, migrations)
	if err != nil {
		return head, false, fmt.Errorf("load schema: %w", err)
	}
	current, target, err := p.GetVersions(ctx)
	if err != nil {
		return head, false, fmt.Errorf("read schema versions: %w", err)
	}
	if current < 1 || current > target {
		return head, false, ErrState
	}
	// A missing release ledger on an upgraded profile must never be treated
	// as an empty set of pins and revocations during a later boot.
	if current >= 11 {
		if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM sqlite_schema WHERE type='table' AND name='release_head'").Scan(&count); err != nil {
			return head, false, fmt.Errorf("check release schema: %w", err)
		}
		if count != 1 {
			return head, false, ErrState
		}
	}
	if current >= 12 {
		if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM pragma_table_info('release_head') WHERE name='activation' AND type='BLOB'").Scan(&count); err != nil {
			return head, false, fmt.Errorf("check activation schema: %w", err)
		}
		if count != 1 {
			return head, false, ErrState
		}
	}
	if current >= 13 {
		if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM pragma_table_info('launch') WHERE (name='envelope' AND type='BLOB') OR (name='deployment_id' AND type='TEXT' AND pk=1)").Scan(&count); err != nil {
			return head, false, fmt.Errorf("check launch schema: %w", err)
		}
		if count != 2 {
			return head, false, ErrState
		}
		if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM pragma_table_info('launch_proposal') WHERE (name IN ('digest','schedule') AND type='BLOB') OR (name='deployment_id' AND type='TEXT' AND pk=1)").Scan(&count); err != nil {
			return head, false, fmt.Errorf("check launch proposal schema: %w", err)
		}
		if count != 3 {
			return head, false, ErrState
		}
	}
	if current >= 14 {
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('reader_head')
			WHERE (name = 'network' AND type='TEXT' AND pk=1) OR (name='agent' AND type='BLOB' AND pk=2)
			OR (name IN ('owner','digest','activation') AND type='BLOB')
			OR (name IN ('generation','issued','revoked') AND type='INTEGER')`).Scan(&count); err != nil {
			return head, false, fmt.Errorf("check public reader schema: %w", err)
		}
		if count != 8 {
			return head, false, ErrState
		}
	}
	if current >= 15 {
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('placement_selection')
			WHERE (name = 'deployment_id' AND type='TEXT' AND pk=1)
			OR (name IN ('digest','owner','plan_approval','members') AND type='BLOB')`).Scan(&count); err != nil {
			return head, false, fmt.Errorf("check placement schema: %w", err)
		}
		if count != 5 {
			return head, false, ErrState
		}
		if err := checkPlacementSlots(ctx, db, current); err != nil {
			return head, false, err
		}
	}
	if current >= 16 {
		if err := db.QueryRowContext(ctx, `SELECT
			EXISTS (SELECT 1 FROM pragma_table_list WHERE schema='main' AND name='provider_proof'
			        AND type='table' AND strict=1 AND ncol=3)
			AND (SELECT count(*) FROM pragma_table_info('provider_proof') WHERE "notnull"=1 AND
			     ((name='lease_id' AND type='TEXT' AND pk=1) OR (name='receipt_sha256' AND type='BLOB')
			      OR (name='status' AND type='TEXT')))=3
			AND EXISTS (SELECT 1 FROM pragma_foreign_key_list('provider_proof')
			            WHERE "table"='provider_lease' AND "from"='lease_id' AND "to"='lease_id')`).Scan(&count); err != nil {
			return head, false, fmt.Errorf("check provider proof schema: %w", err)
		}
		if count != 1 {
			return head, false, ErrState
		}
	}
	if current >= 19 {
		if err := checkOwnerCheckpoints(ctx, db); err != nil {
			return head, false, err
		}
	}
	if current >= 20 {
		if err := checkBackupTables(ctx, db); err != nil {
			return head, false, err
		}
	}
	if current >= 21 {
		if err := checkMailbox(ctx, db); err != nil {
			return head, false, err
		}
	}
	if current >= 22 {
		if err := checkWorkflows(ctx, db); err != nil {
			return head, false, err
		}
	}
	if current >= 23 {
		if err := checkReleaseHistory(ctx, db); err != nil {
			return head, false, err
		}
	}
	if current >= 24 {
		if err := checkReaderConflicts(ctx, db); err != nil {
			return head, false, err
		}
	}
	pending, err := p.HasPending(ctx)
	if err != nil {
		return head, false, fmt.Errorf("check pending schema: %w", err)
	}
	if pending != (current < target) {
		return head, false, ErrState
	}
	return head, pending, nil
}

// SQLite exposes keys and types through pragmas but not CHECK expressions.
// Compare the exact CREATE statements, including blob bounds, from the
// embedded migrations. These definitions contain no internal semicolons.
func migrationTable(migration, table string) (string, error) {
	raw, err := fs.ReadFile(schema, migration)
	if err != nil {
		return "", fmt.Errorf("load %s schema: %w", table, err)
	}
	prefix := "CREATE TABLE " + table + " "
	_, ddl, found := strings.Cut(string(raw), prefix)
	body, _, ended := strings.Cut(ddl, ";")
	if !found || !ended {
		return "", ErrState
	}
	return prefix + body, nil
}

// A frozen proposal can be awaiting a signature after a restart. Never
// reinterpret a missing journal as permission to freeze another proposal.
// A trigger on a different table, including lifecycle, can also delete a
// checkpoint. No persistent triggers are part of the node schema.
func checkOwnerCheckpoints(ctx context.Context, db *sql.DB) error {
	ddl, err := migrationTable("00019_owner_checkpoint.sql", "owner_checkpoint")
	if err != nil {
		return err
	}
	var ok bool
	err = db.QueryRowContext(ctx, `SELECT CASE WHEN
		EXISTS (SELECT 1 FROM main.sqlite_schema WHERE name='owner_checkpoint'
		        AND type='table' AND rootpage>0 AND sql=?)
		AND NOT EXISTS (SELECT 1 FROM main.sqlite_schema WHERE type='trigger')
		AND EXISTS (SELECT 1 FROM pragma_table_list WHERE schema='main' AND name='owner_event'
		            AND type='table' AND strict=1 AND ncol=11)
		AND (SELECT count(*) FROM pragma_table_info('owner_event') WHERE "notnull"=1 AND
		     ((name='stream' AND type='BLOB' AND pk=1) OR (name='revision' AND type='INTEGER' AND pk=2)))=2
		THEN NOT EXISTS (SELECT 1 FROM pragma_foreign_key_check('owner_checkpoint'))
		ELSE 0 END`, ddl).Scan(&ok)
	if err != nil {
		return fmt.Errorf("check owner checkpoint schema: %w", err)
	}
	if !ok {
		return ErrState
	}
	return nil
}

// Neither a vanished provider hold table nor an orphaned observation can
// be interpreted as a fresh profile. Check row shape and linkage at boot.
func checkBackupTables(ctx context.Context, db *sql.DB) error {
	const migration = "00020_backup.sql"
	copies, err := migrationTable(migration, "backup_copy")
	if err != nil {
		return err
	}
	evidence, err := migrationTable(migration, "backup_evidence")
	if err != nil {
		return err
	}
	var ok bool
	err = db.QueryRowContext(ctx, `SELECT CASE WHEN
		EXISTS (SELECT 1 FROM main.sqlite_schema WHERE name='backup_copy'
		        AND type='table' AND rootpage>0 AND sql=?)
		AND EXISTS (SELECT 1 FROM main.sqlite_schema WHERE name='backup_evidence'
		            AND type='table' AND rootpage>0 AND sql=?)
		THEN NOT EXISTS (SELECT 1 FROM pragma_foreign_key_check('backup_evidence'))
		ELSE 0 END`, copies, evidence).Scan(&ok)
	if err != nil {
		return fmt.Errorf("check backup schema: %w", err)
	}
	if !ok {
		return ErrState
	}
	return nil
}

// SelectionSlots has a four-row limit. The ordinal bound and composite
// uniqueness must both hold for that query to see every reservation.
func checkPlacementSlots(ctx context.Context, db *sql.DB, version int64) error {
	maxOrdinal := 3
	if version >= 18 {
		maxOrdinal = 4
	}
	var ok bool
	err := db.QueryRowContext(ctx, `SELECT
		EXISTS (SELECT 1 FROM pragma_table_list WHERE schema='main' AND name='placement_slot'
		        AND type='table' AND strict=1 AND ncol=3)
		AND (SELECT count(*) FROM pragma_table_info('placement_slot') WHERE "notnull"=1 AND
		     ((name='lease_id' AND type='TEXT' AND pk=1) OR (name='deployment_id' AND type='TEXT' AND pk=0)
		      OR (name='ordinal' AND type='INTEGER' AND pk=0)))=3
		AND EXISTS (SELECT 1 FROM main.sqlite_schema WHERE name='placement_slot' AND type='table'
		            AND instr(sql, 'CHECK (ordinal BETWEEN 1 AND ' || ? || ')')>0)
		AND EXISTS (SELECT 1 FROM pragma_index_list('placement_slot') AS i
		            WHERE i.origin='u' AND i."unique"=1 AND i.partial=0
		            AND (SELECT count(*) FROM pragma_index_info(i.name))=2
		            AND (SELECT count(*) FROM pragma_index_info(i.name) WHERE name IN ('deployment_id','ordinal'))=2)
		AND EXISTS (SELECT 1 FROM pragma_foreign_key_list('placement_slot')
		            WHERE "table"='placement_selection' AND "from"='deployment_id' AND "to"='deployment_id')
		AND NOT EXISTS (SELECT 1 FROM pragma_foreign_key_check('placement_slot'))`, maxOrdinal).Scan(&ok)
	if err != nil {
		return fmt.Errorf("check placement slot schema: %w", err)
	}
	if !ok {
		return ErrState
	}
	return nil
}

func upgradeCopy(ctx context.Context, path string, migrations fs.FS, expected statedbHead, fresh bool, binding enrollment) (err error) {
	db, err := connect(ctx, path)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	p, err := goose.NewProvider(goose.DialectSQLite3, db, migrations)
	if err != nil {
		return err
	}
	if _, err = p.Up(ctx); err != nil {
		return fmt.Errorf("apply schema: %w", err)
	}
	head, pending, err := inspect(ctx, db, migrations)
	if err != nil {
		return err
	}
	if fresh {
		expected = statedbHead{0, 1}
	}
	if pending || head != expected {
		return ErrState
	}
	if err := binding.verify(ctx, db, head); err != nil {
		return err
	}
	if err := probeLifecycle(ctx, db); err != nil {
		return err
	}
	return checkpoint(ctx, db)
}

// Prove the upgraded schema still supports both lifecycle transitions before
// giving up the checkpoint. A view can pass a SELECT but reject writes.
func probeLifecycle(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	q := statedb.New(tx)
	before, err := advanceBoot(ctx, q)
	if err != nil {
		return err
	}
	count, err := q.EndBoot(ctx, before.Generation+1)
	if err != nil || count != 1 {
		return ErrState
	}
	after, err := q.GetLifecycle(ctx)
	if err != nil || after.Generation != before.Generation+1 || after.Clean != 1 {
		return ErrState
	}
	return tx.Rollback()
}

func checkpoint(ctx context.Context, db *sql.DB) error {
	var busy, logged, copied int
	if err := db.QueryRowContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &logged, &copied); err != nil {
		return err
	}
	if busy != 0 || logged != copied {
		return ErrState
	}
	return nil
}
func copyDB(ctx context.Context, path string, dst io.Writer) ([sha256.Size]byte, error) {
	var result [sha256.Size]byte
	info, err := checkPath(path, false)
	if err != nil {
		return result, err
	}
	f, err := os.Open(path)
	if err != nil {
		return result, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return result, ErrUnsafe
	}
	h := sha256.New()
	out := io.MultiWriter(dst, h)
	var copied int64
	buf := make([]byte, 64<<10)
	for copied < info.Size() {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		n, err := io.ReadFull(f, buf[:min(int64(len(buf)), info.Size()-copied)])
		if err != nil {
			return result, err
		}
		if _, err := out.Write(buf[:n]); err != nil {
			return result, err
		}
		copied += int64(n)
	}
	copy(result[:], h.Sum(nil))
	return result, nil
}
func syncPath(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}
