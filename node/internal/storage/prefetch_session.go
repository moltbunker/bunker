//go:build darwin || linux

package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"bunker.local/node/internal/release"
	"github.com/pressly/goose/v3"
)

// ReleasePrefetch requires the caller to hold the existing profile's
// exclusive directory lock throughout this call. It never begins a boot,
// migrates the database, or creates enrollment evidence. A true return
// means the identical release had already succeeded.
func ReleasePrefetch(ctx context.Context, dir string, v release.Verified, pin PrefetchPin) (bool, error) {
	return withdrawStaging(ctx, dir, v, pin, nil)
}

func withdrawStaging(ctx context.Context, dir string, v release.Verified, pin PrefetchPin, retirement *retirementRecord) (replay bool, err error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if pin.Receipt == [32]byte{} {
		return false, ErrLeaseConflict
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	profile, err := stoppedPrefetchProfile(dir, pin.Provider)
	if err != nil {
		return false, err
	}
	// connect checks the sidecars, uses mode=rw and limits the pool to one
	// connection. No stage recovery or boot transition belongs here.
	db, err := connect(ctx, profile.path)
	if err != nil {
		return false, err
	}
	defer func() {
		if closeErr := db.Close(); closeErr != nil {
			replay = false
			// A successful transaction followed by a close failure must
			// be reconciled by an exact retry. Earlier denials stay denials.
			if err == nil {
				err = ErrLeaseCommit
			}
			err = errors.Join(err, closeErr)
		}
	}()
	if err := profile.verify(ctx, db); err != nil {
		return false, err
	}
	// releasePrefetch re-reads the exact peer key and release checkpoint
	// inside the same immediate transaction as the reservation update.
	return decidePrefetch(ctx, db, v, pin, retirement, time.Now)
}

func stoppedPrefetchProfile(dir string, provider [32]byte) (prefetchProfile, error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return prefetchProfile{}, ErrUnsafe
	}
	if _, err := checkPath(dir, true); err != nil {
		return prefetchProfile{}, err
	}
	binding, err := enrollmentAt(dir)
	if err != nil {
		return prefetchProfile{}, err
	}
	// Legacy control files alone are insufficient for an offline session.
	fingerprint := sha256.Sum256(provider[:])
	if !binding.established || !bytes.Equal(binding.fingerprint, fingerprint[:]) {
		return prefetchProfile{}, ErrState
	}
	path := filepath.Join(dir, stateFile)
	before, err := checkPath(path, false)
	if err != nil || before.Size() == 0 {
		return prefetchProfile{}, ErrState
	}
	return prefetchProfile{path: path, before: before, binding: binding}, nil
}

func (p prefetchProfile) verify(ctx context.Context, db *sql.DB) error {
	if err := prefetchSchema(ctx, db); err != nil {
		return err
	}
	head, pending, err := inspect(ctx, db, schema)
	if err != nil {
		return err
	}
	if pending || head.clean != 1 || head.generation < 1 {
		return ErrState
	}
	if err := p.binding.verify(ctx, db, head); err != nil {
		return err
	}
	after, err := checkPath(p.path, false)
	if err != nil || !os.SameFile(p.before, after) {
		return ErrUnsafe
	}
	return nil
}

func prefetchSchema(ctx context.Context, db *sql.DB) error {
	// Check real, ordinary tables before Goose inspects the migration ledger.
	// trusted_schema=OFF alone does not prevent trigger side effects.
	var unsafe, tables int
	if err := db.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM main.sqlite_schema WHERE type IN ('trigger','view')),
		(SELECT count(*) FROM main.sqlite_schema WHERE type='table' AND rootpage>0
		 AND name IN ('goose_db_version','lifecycle','peer_pin','provider_lease',
		               'provider_lease_clock','release_head','provider_proof','provider_retirement'))`).Scan(&unsafe, &tables); err != nil {
		return fmt.Errorf("check prefetch schema: %w", err)
	}
	if unsafe != 0 || tables != 8 {
		return ErrState
	}
	// A matching maximum version can hide missing, duplicate or disabled
	// migrations. Compare the entire history to the embedded sources.
	p, err := goose.NewProvider(goose.DialectSQLite3, db, schema)
	if err != nil {
		return fmt.Errorf("load prefetch schema: %w", err)
	}
	sources := p.ListSources()
	rows, err := db.QueryContext(ctx, `SELECT version_id, is_applied FROM main.goose_db_version ORDER BY id LIMIT ?`, len(sources)+2)
	if err != nil {
		return fmt.Errorf("read prefetch versions: %w", err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var version, applied int64
		if n > len(sources) || rows.Scan(&version, &applied) != nil || applied != 1 {
			return ErrState
		}
		var expected int64 // Goose's initial version is zero.
		if n > 0 {
			expected = sources[n-1].Version
		}
		if version != expected {
			return ErrState
		}
		n++
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("inspect prefetch versions: %w", err)
	}
	if n != len(sources)+1 {
		return ErrState
	}
	return nil
}
