//go:build darwin || linux

package storage

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"time"

	"bunker.local/node/internal/release"
	"bunker.local/node/internal/storage/statedb"
)

// InspectPrefetch recovers the digest of a single signed, unissued hold
// under the stopped provider's exclusive profile lock. The caller must
// independently specify every pin except Receipt, which must be zero.
// Inspection never authorizes or invokes a release.
func InspectPrefetch(ctx context.Context, dir string, v release.Verified, pin PrefetchPin) (PrefetchStatus, error) {
	return inspectPrefetch(ctx, dir, v, pin, time.Now)
}

func inspectPrefetch(ctx context.Context, dir string, v release.Verified, pin PrefetchPin, now func() time.Time) (PrefetchStatus, error) {
	return inspectStaging(ctx, dir, v, pin, nil, now)
}

func inspectStaging(ctx context.Context, dir string, v release.Verified, pin PrefetchPin, retirement *retirementRecord, now func() time.Time) (PrefetchStatus, error) {
	if err := ctx.Err(); err != nil {
		return PrefetchStatus{}, err
	}
	if pin.Receipt != [32]byte{} {
		return PrefetchStatus{}, ErrLeaseConflict
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	at := now()
	if err := prefetchScope(v, pin, retirement, at); err != nil {
		return PrefetchStatus{}, err
	}
	profile, err := stoppedPrefetchProfile(dir, pin.Provider)
	if err != nil {
		return PrefetchStatus{}, err
	}
	held, released, err := profile.lookup(ctx, v, pin, retirement, at)
	if err != nil {
		return PrefetchStatus{}, err
	}
	// Withhold the digest if the session expired or was canceled during
	// signature verification, rollback, or connection teardown.
	if err := prefetchWindow(ctx, v, held.EndsMS, at, now()); err != nil {
		return PrefetchStatus{}, err
	}
	return PrefetchStatus{Receipt: sha256.Sum256(held.Receipt), Released: released, StartsMS: held.StartsMS}, nil
}

func (p prefetchProfile) lookup(ctx context.Context, v release.Verified, pin PrefetchPin, retirement *retirementRecord, at time.Time) (held LeaseRecord, released bool, err error) {
	db, err := p.readOnly(ctx)
	if err != nil {
		return LeaseRecord{}, false, err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return LeaseRecord{}, false, fmt.Errorf("begin prefetch inspection: %w", err)
	}
	defer func() { err = errors.Join(err, tx.Rollback()) }()
	return readPrefetch(ctx, statedb.New(tx), v, pin, retirement, at)
}

func (p prefetchProfile) readOnly(ctx context.Context) (_ *sql.DB, err error) {
	if err := sidecars(p.path, false); err != nil {
		return nil, err
	}
	// Keep SQLite's WAL visibility. An immutable connection could ignore a
	// newer checkpoint. No connection in this pool can modify the database.
	params := url.Values{"mode": {"ro"}, "_pragma": {
		"busy_timeout(1500)", "trusted_schema(OFF)", "foreign_keys(ON)", "temp_store(MEMORY)", "query_only(ON)",
	}}
	uri := url.URL{Scheme: "file", Path: p.path, RawQuery: params.Encode()}
	db, err := sql.Open("sqlite", uri.String())
	if err != nil {
		return nil, fmt.Errorf("open stopped profile: %w", err)
	}
	db.SetMaxOpenConns(1)
	defer func() {
		if err != nil {
			err = errors.Join(err, db.Close())
		}
	}()
	var mode string
	var size, pages, readOnly int64
	if err := db.QueryRowContext(ctx, `SELECT journal_mode, page_size, page_count, query_only
		FROM pragma_journal_mode, pragma_page_size, pragma_page_count, pragma_query_only`).Scan(&mode, &size, &pages, &readOnly); err != nil {
		return nil, fmt.Errorf("check stopped profile mode: %w", err)
	}
	if mode != "wal" || size != 4096 || pages < 1 || pages > maxDBBytes/size || readOnly != 1 {
		return nil, ErrState
	}
	if err := p.verify(ctx, db); err != nil {
		return nil, err
	}
	return db, nil
}
