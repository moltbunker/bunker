//go:build darwin || linux

package storage

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"time"

	"bunker.local/node/internal/records"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/storage/statedb"
)

func checkReaderConflicts(ctx context.Context, db *sql.DB) error {
	ddl, err := migrationTable("00024_reader_conflict.sql", "reader_conflict")
	if err != nil {
		return err
	}
	var ok bool
	if err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM main.sqlite_schema
   WHERE name='reader_conflict' AND type='table' AND rootpage>0 AND sql=?)`, ddl).Scan(&ok); err != nil {
		return fmt.Errorf("check reader evidence schema: %w", err)
	}
	if !ok {
		return ErrState
	}
	return nil
}

// ReaderConflicts restores the local exclusions against the signed schedule,
// including members whose serving windows have since closed. No watcher
// identity, vote, timestamp supplied by a watcher, or timeout is persisted.
func (s *Store) ReaderConflicts(ctx context.Context, g routing.Grant) (uint32, error) {
	if s == nil || s.db == nil || !g.ValidAt(time.Now()) {
		return 0, ErrState
	}
	params, err := readerParams(g.Release(), g.Digest())
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return 0, fmt.Errorf("open reader evidence: %w", err)
	}
	defer tx.Rollback()
	q := statedb.New(tx)
	if err = matchReader(ctx, q, params, false, 0); err != nil {
		return 0, err
	}
	rows, err := q.ReaderConflicts(ctx, statedb.ReaderConflictsParams{Network: params.Network, Agent: params.Agent})
	if err != nil {
		return 0, fmt.Errorf("load reader evidence: %w", err)
	}
	var mask uint32
	now := time.Now()
	for _, row := range rows {
		if row.Ordinal < 1 || row.Ordinal > 4 || !bytes.Equal(params.Activation, row.Activation) || row.ObservedMs > now.UnixMilli() || row.ClockErrorMs < 0 || row.ClockErrorMs > 86400000 || len(row.Evidence) > 12<<10 {
			return 0, ErrState
		}
		ordinal := uint32(row.Ordinal)
		bit := uint32(1) << (ordinal - 1)
		pair, err := records.DecodeUnsigned[routing.Conflict](row.Evidence)
		if err != nil || mask&bit != 0 || g.VerifyRecordedConflict(ordinal, pair, time.UnixMilli(row.ObservedMs), time.Duration(row.ClockErrorMs)*time.Millisecond) != nil {
			return 0, ErrState
		}
		mask |= bit
	}
	return mask, ctx.Err()
}

// RecordConflict independently checks the exact pair saved to disk. A second
// valid pair for the same member cannot replace the original or add weight.
func (s *Store) RecordConflict(ctx context.Context, g routing.Grant, ordinal uint32, pair routing.Conflict) error {
	if s == nil || s.db == nil {
		return ErrState
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	params, err := readerParams(g.Release(), g.Digest())
	if err != nil {
		return err
	}
	if err := g.VerifyConflict(ordinal, pair, time.Now()); err != nil {
		return err
	}
	raw, err := records.Canonical(pair)
	if err != nil || len(raw) > 12<<10 {
		return routing.ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin reader evidence: %w", err)
	}
	defer tx.Rollback()
	q := statedb.New(tx)
	if err = matchReader(ctx, q, params, false, 0); err != nil {
		return err
	}
	now := time.Now()
	if err := g.VerifyConflict(ordinal, pair, now); err != nil {
		return err
	}
	if _, err = q.SaveConflict(ctx, statedb.SaveConflictParams{Network: params.Network, Agent: params.Agent, Activation: params.Activation, Ordinal: int64(ordinal), ObservedMs: now.UnixMilli(), ClockErrorMs: g.Uncertainty().Milliseconds(), Evidence: raw}); err != nil {
		return fmt.Errorf("retain reader evidence: %w", err)
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("commit reader evidence: %w", err)
	}
	return nil
}
