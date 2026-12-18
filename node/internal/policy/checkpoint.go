package policy

import (
	"context"
	"database/sql"
)

// CheckRecoveryWindow is a freshness check only. The caller must separately
// authenticate the dedicated recovery approval for this exact policy head.
func (e *Evaluator) CheckRecoveryWindow(ctx context.Context, pin Anchor, start, end int64) error {
	if e == nil || start <= 0 || end <= start || end-start > 86400 {
		return ErrDenied
	}
	v, now, err := e.viewAt(ctx, nil)
	if err != nil {
		return err
	}
	if v.anchor != pin || now < start || now >= end {
		return ErrStale
	}
	return nil
}

// CommitRecoveryWindow excludes owner rotation across the final freshness
// check and the local commit. Neither operation performs external IO.
func (e *Evaluator) CommitRecoveryWindow(ctx context.Context, pin Anchor, start, end int64, tx *sql.Tx) error {
	if e == nil || tx == nil {
		return ErrDenied
	}
	e.rotation.RLock()
	defer e.rotation.RUnlock()
	if err := e.CheckRecoveryWindow(ctx, pin, start, end); err != nil {
		return err
	}
	return tx.Commit()
}

// RecoveryTime uses the same policy clock and rollback check as local commits.
func (e *Evaluator) RecoveryTime(ctx context.Context, pin Anchor) (int64, error) {
	if e == nil {
		return 0, ErrDenied
	}
	v, now, err := e.viewAt(ctx, nil)
	if err != nil {
		return 0, err
	}
	if v.anchor != pin {
		return 0, ErrStale
	}
	return now, nil
}
