package policy

import (
	"context"
	"crypto/sha256"
	"database/sql"
)

type buildAdvance struct {
	previous Digest
	tx       *sql.Tx
}

// CommitWorkflow linearizes queue changes with the policy that permits
// this exact phase. The network operation itself never holds a DB lock.
func (e *Evaluator) CommitWorkflow(ctx context.Context, r Request, grant []byte, tx *sql.Tx) error {
	if e == nil || tx == nil || r.Scope.Operation != Workflow ||
		(r.Phase != Admission && r.Phase != Invocation && r.Phase != Dispatch) {
		return ErrDenied
	}
	e.rotation.RLock()
	defer e.rotation.RUnlock()
	if err := e.CheckRecords(ctx, r, [][]byte{grant}); err != nil {
		return err
	}
	return tx.Commit()
}

// CheckBuildCheckpoint compares a persisted head to the exact signed envelope
// already verified by this evaluator. The independent pin must also match.
func (e *Evaluator) CheckBuildCheckpoint(ctx context.Context, pin Anchor, signedHead []byte) error {
	if e == nil {
		return ErrDenied
	}
	v, _, err := e.viewAt(ctx, nil)
	if err != nil {
		return err
	}
	if v.anchor != pin || v.envelope != sha256.Sum256(signedHead) {
		return ErrStale
	}
	return nil
}

// CommitBuildAdvance publishes a verified successor in memory only after
// its SQLite commit succeeds. Always acquire the database transaction before
// the evaluator locks. The predecessor may expire while waiting for renewal.
func (e *Evaluator) CommitBuildAdvance(ctx context.Context, previous []byte, next Head, signature []byte, tx *sql.Tx) error {
	if e == nil || tx == nil {
		return ErrDenied
	}
	return e.advance(ctx, next, signature, &buildAdvance{sha256.Sum256(previous), tx})
}

// CommitBuildRenewal recovers after the pinned predecessor expired offline.
// No handle to the expired policy escapes. Only its signed immediate successor
// can be returned, after committing the transaction containing that successor.
func CommitBuildRenewal(ctx context.Context, pin Anchor, previous []byte, next Head, signature []byte, clock Clock, tx *sql.Tx) (*Evaluator, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if clock == nil || tx == nil {
		return nil, ErrDenied
	}
	h, err := decodeHead(pin, previous)
	if err != nil {
		return nil, err
	}
	v, err := verifyHead(pin, h, previous)
	if err != nil {
		return nil, err
	}
	now := clock.Now().Unix()
	if now < v.end {
		return nil, ErrStale
	}
	e := &Evaluator{clock: clock, current: v, last: now}
	if err := e.CommitBuildAdvance(ctx, previous, next, signature, tx); err != nil {
		return nil, err
	}
	return e, nil
}

// CommitTransition is the linearization point for a local owner update.
// The transaction has already staged all rows. Recheck the exact invocation
// and keep a concurrent Advance from crossing the authorization/commit gap.
func (e *Evaluator) CommitTransition(ctx context.Context, r Request, chain []SignedGrant, tx *sql.Tx) error {
	if tx == nil || r.Phase != Invocation || r.Scope.Operation != Transition {
		return ErrDenied
	}
	e.rotation.RLock()
	defer e.rotation.RUnlock()
	if err := e.Check(ctx, r, chain); err != nil {
		return err
	}
	return tx.Commit()
}

// CommitBuildAdmission rechecks the author's grant after staging the quota
// charge. Rotation cannot interleave with the final check and SQLite commit.
// Neither admission nor replay authorizes a later invocation or dispatch.
func (e *Evaluator) CommitBuildAdmission(ctx context.Context, r Request, chain []SignedGrant, tx *sql.Tx) error {
	if e == nil || tx == nil || r.Phase != Admission || r.Scope.Operation != Build {
		return ErrDenied
	}
	e.rotation.RLock()
	defer e.rotation.RUnlock()
	if err := e.Check(ctx, r, chain); err != nil {
		return err
	}
	return tx.Commit()
}
