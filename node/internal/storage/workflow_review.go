package storage

import (
	"bytes"
	"context"
	"database/sql"
	"time"

	"bunker.local/node/internal/policy"
)

// VisitCurrent replays operations sealed for this enrollment under one
// SQLite snapshot. The callback must not perform I/O or retain private
// buffers. Discard its results on any failure, including cancellation.
func (j *WorkflowJournal) VisitCurrent(ctx context.Context, visit func(policy.Digest, WorkflowEntry) error) error {
	if j == nil || j.store == nil || visit == nil {
		return ErrState
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	tx, err := j.store.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	ids, err := j.currentIDs(ctx, tx)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return err
		}
		h, err := j.load(ctx, tx, id)
		if err != nil {
			return err
		}
		err = visit(id, h.entry)
		clear(h.entry.Request)
		clear(h.entry.Approval)
		clear(h.entry.Reply)
		if err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (j *WorkflowJournal) currentIDs(ctx context.Context, tx *sql.Tx) ([]policy.Digest, error) {
	// Refuse stray events, even when a slot was removed after startup.
	// Limit both scans independently of SQLite's stored constraints.
	var total, orphaned int
	err := tx.QueryRowContext(ctx, `SELECT count(*), count(*) FILTER (WHERE s.operation IS NULL)
		FROM (SELECT operation FROM workflow_event LIMIT ?) e
		LEFT JOIN workflow_slot s ON s.operation=e.operation`, 4*workflowSlots+1).Scan(&total, &orphaned)
	if err != nil {
		return nil, err
	}
	if total > 4*workflowSlots || orphaned != 0 {
		return nil, ErrState
	}
	rows, err := tx.QueryContext(ctx, `SELECT
		CASE WHEN typeof(operation)='blob' AND length(operation)=32 THEN operation END,
		CASE WHEN typeof(scope)='blob' AND length(scope)=32 THEN scope END
		FROM workflow_slot LIMIT ?`, workflowSlots+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []policy.Digest
	count := 0
	for rows.Next() {
		var raw, scope []byte
		if err := rows.Scan(&raw, &scope); err != nil {
			return nil, err
		}
		count++
		if count > workflowSlots || len(raw) != 32 || len(scope) != 32 ||
			policy.Digest(raw) == (policy.Digest{}) || policy.Digest(scope) == (policy.Digest{}) {
			return nil, ErrState
		}
		if bytes.Equal(scope, j.scope[:]) {
			ids = append(ids, policy.Digest(raw))
		}
	}
	return ids, rows.Err()
}
