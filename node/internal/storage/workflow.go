package storage

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/storage/statedb"
)

func checkWorkflows(ctx context.Context, db *sql.DB) error {
	for _, name := range []string{"workflow_slot", "workflow_event"} {
		ddl, err := migrationTable("00022_workflow.sql", name)
		if err != nil {
			return err
		}
		var ok bool
		if err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM main.sqlite_schema
			WHERE name=? AND type='table' AND rootpage>0 AND sql=?)`, name, ddl).Scan(&ok); err != nil {
			return fmt.Errorf("check workflow schema: %w", err)
		}
		if !ok {
			return ErrState
		}
	}
	var ok bool
	err := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM workflow_slot)<=?
		AND NOT EXISTS (SELECT 1 FROM pragma_foreign_key_check('workflow_event'))
		AND NOT EXISTS (SELECT 1 FROM workflow_slot s WHERE NOT EXISTS
			(SELECT 1 FROM workflow_event e WHERE e.operation=s.operation))`, workflowSlots).Scan(&ok)
	if err != nil {
		return fmt.Errorf("check workflow journal: %w", err)
	}
	if !ok {
		return ErrState
	}
	return nil
}

// apply is the one state machine used for replay and new writes. Approval
// and receipt signatures are checked by the policy-controlled caller.
func (e *WorkflowEntry) apply(phase string, d workflowData) bool {
	if len(d.Request) > 32768 || len(d.Approval) > 4096 || len(d.Reply) > 32768 ||
		(e.Phase == "") != (len(d.Request) != 0) || (phase == "completed") != (len(d.Reply) != 0) {
		return false
	}
	if phase == "cancelled" {
		if (e.Phase != "pending_approval" && e.Phase != "queued") || len(d.Approval) != 0 {
			return false
		}
		e.Phase = phase
		return true
	}
	switch e.Phase {
	case "":
		if phase != "queued" && (phase != "pending_approval" || len(d.Approval) != 0) {
			return false
		}
		e.Request, e.Approval = d.Request, d.Approval
	case "pending_approval":
		if phase != "queued" || len(d.Approval) == 0 {
			return false
		}
		e.Approval = d.Approval
	case "queued":
		if phase != "uncertain" || len(d.Approval) != 0 {
			return false
		}
	case "uncertain":
		if phase != "completed" || len(d.Approval) != 0 {
			return false
		}
		e.Reply = d.Reply
	default:
		return false
	}
	e.Phase = phase
	return true
}

func (j *WorkflowJournal) seal(ad policy.Digest, data []byte) []byte {
	nonce := make([]byte, j.box.NonceSize())
	rand.Read(nonce)
	return j.box.Seal(nonce, nonce, data, ad[:])
}

func (j *WorkflowJournal) open(ad policy.Digest, ciphertext []byte) ([]byte, error) {
	n := j.box.NonceSize()
	if len(ciphertext) < n+j.box.Overhead() {
		return nil, ErrState
	}
	raw, err := j.box.Open(nil, ciphertext[:n], ciphertext[n:], ad[:])
	if err != nil {
		return nil, ErrState
	}
	return raw, nil
}

func (j *WorkflowJournal) associated(id policy.Digest, phase string, previous policy.Digest) policy.Digest {
	return ownerDigest("workflow", j.scope[:], id[:], []byte(phase), previous[:])
}

// One SQLite snapshot covers the slot and the bounded chain of up to four
// events. Check for orphans in both directions. A separate authenticated
// head detects a truncated chain. Rolling back or deleting an entire slot
// and its matching history requires independent evidence to detect.
func (j *WorkflowJournal) load(ctx context.Context, q statedb.DBTX, id policy.Digest) (workflowHistory, error) {
	rows, err := q.QueryContext(ctx, `SELECT
		CASE WHEN typeof(s.scope)='blob' AND length(s.scope)=32 THEN s.scope END,
		CASE WHEN typeof(s.head)='blob' AND length(s.head)=40 THEN s.head END,
		CASE WHEN typeof(e.phase)='integer' THEN e.phase ELSE 0 END,
		CASE WHEN typeof(e.ciphertext)='blob' AND length(e.ciphertext) BETWEEN 40 AND 36920 THEN e.ciphertext END
		FROM (SELECT ? AS operation) target
		LEFT JOIN workflow_slot s ON s.operation=target.operation
		LEFT JOIN workflow_event e ON e.operation=target.operation
		WHERE s.operation IS NOT NULL OR e.operation IS NOT NULL ORDER BY e.phase LIMIT 5`, id[:])
	if err != nil {
		return workflowHistory{}, fmt.Errorf("read workflow journal: %w", err)
	}
	defer rows.Close()
	var h workflowHistory
	for rows.Next() {
		var scope, ciphertext []byte
		var step int
		if err := rows.Scan(&scope, &h.head, &step, &ciphertext); err != nil {
			return workflowHistory{}, fmt.Errorf("read workflow event: %w", err)
		}
		if len(scope) != 32 || step <= 0 || step >= len(workflowPhases) {
			return workflowHistory{}, ErrState
		}
		if !bytes.Equal(scope, j.scope[:]) {
			return workflowHistory{}, ErrWorkflowConflict
		}
		phase := workflowPhases[step]
		// The predecessor determines which terminal event is legal. The
		// sealed phase and chain digest authenticate that choice.
		if phase == "completed" && h.entry.Phase != "uncertain" {
			phase = "cancelled"
		}
		raw, err := j.open(j.associated(id, phase, h.tail), ciphertext)
		if err != nil {
			return workflowHistory{}, err
		}
		delta, err := records.DecodeUnsigned[workflowData](raw)
		clear(raw)
		if err != nil || !h.entry.apply(phase, delta) {
			return workflowHistory{}, ErrState
		}
		h.tail = sha256.Sum256(ciphertext)
	}
	if err := rows.Err(); err != nil {
		return workflowHistory{}, fmt.Errorf("read workflow history: %w", err)
	}
	if h.entry.Phase == "" {
		return workflowHistory{}, ErrWorkflowMissing
	}
	if _, err := j.open(j.associated(id, "head", h.tail), h.head); err != nil {
		return workflowHistory{}, err
	}
	return h, nil
}

func (j *WorkflowJournal) Get(ctx context.Context, id policy.Digest) (WorkflowEntry, error) {
	if j == nil || j.store == nil || id == (policy.Digest{}) {
		return WorkflowEntry{}, ErrState
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	h, err := j.load(ctx, j.store.db, id)
	return h.entry, err
}

// Change atomically appends exactly one event. Only the successful claimant
// of queued -> uncertain may start delivery. Never retry I/O on conflict.
// The trusted commit callback must recheck authority and commit the supplied
// transaction. It may not perform I/O to recipients or re-enter the store.
func (j *WorkflowJournal) Change(ctx context.Context, id policy.Digest, from string, next WorkflowEntry, commit func(*sql.Tx) error) error {
	if j == nil || j.store == nil || id == (policy.Digest{}) || commit == nil {
		return ErrState
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	tx, err := j.store.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin workflow transition: %w", err)
	}
	defer tx.Rollback()
	h, err := j.load(ctx, tx, id)
	if err != nil && !(from == "" && errors.Is(err, ErrWorkflowMissing)) {
		return err
	}
	if h.entry.Phase != from || (from != "" && !bytes.Equal(h.entry.Request, next.Request)) ||
		(from != "" && from != "pending_approval" && !bytes.Equal(h.entry.Approval, next.Approval)) {
		return ErrWorkflowConflict
	}
	delta := workflowData{Reply: next.Reply}
	if from == "" {
		delta.Request = next.Request
	}
	if from == "" || from == "pending_approval" {
		delta.Approval = next.Approval
	}
	if !h.entry.apply(next.Phase, delta) {
		return ErrWorkflowConflict
	}
	raw, err := records.Canonical(delta)
	if err != nil {
		return ErrState
	}
	ciphertext := j.seal(j.associated(id, next.Phase, h.tail), raw)
	clear(raw)
	head := j.seal(j.associated(id, "head", sha256.Sum256(ciphertext)), nil)
	var result sql.Result
	if from == "" {
		result, err = tx.ExecContext(ctx, `INSERT INTO workflow_slot(operation, scope, head)
			SELECT ?,?,? WHERE (SELECT count(*) FROM workflow_slot)<?`, id[:], j.scope[:], head, workflowSlots)
	} else {
		result, err = tx.ExecContext(ctx, `UPDATE workflow_slot SET head=? WHERE operation=? AND scope=? AND head=?`,
			head, id[:], j.scope[:], h.head)
	}
	if err != nil {
		return fmt.Errorf("record workflow head: %w", err)
	}
	n, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("count workflow changes: %w", err)
	}
	if n == 0 && from == "" {
		return ErrWorkflowFull
	}
	if n != 1 {
		return ErrWorkflowConflict
	}
	step := slices.Index(workflowPhases[:], next.Phase)
	if next.Phase == "cancelled" {
		step = slices.Index(workflowPhases[:], "completed")
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO workflow_event(operation,phase,ciphertext) VALUES(?,?,?)`,
		id[:], step, ciphertext); err != nil {
		return fmt.Errorf("record workflow event: %w", err)
	}
	if err := commit(tx); err != nil {
		return err
	}
	// A no-op or rolled-back callback must never grant dispatch authority.
	if !errors.Is(tx.Rollback(), sql.ErrTxDone) {
		return ErrState
	}
	var committed bool
	err = j.store.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM workflow_event
		WHERE operation=? AND phase=? AND ciphertext=?)`, id[:], step, ciphertext).Scan(&committed)
	if err != nil {
		return fmt.Errorf("confirm workflow event: %w", err)
	}
	if !committed {
		return ErrState
	}
	return nil
}
