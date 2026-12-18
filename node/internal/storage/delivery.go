package storage

import (
	"bytes"
	"context"
	"database/sql"
	"errors"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/storage/statedb"
)

var (
	ErrDelivery  = errors.New("invalid or conflicting delivery")
	ErrReconcile = errors.New("delivery requires reconciliation")
)

type Delivery struct {
	Operation         policy.Digest
	Voucher, Evidence []byte
	Attempts          int
	Phase             string
	ObservedMS        int64
}

// UsesStore ties an owner proposal to the one durable delivery journal
// that can also close its outbox entry.
func (w *Writer) UsesStore(s *Store) bool {
	return w != nil && s != nil && w.store == s
}

// A command is a local proposal. Its digest and binding may be checked by a
// separate authority before signing. It is never a spend or transport grant.
func (w *Writer) Command(ctx context.Context, expected policy.Anchor, id policy.Digest) (string, []byte, error) {
	if id == (policy.Digest{}) || expected != w.anchor || w.evaluator.Anchor() != w.anchor {
		return "", nil, ErrWriterStale
	}
	// Read only the bounded locator until the complete command set has
	// passed the same size, identity and authentication checks as replay.
	tx, err := w.store.db.BeginTx(ctx, nil)
	if err != nil {
		return "", nil, err
	}
	defer tx.Rollback()
	var revision, ordinal int64
	err = tx.QueryRowContext(ctx, `SELECT
 CASE WHEN typeof(revision)='integer' THEN revision ELSE 0 END,
 CASE WHEN typeof(ordinal)='integer' THEN ordinal ELSE -1 END
 FROM owner_outbox WHERE stream=? AND operation_id=?`, w.scope.Destination[:], id[:]).Scan(&revision, &ordinal)
	if err != nil {
		return "", nil, err
	}
	row, commands, err := w.committedOwnerRecord(ctx, tx, revision)
	if err != nil {
		return "", nil, err
	}
	if _, _, err := w.snapshot(ctx, tx); err != nil {
		return "", nil, err
	}
	if verified := w.history.Load(); verified != nil && (verified.paused() || revision <= verified.through) {
		return "", nil, ErrDelivery
	}
	if ordinal < 0 || ordinal >= row.EffectCount || operationID(row, int(ordinal)) != id || commands[ordinal].Phase != "pending" {
		return "", nil, ErrDelivery
	}
	body, err := w.open(row, "send", int(ordinal), commands[ordinal].CommandBox)
	if err != nil {
		return "", nil, err
	}
	if err := ctx.Err(); err != nil {
		return "", nil, err
	}
	if w.evaluator.Anchor() != expected {
		return "", nil, ErrWriterStale
	}
	return w.program.SendBinding, body, nil
}

func delivery(ctx context.Context, q *statedb.Queries, id policy.Digest) (Delivery, error) {
	row, err := q.GetDelivery(ctx, id[:])
	if errors.Is(err, sql.ErrNoRows) {
		return Delivery{}, ErrDelivery
	}
	if err != nil {
		return Delivery{}, err
	}
	if len(row.Voucher) == 0 || len(row.Voucher) > 2048 || len(row.Evidence) > 1024 || row.Attempts < 0 || row.Attempts > 3 ||
		(row.Phase == "accepted") != (len(row.Evidence) > 0) || row.ObservedMs <= 0 {
		return Delivery{}, ErrDelivery
	}
	return Delivery{id, row.Voucher, row.Evidence, int(row.Attempts), row.Phase, row.ObservedMs}, nil
}

func (s *Store) Delivery(ctx context.Context, id policy.Digest) (Delivery, error) {
	return delivery(ctx, statedb.New(s.db), id)
}

// StageDelivery pins the exact externally authorized envelope before I/O,
// including on a forwarding peer with no access to the owner's journal.
func (s *Store) StageDelivery(ctx context.Context, id policy.Digest, voucher []byte, nowMS int64) error {
	if id == (policy.Digest{}) || len(voucher) < 1 || len(voucher) > 2048 || nowMS <= 0 {
		return ErrDelivery
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	q := statedb.New(tx)
	var held bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM owner_outbox
		WHERE operation_id=? AND phase='reconcile')`, id[:]).Scan(&held); err != nil {
		return err
	}
	if held {
		return ErrReconcile
	}
	if err := q.InsertDelivery(ctx, statedb.InsertDeliveryParams{Operation: id[:], Voucher: voucher, ObservedMs: nowMS}); err != nil {
		return err
	}
	d, err := delivery(ctx, q, id)
	if err != nil {
		return err
	}
	if !bytes.Equal(d.Voucher, voucher) || d.ObservedMS > nowMS {
		return ErrDelivery
	}
	if d.Phase == "ready" && d.ObservedMS < nowMS {
		d.ObservedMS = nowMS
		if err := updateDelivery(ctx, q, d); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func updateDelivery(ctx context.Context, q *statedb.Queries, d Delivery) error {
	n, err := q.UpdateDelivery(ctx, statedb.UpdateDeliveryParams{
		Attempts: int64(d.Attempts), ObservedMs: d.ObservedMS, Phase: d.Phase, Evidence: d.Evidence,
		Operation: d.Operation[:], Voucher: d.Voucher, ClockMs: d.ObservedMS,
	})
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrDelivery
	}
	if d.Phase == "accepted" || d.Phase == "reconcile" {
		return q.MarkOutboxDelivery(ctx, statedb.MarkOutboxDeliveryParams{OperationID: d.Operation[:], Phase: d.Phase})
	}
	return nil
}

// ExpireDelivery records the observed expiry even if no transport was
// attempted. A clock rollback must not revive the staged voucher. An
// outstanding attempt might already have caused an effect at the recipient.
func (s *Store) ExpireDelivery(ctx context.Context, id policy.Digest, voucher []byte, nowMS int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	q := statedb.New(tx)
	d, err := delivery(ctx, q, id)
	if err != nil {
		return err
	}
	if !bytes.Equal(d.Voucher, voucher) || d.ObservedMS > nowMS || d.Phase == "accepted" {
		return ErrDelivery
	}
	d.ObservedMS = nowMS
	if d.Attempts > 0 {
		d.Phase = "reconcile"
	}
	if err := updateDelivery(ctx, q, d); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if d.Phase == "reconcile" {
		return ErrReconcile
	}
	return nil
}

// StartAttempt persists ambiguity before returning control to the caller.
// No implicit retry of a non-idempotent request, even after a crash between
// the commit and the first write to the recipient.
func (s *Store) StartAttempt(ctx context.Context, expected Delivery, nowMS int64, dedup bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	q := statedb.New(tx)
	d, err := delivery(ctx, q, expected.Operation)
	if err != nil {
		return err
	}
	if d.ObservedMS > nowMS || !bytes.Equal(d.Voucher, expected.Voucher) || d.Attempts != expected.Attempts ||
		d.Phase != expected.Phase || d.Phase == "accepted" {
		return ErrDelivery
	}
	if d.Phase == "reconcile" {
		return ErrReconcile
	}
	d.ObservedMS = nowMS
	if d.Attempts >= 3 || (!dedup && d.Attempts != 0) {
		d.Phase = "reconcile"
	} else {
		d.Attempts++
		d.Phase = "uncertain"
	}
	if err := updateDelivery(ctx, q, d); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if d.Phase == "reconcile" {
		return ErrReconcile
	}
	return nil
}

// AcceptDelivery stores a recipient proof already authenticated by dispatch.
// Consumers verify the proof again before reporting acceptance.
func (s *Store) AcceptDelivery(ctx context.Context, id policy.Digest, voucher, evidence []byte, nowMS int64) error {
	if len(evidence) < 1 || len(evidence) > 1024 {
		return ErrDelivery
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	q := statedb.New(tx)
	d, err := delivery(ctx, q, id)
	if err != nil {
		return err
	}
	if !bytes.Equal(d.Voucher, voucher) || d.ObservedMS > nowMS {
		return ErrDelivery
	}
	if d.Phase == "accepted" {
		if !bytes.Equal(d.Evidence, evidence) {
			return ErrDelivery
		}
		return nil
	}
	d.Evidence = evidence
	d.Phase = "accepted"
	d.ObservedMS = nowMS
	if err := updateDelivery(ctx, q, d); err != nil {
		return err
	}
	return tx.Commit()
}
