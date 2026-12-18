package storage

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"bunker.local/node/internal/storage/statedb"
)

func checkMailbox(ctx context.Context, db *sql.DB) error {
	ddl, err := migrationTable("00021_mailbox.sql", "mailbox")
	if err != nil {
		return err
	}
	var ok bool
	if err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM main.sqlite_schema
		WHERE name='mailbox' AND type='table' AND rootpage>0 AND sql=?)`, ddl).Scan(&ok); err != nil {
		return fmt.Errorf("check mailbox schema: %w", err)
	}
	if !ok {
		return ErrState
	}
	if err := db.QueryRowContext(ctx, `SELECT NOT EXISTS
		(SELECT kind FROM mailbox GROUP BY kind HAVING count(*)>?)`, mailboxSlots).Scan(&ok); err != nil {
		return fmt.Errorf("check mailbox capacity: %w", err)
	}
	if !ok {
		return ErrState
	}
	return nil
}

// Bound materialization even if a damaged row escaped the SQLite checks.
// Only the application can authenticate ciphertext and its relationship
// to an accepted slot. A successful read alone proves neither.
func mailboxRow(ctx context.Context, db statedb.DBTX, kind MailboxKind, slot [32]byte) (MailboxKind, []byte, error) {
	if kind == MailboxConfirmed {
		kind = MailboxOutbound
	}
	var confirmed int
	var data []byte
	err := db.QueryRowContext(ctx, `SELECT confirmed, CASE WHEN typeof(ciphertext)='blob'
		AND length(ciphertext) BETWEEN 64 AND
		CASE WHEN kind IN (1,2) AND confirmed=0 THEN 32768 ELSE 4096 END
		THEN ciphertext END FROM mailbox WHERE kind=? AND slot=?`, kind, slot[:]).Scan(&confirmed, &data)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil, ErrMailboxMissing
	}
	if err != nil {
		return 0, nil, fmt.Errorf("read mailbox slot: %w", err)
	}
	if confirmed == 1 && kind == MailboxOutbound {
		kind = MailboxConfirmed
	} else if confirmed != 0 {
		return 0, nil, ErrState
	}
	if !kind.accepts(data) {
		return 0, nil, ErrState
	}
	return kind, data, ctx.Err()
}

func (s *Store) ReadMailbox(ctx context.Context, kind MailboxKind, slot [32]byte) ([]byte, error) {
	if slot == ([32]byte{}) || kind < MailboxOutbound || kind > MailboxConfirmed {
		return nil, ErrMailboxInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	got, data, err := mailboxRow(ctx, s.db, kind, slot)
	if err != nil {
		return nil, err
	}
	if got != kind {
		return nil, ErrMailboxMissing
	}
	return data, nil
}

// PutMailbox never overwrites an occupied slot. The immediate transaction
// serializes admission and insertion, including when a quota is nearly full.
func (s *Store) PutMailbox(ctx context.Context, kind MailboxKind, slot [32]byte, ciphertext []byte) error {
	if slot == ([32]byte{}) || kind == MailboxConfirmed || !kind.accepts(ciphertext) {
		return ErrMailboxInvalid
	}
	ciphertext = bytes.Clone(ciphertext)
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin mailbox admission: %w", err)
	}
	defer tx.Rollback()
	got, previous, err := mailboxRow(ctx, tx, kind, slot)
	if err == nil {
		if got != kind || !bytes.Equal(previous, ciphertext) {
			return ErrMailboxConflict
		}
		return ctx.Err()
	}
	if !errors.Is(err, ErrMailboxMissing) {
		return err
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO mailbox(kind,slot,ciphertext)
		SELECT ?,?,? WHERE (SELECT count(*) FROM mailbox WHERE kind=?)<?`,
		kind, slot[:], ciphertext, kind, mailboxSlots)
	if err != nil {
		return fmt.Errorf("insert mailbox slot: %w", err)
	}
	n, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("count mailbox insertions: %w", err)
	}
	if n != 1 {
		return ErrMailboxFull
	}
	return tx.Commit()
}

// ConfirmMailbox requires prior verification of the encrypted owner receipt
// against the exact retained message by the sender. Receipt authentication
// stays outside SQLite. The only possible transition is outbound to confirmed.
func (s *Store) ConfirmMailbox(ctx context.Context, slot [32]byte, expected, confirmation []byte) error {
	if slot == ([32]byte{}) || !MailboxOutbound.accepts(expected) || !MailboxConfirmed.accepts(confirmation) {
		return ErrMailboxInvalid
	}
	expected, confirmation = bytes.Clone(expected), bytes.Clone(confirmation)
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin mailbox confirmation: %w", err)
	}
	defer tx.Rollback()
	kind, data, err := mailboxRow(ctx, tx, MailboxOutbound, slot)
	if err != nil {
		return err
	}
	if kind == MailboxConfirmed {
		if !bytes.Equal(data, confirmation) {
			return ErrMailboxConflict
		}
		return ctx.Err()
	}
	if !bytes.Equal(data, expected) {
		return ErrMailboxConflict
	}
	result, err := tx.ExecContext(ctx, `UPDATE mailbox SET confirmed=1, ciphertext=?
		WHERE kind=? AND slot=? AND confirmed=0 AND ciphertext=?`, confirmation, MailboxOutbound, slot[:], expected)
	if err != nil {
		return fmt.Errorf("confirm mailbox slot: %w", err)
	}
	n, err := result.RowsAffected()
	if err != nil || n != 1 {
		return ErrState
	}
	return tx.Commit()
}
