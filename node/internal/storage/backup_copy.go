package storage

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"time"

	"bunker.local/node/internal/recovery"
	"bunker.local/node/internal/storage/statedb"
)

// Keep the encrypted provider area capped independently of journal size.
// Capacity is local operator input. The first stored object is immutable.
const (
	MaxBackupStorage = 32 << 20
	maxBackupCopies  = 1024
)

func (s *Store) StoreBackup(ctx context.Context, h recovery.Hold, object []byte, capacity int64, clock func() time.Time) error {
	a, id := h.Agreement(), h.ID()
	if clock == nil || capacity < 1 || capacity > MaxBackupStorage || int64(len(object)) > capacity || !a.Active(clock().Unix()) {
		return recovery.ErrPlacement
	}
	object = bytes.Clone(object)
	if _, err := a.Object(object); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	q := statedb.New(tx)
	existing, err := q.GetBackupCopy(ctx, id[:])
	if err == nil {
		if !bytes.Equal(existing.Object, object) || existing.Expires != a.Placement().Ends || !a.Active(clock().Unix()) {
			return recovery.ErrPlacement
		}
		return ctx.Err()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	size, err := q.BackupUsage(ctx)
	if err != nil {
		return err
	}
	if size.Copies >= maxBackupCopies || size.Used < 0 || size.Used > capacity-int64(len(object)) {
		return recovery.ErrPlacement
	}
	if err = q.StoreBackupCopy(ctx, statedb.StoreBackupCopyParams{Hold: id[:], Object: object, Expires: a.Placement().Ends}); err != nil {
		return err
	}
	if !a.Active(clock().Unix()) {
		return recovery.ErrPlacement
	}
	return tx.Commit()
}

// ReadBackup always reopens the committed copy through the database.
// No incoming buffer or transfer cache can support a retention receipt.
func (s *Store) ReadBackup(ctx context.Context, h recovery.Hold, clock func() time.Time) ([]byte, error) {
	a, id := h.Agreement(), h.ID()
	if clock == nil || !a.Active(clock().Unix()) {
		return nil, recovery.ErrPlacement
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	row, err := statedb.New(s.db).GetBackupCopy(ctx, id[:])
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(row.Hold, id[:]) || row.Expires != a.Placement().Ends {
		return nil, recovery.ErrPlacement
	}
	if _, err = a.Object(row.Object); err != nil {
		return nil, err
	}
	if !a.Active(clock().Unix()) {
		return nil, recovery.ErrPlacement
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return row.Object, nil
}
