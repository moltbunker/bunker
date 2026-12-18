package storage

import (
	"bytes"
	"context"
	"database/sql"
	"errors"

	"bunker.local/node/internal/storage/statedb"
)

// The generated SELECT * queries materialize all blobs before Scan. Keep
// their sizes bounded even when a damaged database violates its CHECKs.
// A malformed row must remain visible as an error, never as an inbox miss.
// All boxes have a 24-byte XChaCha nonce and a 16-byte authentication tag.
const ownerIdentitySQL = `SELECT
 CASE WHEN typeof(revision)='integer' THEN revision ELSE 0 END,
 CASE WHEN typeof(inbox_id)='blob' AND length(inbox_id)=32 THEN inbox_id END,
 CASE WHEN typeof(payload_digest)='blob' AND length(payload_digest)=32 THEN payload_digest END,
 CASE WHEN typeof(program)='blob' AND length(program)=32 THEN program END,
 CASE WHEN typeof(authority)='blob' AND length(authority)=32 THEN authority END,
 CASE WHEN typeof(generation)='integer' THEN generation ELSE 0 END,
 CASE WHEN typeof(effect_count)='integer' THEN effect_count ELSE -1 END,
 CASE WHEN typeof(input_box)='blob' AND length(input_box) BETWEEN 40 AND 262184
        AND typeof(state_box)='blob' AND length(state_box) BETWEEN 40 AND 1048616
        AND typeof(reply_box)='blob' AND length(reply_box) BETWEEN 41 AND 1048617
      THEN input_box END`

const ownerRecordSQL = ownerIdentitySQL + `,
 CASE WHEN typeof(state_box)='blob' AND length(state_box) BETWEEN 40 AND 1048616 THEN state_box END,
 CASE WHEN typeof(reply_box)='blob' AND length(reply_box) BETWEEN 41 AND 1048617 THEN reply_box END
 FROM owner_event WHERE stream=?1`

func (w *Writer) identityFields(row *statedb.OwnerEvent) []any {
	// All queries bind the exact stream as a BLOB in their WHERE clause.
	row.Stream = bytes.Clone(w.scope.Destination[:])
	return []any{&row.Revision, &row.InboxID, &row.PayloadDigest, &row.Program,
		&row.Authority, &row.Generation, &row.EffectCount, &row.InputBox}
}

func (w *Writer) scanEvent(src *sql.Row) (statedb.OwnerEvent, error) {
	var row statedb.OwnerEvent
	fields := append(w.identityFields(&row), &row.StateBox, &row.ReplyBox)
	if err := src.Scan(fields...); err != nil {
		return statedb.OwnerEvent{}, err
	}
	return row, nil
}

// An index miss is insufficient evidence that a message is new. Authenticate
// each earlier inbox using its input box, which binds the full row identity
// and is bounded to 256 KiB. Stream one row at a time, excluding both the
// already authenticated head and later speculative appends. This detects
// interior damage, not replacement of a whole history by a valid old one.
func (w *Writer) checkOwnerPrefix(ctx context.Context, db statedb.DBTX, head int64) error {
	rows, err := db.QueryContext(ctx, ownerIdentitySQL+`
 FROM owner_event WHERE stream=?1 AND revision<?2 ORDER BY revision`, w.scope.Destination[:], head)
	if err != nil {
		return err
	}
	defer rows.Close()
	next := int64(1)
	for rows.Next() {
		if err := ctx.Err(); err != nil {
			return err
		}
		var row statedb.OwnerEvent
		if err := rows.Scan(w.identityFields(&row)...); err != nil {
			return err
		}
		if row.Revision != next || next >= head {
			return ErrWriterStale
		}
		if err := w.authenticateInput(row); err != nil {
			return err
		}
		next++
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if next != head {
		return ErrWriterStale
	}
	return ctx.Err()
}

// Check the complete operation count, each envelope and the 1 MiB aggregate
// plaintext budget in the same SQL statement that projects the bodies. The
// extra row detects overflow. Invalid sets yield NULL rather than a partial
// set, including when a supposedly empty outbox contains an extra command.
const boundedCommandsSQL = `SELECT
 CASE WHEN typeof(ordinal)='integer' THEN ordinal ELSE -1 END,
 CASE WHEN typeof(operation_id)='blob' AND length(operation_id)=32 THEN operation_id END,
 CASE phase WHEN 'pending' THEN 'pending' WHEN 'accepted' THEN 'accepted'
            WHEN 'reconcile' THEN 'reconcile' ELSE '' END,
 CASE WHEN (SELECT count(*)=?3 AND sum(body_bytes)<=1048576 FROM
   (SELECT CASE WHEN typeof(command_box)='blob' AND length(command_box) BETWEEN 40 AND 1048616
                THEN length(command_box)-40 ELSE 1048577 END AS body_bytes
    FROM owner_outbox WHERE stream=?1 AND revision=?2 LIMIT 65))
 THEN command_box END
 FROM owner_outbox WHERE stream=?1 AND revision=?2 ORDER BY ordinal LIMIT 65`

func (w *Writer) authenticatedCommands(ctx context.Context, db statedb.DBTX, row statedb.OwnerEvent) ([]statedb.OwnerOutbox, error) {
	if !w.current(row) {
		return nil, ErrWriterStale
	}
	rows, err := db.QueryContext(ctx, boundedCommandsSQL, row.Stream, row.Revision, row.EffectCount)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	commands := make([]statedb.OwnerOutbox, 0, row.EffectCount)
	for rows.Next() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		i := len(commands)
		cmd := statedb.OwnerOutbox{Stream: row.Stream, Revision: row.Revision}
		if err := rows.Scan(&cmd.Ordinal, &cmd.OperationID, &cmd.Phase, &cmd.CommandBox); err != nil {
			return nil, err
		}
		id := operationID(row, i)
		if int64(i) >= row.EffectCount || cmd.Ordinal != int64(i) || cmd.Phase == "" ||
			!bytes.Equal(cmd.OperationID, id[:]) {
			return nil, ErrWriterStale
		}
		body, err := w.open(row, "send", i, cmd.CommandBox)
		if err != nil {
			return nil, err
		}
		clear(body)
		commands = append(commands, cmd)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if int64(len(commands)) != row.EffectCount {
		return nil, ErrWriterStale
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return commands, nil
}

func (w *Writer) authenticatedReply(row statedb.OwnerEvent) ([]byte, error) {
	reply, err := w.open(row, "reply", 0, row.ReplyBox)
	if err != nil || len(reply) == 0 || reply[0] > 1 || len(reply)-1 > int(w.limits.ReplyBytes) || reply[0] == 0 && len(reply) != 1 {
		return nil, ErrWriterStale
	}
	if reply[0] == 0 {
		return nil, nil
	}
	return reply[1:], nil
}

// Call under the checkpoint transaction. This authenticates one committed
// event, not its freshness, its predecessor or mutable delivery status.
func (w *Writer) committedOwnerRecord(ctx context.Context, db statedb.DBTX, revision int64) (statedb.OwnerEvent, []statedb.OwnerOutbox, error) {
	row, err := w.scanEvent(db.QueryRowContext(ctx, ownerRecordSQL+` AND revision=?2`, w.scope.Destination[:], revision))
	if errors.Is(err, sql.ErrNoRows) || err == nil && row.Revision != revision {
		return statedb.OwnerEvent{}, nil, ErrWriterStale
	}
	if err != nil {
		return statedb.OwnerEvent{}, nil, err
	}
	state, err := w.authenticateState(row)
	if err != nil {
		return statedb.OwnerEvent{}, nil, err
	}
	clear(state)
	reply, err := w.authenticatedReply(row)
	if err != nil {
		return statedb.OwnerEvent{}, nil, err
	}
	clear(reply)
	commands, err := w.authenticatedCommands(ctx, db, row)
	if err != nil {
		return statedb.OwnerEvent{}, nil, err
	}
	return row, commands, nil
}
