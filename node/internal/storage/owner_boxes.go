package storage

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"math"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/storage/statedb"
)

func operationID(row statedb.OwnerEvent, i int) policy.Digest {
	return ownerDigest("operation", row.Stream, row.InboxID, row.PayloadDigest, row.Program, number(uint64(row.Revision)), number(uint64(i)))
}

func associated(row statedb.OwnerEvent, kind string, i int) policy.Digest {
	return ownerDigest("box/"+kind, row.Stream, row.InboxID, row.PayloadDigest, row.Program, row.Authority,
		number(uint64(row.Generation)), number(uint64(row.Revision)), number(uint64(row.EffectCount)), number(uint64(i)))
}

func (w *Writer) seal(row statedb.OwnerEvent, kind string, i int, plain []byte) []byte {
	ad := w.journalAD(row, kind, i)
	nonce := make([]byte, w.box.NonceSize())
	rand.Read(nonce)
	return w.box.Seal(nonce, nonce, plain, ad[:])
}

func (w *Writer) open(row statedb.OwnerEvent, kind string, i int, box []byte) ([]byte, error) {
	n := w.box.NonceSize()
	if len(box) < n+w.box.Overhead() {
		return nil, ErrWriterStale
	}
	ad := w.journalAD(row, kind, i)
	out, err := w.box.Open(nil, box[:n], box[n:], ad[:])
	if err != nil {
		return nil, ErrWriterStale
	}
	return out, nil
}

func (w *Writer) current(row statedb.OwnerEvent) bool {
	return bytes.Equal(row.Stream, w.scope.Destination[:]) && bytes.Equal(row.Program, w.scope.Resource[:]) &&
		len(row.InboxID) == 32 && len(row.PayloadDigest) == 32 && len(row.Authority) == 32 &&
		row.Revision > 0 && row.Revision < math.MaxInt64 && row.Generation > 0 && row.Generation <= int64(w.anchor.Generation) &&
		(row.Generation != int64(w.anchor.Generation) || bytes.Equal(row.Authority, w.anchor.Head[:])) &&
		row.EffectCount >= 0 && row.EffectCount <= int64(w.program.MaxCommands)
}

func (w *Writer) snapshot(ctx context.Context, db statedb.DBTX) (int64, []byte, error) {
	row, err := w.scanEvent(db.QueryRowContext(ctx, ownerRecordSQL+` ORDER BY revision DESC LIMIT 1`, w.scope.Destination[:]))
	if history := w.history.Load(); history != nil && (history.paused() || row.Revision < history.through || history.anchor != w.anchor) {
		return 0, nil, ErrWriterStale
	}
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil, nil
	}
	if err != nil {
		return 0, nil, err
	}
	state, err := w.authenticateState(row)
	if err != nil {
		return 0, nil, err
	}
	if err := w.checkOwnerPrefix(ctx, db, row.Revision); err != nil {
		clear(state)
		return 0, nil, err
	}
	return row.Revision, state, nil
}

func (w *Writer) authenticateInput(row statedb.OwnerEvent) error {
	if !w.current(row) || len(row.InputBox) > int(w.limits.InputBytes)+w.box.NonceSize()+w.box.Overhead() {
		return ErrWriterStale
	}
	input, err := w.open(row, "input", 0, row.InputBox)
	if err != nil {
		return err
	}
	digest := ownerDigest("payload", input)
	clear(input)
	if !bytes.Equal(digest[:], row.PayloadDigest) {
		return ErrWriterStale
	}
	return nil
}

func (w *Writer) authenticateState(row statedb.OwnerEvent) ([]byte, error) {
	if err := w.authenticateInput(row); err != nil {
		return nil, err
	}
	state, err := w.open(row, "state", 0, row.StateBox)
	if err != nil || len(state) > int(w.program.StateBytes) {
		return nil, ErrWriterStale
	}
	return state, nil
}

func (w *Writer) lookup(ctx context.Context, db statedb.DBTX, k eventKey) (Receipt, bool, error) {
	row, err := w.scanEvent(db.QueryRowContext(ctx, ownerRecordSQL+` AND inbox_id=?2`, w.scope.Destination[:], k.inbox[:]))
	if errors.Is(err, sql.ErrNoRows) {
		return Receipt{}, false, nil
	}
	if err != nil {
		return Receipt{}, false, err
	}
	state, err := w.authenticateState(row)
	if err != nil || !bytes.Equal(row.InboxID, k.inbox[:]) {
		return Receipt{}, false, ErrWriterStale
	}
	clear(state)
	if _, _, err := w.snapshot(ctx, db); err != nil {
		return Receipt{}, false, err
	}
	if !bytes.Equal(row.PayloadDigest, k.payload[:]) {
		return Receipt{}, false, ErrEventConflict
	}
	reply, err := w.authenticatedReply(row)
	if err != nil {
		return Receipt{}, false, err
	}
	commands, err := w.authenticatedCommands(ctx, db, row)
	if err != nil {
		return Receipt{}, false, err
	}
	out := Receipt{Revision: uint64(row.Revision), Replayed: true, Reply: reply}
	for _, cmd := range commands {
		out.Commands = append(out.Commands, policy.Digest(cmd.OperationID))
	}
	out.Event = w.eventIdentity(row, commands)
	if err := w.authorize(ctx, k); err != nil {
		return Receipt{}, false, err
	}
	return out, true, nil
}
