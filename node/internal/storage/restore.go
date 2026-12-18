package storage

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"math"
	"sync/atomic"
	"time"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/recovery"
	"bunker.local/node/internal/storage/statedb"
)

const (
	maxRestoreEvents = 4096
	MaxRestoreBytes  = 256 << 20
)

// Restore authenticates a complete chain of per-event snapshots, including
// the suffix beyond any local prefix. Validation and writes are atomic.
// Collect network objects before entering this method. No guest, network,
// authority signing or effect callback runs while the transaction is open.
func (w *Writer) Restore(ctx context.Context, head RestoreHead, links []recovery.Link, recipient *ecdh.PrivateKey) error {
	return w.RestoreFrom(ctx, head, recipient, func(context.Context, policy.Anchor, RestoreHead) ([]recovery.Link, error) {
		return links, nil
	})
}

// RestoreFrom pauses the stream before contacting any provider. A source
// failure leaves all writers on this stream paused until a verified retry.
// The source runs without a database transaction or a signing handle.
func (w *Writer) RestoreFrom(ctx context.Context, head RestoreHead, recipient *ecdh.PrivateKey, source RestoreSource) error {
	if w == nil || w.store == nil {
		return ErrWriterStale
	}
	current := w.history.Load()
	if current == restoring || !w.history.CompareAndSwap(current, restoring) {
		return ErrContended
	}
	published := false
	defer func() {
		if !published {
			w.history.Store(suspended)
		}
	}()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	if head.Stream != w.scope.Destination || head.Envelope == (policy.Digest{}) || head.Revision == 0 || source == nil ||
		head.Revision > maxRestoreEvents || len(head.Local) > maxRestoreEvents-int(head.Revision) || recipient == nil || recipient.Curve() != ecdh.X25519() {
		return ErrWriterStale
	}
	if _, err := w.evaluator.RecoveryTime(ctx, w.anchor); err != nil {
		return err
	}
	links, err := source(ctx, w.anchor, RestoreHead{Stream: head.Stream, Revision: head.Revision, Envelope: head.Envelope})
	if err != nil {
		return err
	}
	if head.Revision != uint64(len(links)) {
		return ErrWriterStale
	}
	// Each successor authenticates the preceding signed envelope. Require
	// the full inbox history even though each event includes its resulting
	// state, or an old message could be admitted twice.
	history := &recoveredHistory{pins: make([]restoredPin, len(links)), anchor: w.anchor, through: int64(len(links) + len(head.Local))}
	previous := recovery.Genesis(head.Stream)
	budget := MaxRestoreBytes
	for i, l := range links {
		if err := ctx.Err(); err != nil {
			return err
		}
		if l.Pin.Revision != uint64(i+1) || l.Pin.Previous != previous || len(l.Object.Signature) > recovery.MaxSignature ||
			len(l.Approval) > 1152 || len(l.Object.Ciphertext) > recovery.MaxCiphertext {
			return recovery.ErrCheckpoint
		}
		budget -= len(l.Object.Ciphertext) + len(l.Object.Signature) + len(l.Approval)
		if budget < 0 {
			return recovery.ErrCheckpoint
		}
		previous = sha256.Sum256(l.Object.Signature)
		history.pins[i] = restoredPin{previous, l.Pin.Event}
	}
	if previous != head.Envelope {
		return recovery.ErrCheckpoint
	}
	if current != nil && len(current.pins) > 0 && (len(history.pins) < len(current.pins) ||
		history.pins[len(current.pins)-1] != current.pins[len(current.pins)-1]) {
		return ErrWriterStale
	}
	if _, err := w.evaluator.RecoveryTime(ctx, w.anchor); err != nil {
		return err
	}
	tx, err := w.store.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var rows, latest, checkpoints int64
	if err = tx.QueryRowContext(ctx, `SELECT count(*),coalesce(max(revision),0),
  (SELECT count(*) FROM owner_checkpoint WHERE stream=?1) FROM owner_event WHERE stream=?1`, head.Stream[:]).Scan(&rows, &latest, &checkpoints); err != nil {
		return err
	}
	if latest != rows || (len(head.Local) == 0 && (rows > int64(head.Revision) || checkpoints != rows)) ||
		(len(head.Local) > 0 && (rows != history.through || checkpoints < int64(head.Revision) || checkpoints > int64(head.Revision)+1)) {
		return ErrWriterStale
	}
	// A temporary view can authenticate rebound boxes before publication.
	candidate := w.restoreView(history)
	original := w.restoreView(nil)
	start, end := int64(0), int64(math.MaxInt64)
	var lastGeneration uint64
	var lastAuthority policy.Digest
	var slots []byte
	for i, link := range links {
		if err = ctx.Err(); err != nil {
			return err
		}
		a, proposal, plain, err := recovery.OpenLink(w.anchor, link, history.pins[i].envelope, recipient)
		if err != nil {
			return err
		}
		start, end = max(start, a.NotBefore), min(end, a.Expires)
		err = func() error {
			defer clear(plain)
			if err := w.evaluator.CheckRecoveryWindow(ctx, w.anchor, start, end); err != nil {
				return err
			}
			revision := uint64(i + 1)
			record, err := decodeScopedRevision(plain, a, revision, w.program, w.limits, w.scope)
			if err != nil {
				return err
			}
			if record.Inbox == (policy.Digest{}) || record.Generation < lastGeneration ||
				record.Generation == lastGeneration && record.PolicyHead != lastAuthority {
				return ErrWriterStale
			}
			lastGeneration, lastAuthority = record.Generation, record.PolicyHead
			if w.scope.Class == policy.OwnerPrivate {
				if len(record.Input) <= 32 || record.Reply != nil || len(record.Proposals) != 0 || i >= mailboxSlots {
					return ErrWriterStale
				}
				token := record.Input[:32]
				if [32]byte(token) == ([32]byte{}) {
					return ErrWriterStale
				}
				for pos := 0; pos < len(slots); pos += 32 {
					if bytes.Equal(slots[pos:pos+32], token) {
						return ErrWriterStale
					}
				}
				slots = append(slots, token...)
				if !bytes.Equal(record.State, slots) {
					return ErrWriterStale
				}
			}
			if int64(revision) <= rows {
				// Refuse to overwrite any local fork or damaged prefix, including
				// previously restored rows which use different associated data.
				return candidate.verifyPrefix(ctx, tx, original, link, proposal, plain, record)
			}
			return candidate.importRevision(ctx, tx, link, proposal, plain, record, false)
		}()
		if err != nil {
			return err
		}
	}
	// Never truncate unbacked local events. Require their independent
	// receipt pins, current authority and complete authenticated boxes.
	for i, event := range head.Local {
		rev := int64(len(links) + i + 1)
		row, cmds, err := candidate.committedOwnerRecord(ctx, tx, rev)
		if err != nil || row.Generation != int64(w.anchor.Generation) || !bytes.Equal(row.Authority, w.anchor.Head[:]) ||
			event == (policy.Digest{}) || committedEvent(row, cmds) != event {
			return ErrWriterStale
		}
		if err := candidate.holdCommands(ctx, tx, rev); err != nil {
			return err
		}
	}
	if checkpoints > int64(head.Revision) {
		draft, err := candidate.frozenCheckpoint(ctx, statedb.New(tx), int64(head.Revision)+1)
		if err != nil || len(draft.Signature) != 0 {
			return ErrWriterStale
		}
	}
	if err = w.evaluator.CommitRecoveryWindow(ctx, w.anchor, start, end, tx); err != nil {
		return err
	}
	published = true
	w.history.Store(history)
	return nil
}

// A separately staged effect must wait for reconciliation too. A
// historical operation cannot spend a fresh attempt merely by restarting.
func (w *Writer) holdCommands(ctx context.Context, tx *sql.Tx, rev int64) error {
	stream := w.scope.Destination
	if _, err := tx.ExecContext(ctx, `UPDATE action_delivery SET phase='reconcile'
  WHERE operation IN (SELECT operation_id FROM owner_outbox WHERE stream=? AND revision=?)
  AND phase IN ('ready','uncertain')`, stream[:], rev); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE owner_outbox SET phase='reconcile' WHERE stream=? AND revision=? AND phase='pending'`, stream[:], rev)
	return err
}

func (w *Writer) restoreView(history *recoveredHistory) *Writer {
	v := &Writer{history: new(atomic.Pointer[recoveredHistory]), store: w.store, evaluator: w.evaluator, program: w.program, scope: w.scope, box: w.box, anchor: w.anchor, limits: w.limits}
	v.history.Store(history)
	return v
}

func (w *Writer) verifyPrefix(ctx context.Context, tx *sql.Tx, original *Writer, link recovery.Link, proposal, plain []byte, record LogicalRevision) error {
	rev := int64(link.Pin.Revision)
	c, err := w.frozenCheckpoint(ctx, statedb.New(tx), rev)
	if err != nil || !bytes.Equal(c.Proposal, proposal) || !bytes.Equal(c.Ciphertext, link.Object.Ciphertext) ||
		!bytes.Equal(c.Signature, link.Object.Signature) {
		return ErrWriterStale
	}
	row, cmds, err := w.committedOwnerRecord(ctx, tx, rev)
	if err == nil {
		if !w.matchesRecord(row, cmds, plain) {
			return ErrWriterStale
		}
		for _, cmd := range cmds {
			if cmd.Phase != "reconcile" {
				return ErrWriterStale
			}
		}
		return nil
	}
	row, cmds, err = original.committedOwnerRecord(ctx, tx, rev)
	if err != nil || committedEvent(row, cmds) != link.Pin.Event || !original.matchesRecord(row, cmds, plain) {
		return ErrWriterStale
	}
	return w.importRevision(ctx, tx, link, proposal, plain, record, true)
}

func (w *Writer) matchesRecord(row statedb.OwnerEvent, cmds []statedb.OwnerOutbox, plain []byte) bool {
	local, err := w.encodeRevision(row, cmds)
	defer clear(local)
	return err == nil && bytes.Equal(local, plain)
}

func (w *Writer) importRevision(ctx context.Context, tx *sql.Tx, link recovery.Link, proposal, plain []byte, r LogicalRevision, rebind bool) error {
	rev := int64(link.Pin.Revision)
	row := statedb.OwnerEvent{
		Stream: w.scope.Destination[:], Revision: rev, InboxID: r.Inbox[:], PayloadDigest: r.PayloadDigest[:],
		Program: w.scope.Resource[:], Authority: r.PolicyHead[:], Generation: int64(r.Generation), EffectCount: int64(len(r.Proposals)),
	}
	row.InputBox = w.seal(row, "input", 0, r.Input)
	row.StateBox = w.seal(row, "state", 0, r.State)
	reply := []byte{0}
	if r.Reply != nil {
		reply = append([]byte{1}, r.Reply...)
	}
	row.ReplyBox = w.seal(row, "reply", 0, reply)
	clear(reply)
	q := statedb.New(tx)
	if rebind {
		if _, err := tx.ExecContext(ctx, `UPDATE owner_event SET input_box=?,state_box=?,reply_box=? WHERE stream=? AND revision=?`,
			row.InputBox, row.StateBox, row.ReplyBox, row.Stream, rev); err != nil {
			return err
		}
	} else if err := q.SaveOwnerEvent(ctx, statedb.SaveOwnerEventParams(row)); err != nil {
		return err
	}
	for i, cmd := range r.Proposals {
		box := w.seal(row, "send", i, cmd.Body)
		var err error
		if rebind {
			_, err = tx.ExecContext(ctx, `UPDATE owner_outbox SET command_box=?,phase='reconcile' WHERE stream=? AND revision=? AND ordinal=? AND operation_id=?`,
				box, row.Stream, rev, i, cmd.Operation[:])
		} else {
			_, err = tx.ExecContext(ctx, `INSERT INTO owner_outbox (operation_id,stream,revision,ordinal,command_box,phase) VALUES (?,?,?,?,?,'reconcile')`,
				cmd.Operation[:], row.Stream, rev, i, box)
		}
		if err != nil {
			return err
		}
	}
	if len(r.Proposals) > 0 {
		if err := w.holdCommands(ctx, tx, rev); err != nil {
			return err
		}
	}
	if !rebind {
		c := statedb.OwnerCheckpoint{Stream: row.Stream, Revision: rev, Proposal: proposal, Ciphertext: link.Object.Ciphertext}
		ad := checkpointAD(c)
		nonce := make([]byte, w.box.NonceSize())
		rand.Read(nonce)
		seal := w.box.Seal(nonce, nonce, nil, ad[:])
		if err := q.FreezeCheckpoint(ctx, statedb.FreezeCheckpointParams{Stream: row.Stream, Revision: rev, Proposal: proposal, Ciphertext: c.Ciphertext, Seal: seal}); err != nil {
			return err
		}
		n, err := q.SignCheckpoint(ctx, statedb.SignCheckpointParams{Signature: link.Object.Signature, Stream: row.Stream, Revision: rev, Proposal: proposal})
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrWriterStale
		}
		sealed, err := w.frozenCheckpoint(ctx, q, rev)
		if err != nil || !bytes.Equal(sealed.Signature, link.Object.Signature) || !bytes.Equal(sealed.Proposal, proposal) ||
			!bytes.Equal(sealed.Ciphertext, link.Object.Ciphertext) {
			return ErrWriterStale
		}
	}
	saved, cmds, err := w.committedOwnerRecord(ctx, tx, rev)
	if err != nil || !w.matchesRecord(saved, cmds, plain) {
		return ErrWriterStale
	}
	for _, cmd := range cmds {
		if cmd.Phase != "reconcile" {
			return ErrWriterStale
		}
	}
	return nil
}
