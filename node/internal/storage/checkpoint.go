package storage

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"math"
	"time"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/recovery"
	"bunker.local/node/internal/storage/statedb"
)

// BackupStatus reports only authenticated local work. No local stage
// establishes remote retention.
func (w *Writer) BackupStatus(ctx context.Context, p recovery.Pin, approval []byte) (BackupProgress, error) {
	draft, obj, err := w.checkpoint(ctx, p, approval, inspectBackup, policy.Digest{}, nil)
	if err != nil {
		return BackupProgress{}, err
	}
	status := BackupProgress{Revision: p.Revision, Draft: draft, WaitingFor: BackupEncryption}
	if draft != (policy.Digest{}) {
		status.WaitingFor = BackupSignature
	}
	if len(obj.Signature) > 0 {
		status.WaitingFor = BackupRetention
		status.Signed = sha256.Sum256(obj.Signature)
	}
	return status, nil
}

// FreezeCheckpoint stages exactly one ciphertext. The returned digest must
// be pinned outside the database before the writer may sign the proposal.
func (w *Writer) FreezeCheckpoint(ctx context.Context, p recovery.Pin, approval []byte) (policy.Digest, error) {
	draft, _, err := w.checkpoint(ctx, p, approval, freezeBackup, policy.Digest{}, nil)
	return draft, err
}

// SignCheckpoint has no raw-signing path. Only an authenticated frozen
// proposal may be signed. An exact retry returns the saved envelope.
func (w *Writer) SignCheckpoint(ctx context.Context, p recovery.Pin, approval []byte, draft policy.Digest, key ed25519.PrivateKey) (recovery.Object, error) {
	if draft == (policy.Digest{}) || len(key) != ed25519.PrivateKeySize {
		return recovery.Object{}, policy.ErrDenied
	}
	_, obj, err := w.checkpoint(ctx, p, approval, signBackup, draft, key)
	return obj, err
}

func (w *Writer) checkpoint(ctx context.Context, p recovery.Pin, approval []byte, op backupOperation, expected policy.Digest, key ed25519.PrivateKey) (policy.Digest, recovery.Object, error) {
	zero, empty := policy.Digest{}, recovery.Object{}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return zero, empty, err
	}
	if w.history.Load().paused() {
		return zero, empty, ErrWriterStale
	}
	a, err := recovery.Verify(w.anchor, p.Authority, approval)
	if err != nil || a.Stream != w.scope.Destination || a.Program != w.scope.Resource ||
		a.Release != w.program.Release || a.Schema != w.program.Schema || a.Agent != w.program.Agent ||
		p.Revision == 0 || p.Revision >= math.MaxInt64 || p.Event == zero ||
		(key != nil && !bytes.Equal(key.Public().(ed25519.PublicKey), a.Signer[:])) {
		return zero, empty, policy.ErrDenied
	}
	if err := w.evaluator.CheckRecoveryWindow(ctx, w.anchor, a.NotBefore, a.Expires); err != nil {
		return zero, empty, err
	}
	tx, err := w.store.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, empty, err
	}
	defer tx.Rollback()
	q := statedb.New(tx)
	row, commands, err := w.committedOwnerRecord(ctx, tx, int64(p.Revision))
	if err != nil {
		return zero, empty, err
	}
	sameGeneration := row.Generation == int64(a.Generation) && bytes.Equal(row.Authority, a.Head[:])
	historical := row.Generation < int64(a.Generation) && a.HistoricalEvent != nil && *a.HistoricalEvent == p.Event
	if w.eventIdentity(row, commands) != p.Event || !(sameGeneration && a.HistoricalEvent == nil || historical) {
		return zero, empty, ErrWriterStale
	}
	latest, err := w.checkpointPredecessor(ctx, tx, p)
	if err != nil {
		return zero, empty, err
	}
	var obj statedb.OwnerCheckpoint
	if latest == row.Revision {
		obj, err = w.frozenCheckpoint(ctx, q, row.Revision)
	} else if op == inspectBackup {
		if err := w.evaluator.CheckRecoveryWindow(ctx, w.anchor, a.NotBefore, a.Expires); err != nil {
			return zero, empty, err
		}
		return zero, empty, nil
	} else if op == freezeBackup {
		obj, err = w.freezeRevision(ctx, q, a, p, row, commands)
	} else {
		return zero, empty, recovery.ErrCheckpoint
	}
	if err != nil {
		return zero, empty, err
	}
	if err := a.CheckDraft(p, obj.Proposal, obj.Ciphertext); err != nil {
		return zero, empty, err
	}
	draft := sha256.Sum256(obj.Proposal)
	if key != nil && draft != expected {
		return zero, empty, recovery.ErrCheckpoint
	}
	if len(obj.Signature) > 0 && records.Verify(obj.Signature, a.Signer[:], obj.Proposal) != nil {
		return zero, empty, recovery.ErrCheckpoint
	}

	if key != nil && obj.Signature == nil {
		if err := w.evaluator.CheckRecoveryWindow(ctx, w.anchor, a.NotBefore, a.Expires); err != nil {
			return zero, empty, err
		}
		obj.Signature, err = records.Seal(key, obj.Proposal)
		if err != nil {
			return zero, empty, err
		}
		n, err := q.SignCheckpoint(ctx, statedb.SignCheckpointParams{
			Signature: obj.Signature, Stream: row.Stream, Revision: row.Revision, Proposal: obj.Proposal,
		})
		if err != nil {
			return zero, empty, err
		}
		if n != 1 {
			return zero, empty, recovery.ErrCheckpoint
		}
		stored, err := w.frozenCheckpoint(ctx, q, row.Revision)
		if err != nil || !bytes.Equal(stored.Signature, obj.Signature) || !bytes.Equal(stored.Proposal, obj.Proposal) {
			return zero, empty, recovery.ErrCheckpoint
		}
	}
	if err := w.evaluator.CommitRecoveryWindow(ctx, w.anchor, a.NotBefore, a.Expires, tx); err != nil {
		return zero, empty, err
	}
	if op == freezeBackup {
		return draft, empty, nil
	}
	return draft, recovery.Object{Signature: obj.Signature, Ciphertext: obj.Ciphertext}, nil
}

func (w *Writer) checkpointPredecessor(ctx context.Context, tx *sql.Tx, p recovery.Pin) (int64, error) {
	q := statedb.New(tx)
	stream := w.scope.Destination
	latest, err := q.LatestCheckpoint(ctx, stream[:])
	if errors.Is(err, sql.ErrNoRows) {
		latest = 0
	} else if err != nil {
		return 0, err
	}
	rev := int64(p.Revision)
	if latest != rev && latest != rev-1 {
		return 0, recovery.ErrCheckpoint
	}
	if rev == 1 {
		if p.Previous != recovery.Genesis(stream) {
			return 0, recovery.ErrCheckpoint
		}
	} else {
		previous, err := w.frozenCheckpoint(ctx, q, rev-1)
		if err != nil {
			return 0, err
		}
		prior, commands, err := w.committedOwnerRecord(ctx, tx, rev-1)
		if err != nil {
			return 0, err
		}
		obj := recovery.Object{Signature: previous.Signature, Ciphertext: previous.Ciphertext}
		if err := recovery.CheckPredecessor(stream, p.Revision-1, w.eventIdentity(prior, commands), p.Previous, previous.Proposal, obj); err != nil {
			return 0, err
		}
	}
	return latest, nil
}

func checkpointAD(row statedb.OwnerCheckpoint) policy.Digest {
	digest := sha256.Sum256(row.Ciphertext)
	return ownerDigest("checkpoint", row.Stream, number(uint64(row.Revision)), row.Proposal, digest[:])
}

func (w *Writer) frozenCheckpoint(ctx context.Context, q *statedb.Queries, rev int64) (statedb.OwnerCheckpoint, error) {
	c, err := q.CheckpointByRevision(ctx, statedb.CheckpointByRevisionParams{Stream: w.scope.Destination[:], Revision: rev})
	if errors.Is(err, sql.ErrNoRows) {
		return statedb.OwnerCheckpoint{}, recovery.ErrCheckpoint
	}
	if err != nil {
		return statedb.OwnerCheckpoint{}, err
	}
	ad := checkpointAD(c)
	n := w.box.NonceSize()
	if len(c.Seal) != n+w.box.Overhead() || c.Revision != rev || !bytes.Equal(c.Stream, w.scope.Destination[:]) {
		return statedb.OwnerCheckpoint{}, recovery.ErrCheckpoint
	}
	if _, err := w.box.Open(nil, c.Seal[:n], c.Seal[n:], ad[:]); err != nil {
		return statedb.OwnerCheckpoint{}, recovery.ErrCheckpoint
	}
	return c, nil
}

func (w *Writer) freezeRevision(ctx context.Context, q *statedb.Queries, a recovery.Authority, p recovery.Pin, row statedb.OwnerEvent, commands []statedb.OwnerOutbox) (statedb.OwnerCheckpoint, error) {
	plain, err := w.encodeRevision(row, commands)
	if err != nil {
		return statedb.OwnerCheckpoint{}, err
	}
	defer clear(plain)
	if _, err := decodeScopedRevision(plain, a, p.Revision, w.program, w.limits, w.scope); err != nil {
		return statedb.OwnerCheckpoint{}, err
	}
	proposal, data, err := a.Encrypt(p, plain)
	if err != nil {
		return statedb.OwnerCheckpoint{}, err
	}
	c := statedb.OwnerCheckpoint{Stream: row.Stream, Revision: row.Revision, Proposal: proposal, Ciphertext: data}
	ad := checkpointAD(c)
	nonce := make([]byte, w.box.NonceSize())
	rand.Read(nonce)
	seal := w.box.Seal(nonce, nonce, nil, ad[:])
	if err := q.FreezeCheckpoint(ctx, statedb.FreezeCheckpointParams{
		Stream: c.Stream, Revision: c.Revision, Proposal: proposal, Ciphertext: data, Seal: seal,
	}); err != nil {
		return statedb.OwnerCheckpoint{}, err
	}
	saved, err := w.frozenCheckpoint(ctx, q, c.Revision)
	if err != nil {
		return statedb.OwnerCheckpoint{}, err
	}
	if saved.Signature != nil || !bytes.Equal(saved.Proposal, c.Proposal) || !bytes.Equal(saved.Ciphertext, c.Ciphertext) {
		return statedb.OwnerCheckpoint{}, recovery.ErrCheckpoint
	}
	return saved, nil
}
