package storage

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"time"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/recovery"
	"bunker.local/node/internal/storage/statedb"
)

func (w *Writer) BeginBackup(ctx context.Context, pin recovery.Pin, approval []byte, a recovery.Agreement) (*Backup, error) {
	p := a.Placement()
	if p.Stream != w.scope.Destination || p.Owner != w.anchor.Owner || p.Network != w.anchor.Network || p.Revision != pin.Revision {
		return nil, recovery.ErrPlacement
	}
	permit, err := recovery.Verify(w.anchor, pin.Authority, approval)
	if err != nil {
		return nil, err
	}
	for _, key := range []policy.Key{p.ProviderB, p.ProviderC} {
		if key == permit.Audience || key == permit.Signer {
			return nil, recovery.ErrPlacement
		}
	}
	b := &Backup{w: w, pin: pin, agreement: a, start: max(p.Starts, permit.NotBefore), end: min(p.Ends, permit.Expires), busy: make(chan struct{}, 1)}
	if err := b.check(ctx); err != nil {
		return nil, err
	}
	_, obj, err := w.checkpoint(ctx, pin, approval, inspectBackup, policy.Digest{}, nil)
	if err != nil {
		return nil, err
	}
	b.raw, err = obj.MarshalBinary()
	if err != nil {
		return nil, err
	}
	if _, err = a.Object(b.raw); err != nil {
		return nil, err
	}
	return b, nil
}

func (b *Backup) check(ctx context.Context) error {
	return b.w.evaluator.CheckRecoveryWindow(ctx, b.w.anchor, b.start, b.end)
}

func (b *Backup) validate(ctx context.Context, q *statedb.Queries) (int64, error) {
	p := b.agreement.Placement()
	c, err := b.w.frozenCheckpoint(ctx, q, int64(p.Revision))
	if err != nil {
		return 0, err
	}
	if sha256.Sum256(c.Signature) != p.Checkpoint {
		return 0, recovery.ErrCheckpoint
	}
	latest, err := q.LatestCheckpoint(ctx, p.Stream[:])
	if err != nil {
		return 0, err
	}
	if latest != int64(p.Revision) {
		return 0, recovery.ErrCheckpoint
	}
	if err = b.check(ctx); err != nil {
		return 0, err
	}
	return b.w.evaluator.RecoveryTime(ctx, b.w.anchor)
}

// Replicate requires a fresh challenge and the exact returned object.
// No local transaction is held during the transport call.
func (b *Backup) Replicate(ctx context.Context, slot uint8, exchange BackupExchange) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if exchange == nil {
		return recovery.ErrPlacement
	}
	select {
	case b.busy <- struct{}{}:
		defer func() { <-b.busy }()
	default:
		return ErrContended
	}
	ctx, cancel := context.WithTimeout(ctx, recovery.MaxClaimAge*time.Second)
	defer cancel()
	h, err := b.agreement.Hold(slot)
	if err != nil {
		return err
	}
	start, err := b.validate(ctx, statedb.New(b.w.store.db))
	if err != nil {
		return err
	}
	var nonce policy.Digest
	rand.Read(nonce[:])
	readback, signed, err := exchange(ctx, h, bytes.Clone(b.raw), nonce, b.check)
	if err != nil {
		return err
	}
	if !bytes.Equal(b.raw, readback) || len(signed) > recovery.MaxReceipt {
		return recovery.ErrPlacement
	}
	signed = bytes.Clone(signed)
	tx, err := b.w.store.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	q := statedb.New(tx)
	observed, err := b.validate(ctx, q)
	if err != nil {
		return err
	}
	if err = h.VerifyReceipt(nonce, b.raw, signed, start, observed); err != nil {
		return err
	}
	p, d := b.agreement.Placement(), b.agreement.Digest()
	ad := b.evidenceAD(slot, nonce, observed)
	iv := make([]byte, b.w.box.NonceSize())
	rand.Read(iv)
	saved := b.w.box.Seal(iv, iv, signed, ad[:])
	if len(saved) > recovery.MaxReceipt {
		return recovery.ErrPlacement
	}
	n, err := q.RecordBackupEvidence(ctx, statedb.RecordBackupEvidenceParams{
		Stream: p.Stream[:], Revision: int64(p.Revision), Slot: int64(slot), Placement: d[:], Challenge: nonce[:], Receipt: saved, Observed: observed,
	})
	if err != nil {
		return err
	}
	if n != 1 {
		return recovery.ErrPlacement
	}
	return b.w.evaluator.CommitRecoveryWindow(ctx, b.w.anchor, b.start, b.end, tx)
}

func (b *Backup) evidenceAD(slot uint8, challenge policy.Digest, observed int64) policy.Digest {
	d := b.agreement.Digest()
	return ownerDigest("backup-evidence", d[:], []byte{slot}, challenge[:], number(uint64(observed)))
}

// Status counts distinct verified commitments to the selected object.
// It does not report current reachability or prove future availability.
func (b *Backup) Status(ctx context.Context) (RetentionStatus, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var status RetentionStatus
	tx, err := b.w.store.db.BeginTx(ctx, nil)
	if err != nil {
		return status, err
	}
	defer tx.Rollback()
	q := statedb.New(tx)
	now, err := b.validate(ctx, q)
	if err != nil {
		return status, err
	}
	p, d := b.agreement.Placement(), b.agreement.Digest()
	rows, err := q.BackupEvidenceFor(ctx, statedb.BackupEvidenceForParams{Stream: p.Stream[:], Revision: int64(p.Revision)})
	if err != nil {
		return status, err
	}
	var slots uint8
	for _, row := range rows {
		if !bytes.Equal(row.Placement, d[:]) || row.Observed > now || !b.agreement.Active(row.Observed) {
			continue
		}
		h, err := b.agreement.Hold(uint8(row.Slot))
		if err != nil || len(row.Challenge) != 32 || len(row.Receipt) < b.w.box.NonceSize()+b.w.box.Overhead() {
			continue
		}
		challenge := policy.Digest(row.Challenge)
		ad := b.evidenceAD(h.Slot(), challenge, row.Observed)
		n := b.w.box.NonceSize()
		signed, err := b.w.box.Open(nil, row.Receipt[:n], row.Receipt[n:], ad[:])
		if err != nil || h.VerifyReceipt(challenge, b.raw, signed, max(p.Starts, row.Observed-recovery.MaxClaimAge), row.Observed) != nil {
			continue
		}
		slots |= 1 << h.Slot()
	}
	if err = b.check(ctx); err != nil {
		return status, err
	}
	if slots&4 != 0 {
		status.Copies++
	}
	if slots&8 != 0 {
		status.Copies++
	}
	status.Confirmed = status.Copies == 2
	if status.Confirmed {
		status.Until = p.Ends
	}
	return status, nil
}
