//go:build darwin || linux

package storage

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"sync"
	"testing"
)

func mailboxSlot() (id [32]byte) {
	rand.Read(id[:])
	return id
}

func expectMailbox(t *testing.T, s *Store, kind MailboxKind, id [32]byte, want []byte) {
	t.Helper()
	got, err := s.ReadMailbox(t.Context(), kind, id)
	if want == nil {
		if got != nil || !errors.Is(err, ErrMailboxMissing) {
			t.Fatal("expected missing mailbox slot", kind, err)
		}
	} else if err != nil || !bytes.Equal(got, want) {
		t.Fatal("unexpected mailbox content", kind, err)
	}
}

func TestMailboxMigrationAndRestart(t *testing.T) {
	ctx, dir, id := t.Context(), privateDir(t), mailboxSlot()
	s := mustOpen(t, dir)
	if _, err := slotMigrations(t, s).DownTo(ctx, 20); err != nil {
		t.Fatal(err)
	}
	checkSlotVersion(t, slotMigrations(t, s), 20)
	boot := s.Generation()
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, dir)
	checkSlotVersion(t, slotMigrations(t, s), 24)
	if s.Generation() != boot+1 || s.Recovered() {
		t.Fatal("unexpected upgrade lifecycle")
	}
	rows := map[MailboxKind][]byte{
		MailboxOutbound:     bytes.Repeat([]byte{1}, 32768),
		MailboxRelay:        bytes.Repeat([]byte{2}, 64),
		MailboxResponse:     bytes.Repeat([]byte{3}, 4096),
		MailboxConfirmation: bytes.Repeat([]byte{4}, 64),
	}
	for kind, data := range rows {
		expectMailbox(t, s, kind, id, nil)
		if err := s.PutMailbox(ctx, kind, id, data); err != nil {
			t.Fatal(kind, err)
		}
	}
	if _, err := slotMigrations(t, s).DownTo(ctx, 20); err == nil {
		t.Fatal("downgrade discarded opaque messages")
	}
	checkSlotVersion(t, slotMigrations(t, s), 21)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, dir)
	if !s.Recovered() {
		t.Fatal("missed interrupted shutdown")
	}
	for kind, data := range rows {
		expectMailbox(t, s, kind, id, data)
		if err := s.PutMailbox(ctx, kind, id, data); err != nil {
			t.Fatal("retry after restart", err)
		}
		changed := bytes.Clone(data)
		changed[0]++
		if err := s.PutMailbox(ctx, kind, id, changed); !errors.Is(err, ErrMailboxConflict) {
			t.Fatal("changed retry", err)
		}
	}
	original, proof := rows[MailboxOutbound], rows[MailboxResponse]
	if err := s.ConfirmMailbox(ctx, id, rows[MailboxRelay], proof); !errors.Is(err, ErrMailboxConflict) {
		t.Fatal("mismatched outbound", err)
	}
	expectMailbox(t, s, MailboxOutbound, id, original)
	expectMailbox(t, s, MailboxConfirmed, id, nil)
	if err := s.ConfirmMailbox(ctx, id, original, proof); err != nil {
		t.Fatal(err)
	}
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, dir)
	if err := s.ConfirmMailbox(ctx, id, original, proof); err != nil {
		t.Fatal("confirmation replay after restart", err)
	}
	if err := s.PutMailbox(ctx, MailboxOutbound, id, original); !errors.Is(err, ErrMailboxConflict) {
		t.Fatal("reused a confirmed slot", err)
	}
	rows[MailboxOutbound], rows[MailboxConfirmed] = nil, proof
	for kind, data := range rows {
		expectMailbox(t, s, kind, id, data)
	}
}

func TestMailboxConcurrent(t *testing.T) {
	ctx, id, s := t.Context(), mailboxSlot(), mustOpen(t, privateDir(t))
	body := bytes.Repeat([]byte{1}, 4097)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if err := s.PutMailbox(ctx, MailboxOutbound, id, body); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	proofs := [][]byte{bytes.Repeat([]byte{2}, 64), bytes.Repeat([]byte{3}, 64)}
	var results [8]error
	for i := range results {
		wg.Go(func() { results[i] = s.ConfirmMailbox(ctx, id, body, proofs[i%2]) })
	}
	wg.Wait()
	got, err := s.ReadMailbox(ctx, MailboxConfirmed, id)
	if err != nil || (!bytes.Equal(got, proofs[0]) && !bytes.Equal(got, proofs[1])) {
		t.Fatal("missing winning confirmation", err)
	}
	for i, err := range results {
		if bytes.Equal(got, proofs[i%2]) {
			if err != nil {
				t.Fatal("rejected identical confirmation", err)
			}
		} else if !errors.Is(err, ErrMailboxConflict) {
			t.Fatal("accepted conflicting confirmation", err)
		}
	}
	expectMailbox(t, s, MailboxOutbound, id, nil)
}

func TestMailboxBoundsAndCancellation(t *testing.T) {
	ctx, id, s := t.Context(), mailboxSlot(), mustOpen(t, privateDir(t))
	body := bytes.Repeat([]byte{1}, 64)
	for _, invalid := range []struct {
		kind MailboxKind
		slot [32]byte
		size int
	}{
		{MailboxOutbound, [32]byte{}, 64}, {0, id, 64}, {MailboxConfirmed, id, 64},
		{MailboxOutbound, id, 63}, {MailboxRelay, id, 32769},
		{MailboxResponse, id, 4097}, {MailboxConfirmation, id, 4097},
	} {
		if err := s.PutMailbox(ctx, invalid.kind, invalid.slot, make([]byte, invalid.size)); !errors.Is(err, ErrMailboxInvalid) {
			t.Fatal("malformed record accepted", invalid, err)
		}
		if _, err := s.db.ExecContext(ctx, `INSERT INTO mailbox(kind,slot,ciphertext) VALUES(?,?,zeroblob(?))`,
			invalid.kind, invalid.slot[:], invalid.size); err == nil {
			t.Fatal("schema accepted malformed record", invalid)
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := s.PutMailbox(canceled, MailboxOutbound, id, body); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := s.ConfirmMailbox(ctx, id, body, body); !errors.Is(err, ErrMailboxMissing) {
		t.Fatal("missing original", err)
	}
	if err := s.PutMailbox(ctx, MailboxOutbound, id, body); err != nil {
		t.Fatal(err)
	}
	if err := s.ConfirmMailbox(canceled, id, body, body); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := s.ReadMailbox(canceled, MailboxOutbound, id); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	expectMailbox(t, s, MailboxOutbound, id, body)
	if _, err := s.db.ExecContext(ctx, `PRAGMA ignore_check_constraints=ON;
		UPDATE mailbox SET ciphertext=zeroblob(32769); PRAGMA ignore_check_constraints=OFF`); err != nil {
		t.Fatal(err)
	}
	if b, err := s.ReadMailbox(ctx, MailboxOutbound, id); b != nil || !errors.Is(err, ErrState) {
		t.Fatal("oversized ciphertext returned", err)
	}
}

func TestMailboxCapacity(t *testing.T) {
	ctx, id, s := t.Context(), mailboxSlot(), mustOpen(t, privateDir(t))
	body := bytes.Repeat([]byte{1}, 64)
	if _, err := s.db.ExecContext(ctx, `WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<?)
		INSERT INTO mailbox(kind,slot,ciphertext) SELECT ?,randomblob(32),zeroblob(64) FROM n`, mailboxSlots-1, MailboxRelay); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := s.PutMailbox(ctx, MailboxRelay, id, body); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.PutMailbox(ctx, MailboxRelay, mailboxSlot(), body); !errors.Is(err, ErrMailboxFull) {
		t.Fatal("quota exceeded", err)
	}
	if err := s.PutMailbox(ctx, MailboxResponse, id, body); err != nil {
		t.Fatal("no room for receipt", err)
	}
}

func TestMailboxSchemaLoss(t *testing.T) {
	ctx, dir := t.Context(), privateDir(t)
	s := mustOpen(t, dir)
	if _, err := s.db.ExecContext(ctx, "DROP TABLE mailbox"); err != nil {
		t.Fatal(err)
	}
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if bad, err := Open(ctx, dir); bad != nil || !errors.Is(err, ErrState) {
		if bad != nil {
			_ = bad.Close()
		}
		t.Fatal("missing mailbox accepted at boot", err)
	}
}
