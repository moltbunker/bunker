//go:build darwin || linux

package storage

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"

	"bunker.local/node/internal/policy"
)

func workflowJournal(t *testing.T, s *Store, scope policy.Digest, key [32]byte) *WorkflowJournal {
	t.Helper()
	j, err := s.Workflows(scope, key)
	if err != nil {
		t.Fatal(err)
	}
	return j
}

func workflowOperation() (out policy.Digest) {
	rand.Read(out[:])
	return out
}

func TestWorkflowJournalRestart(t *testing.T) {
	ctx, dir := t.Context(), privateDir(t)
	id, scope, key := workflowOperation(), workflowOperation(), workflowOperation()
	s := mustOpen(t, dir)
	m := slotMigrations(t, s)
	if _, err := m.DownTo(ctx, 21); err != nil {
		t.Fatal(err)
	}
	checkSlotVersion(t, m, 21)
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, dir)
	checkSlotVersion(t, slotMigrations(t, s), 24)
	j := workflowJournal(t, s, scope, key)
	if _, err := j.Get(ctx, id); !errors.Is(err, ErrWorkflowMissing) {
		t.Fatal("expected unused ID", err)
	}
	request := bytes.Repeat([]byte("private-request-"), 2048)
	approval := bytes.Repeat([]byte("private-approval"), 256)
	reply := bytes.Repeat([]byte("private-reply---"), 2048)
	entry := WorkflowEntry{Phase: "pending_approval", Request: request}
	if err := j.Change(ctx, id, "", entry, (*sql.Tx).Commit); err != nil {
		t.Fatal(err)
	}
	persisted, err := j.Get(ctx, id)
	if err != nil || !reflect.DeepEqual(entry, persisted) {
		t.Fatal("pending request changed", err)
	}
	entry.Phase, entry.Approval = "queued", approval
	if err := j.Change(ctx, id, "pending_approval", entry, (*sql.Tx).Commit); err != nil {
		t.Fatal(err)
	}
	if _, err := slotMigrations(t, s).DownTo(ctx, 21); err == nil {
		t.Fatal("downgrade discarded pending request")
	}
	checkSlotVersion(t, slotMigrations(t, s), 22)
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, dir)
	j = workflowJournal(t, s, scope, key)
	if got, err := j.Get(ctx, id); err != nil || !reflect.DeepEqual(got, entry) {
		t.Fatal("queued request did not survive restart", err)
	}
	entry.Phase = "uncertain"
	if err := j.Change(ctx, id, "queued", entry, (*sql.Tx).Commit); err != nil {
		t.Fatal(err)
	}
	// Lose the response after claiming a send. Restart with a dirty marker.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, dir)
	j = workflowJournal(t, s, scope, key)
	if got, err := j.Get(ctx, id); !s.Recovered() || err != nil || !reflect.DeepEqual(got, entry) {
		t.Fatal("restart lost uncertain send", err)
	}
	if err := j.Change(ctx, id, "queued", entry, (*sql.Tx).Commit); !errors.Is(err, ErrWorkflowConflict) {
		t.Fatal("reclaimed after restart", err)
	}
	entry.Phase, entry.Reply = "completed", reply
	if err := j.Change(ctx, id, "uncertain", entry, (*sql.Tx).Commit); err != nil {
		t.Fatal(err)
	}
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, dir)
	j = workflowJournal(t, s, scope, key)
	got, err := j.Get(ctx, id)
	if err != nil || !reflect.DeepEqual(got, entry) {
		t.Fatal("completion did not survive restart", err)
	}
	if err := j.Change(ctx, id, "uncertain", entry, (*sql.Tx).Commit); !errors.Is(err, ErrWorkflowConflict) {
		t.Fatal("duplicate completion accepted", err)
	}
	if fmt.Sprintf("%+v %#v", got, j) != "[private workflow entry] [private workflow journal]" {
		t.Fatal("debug formatting did not redact private data")
	}
	// Look for plaintext in both committed pages and the live WAL.
	for _, suffix := range []string{"", "-wal"} {
		raw, err := os.ReadFile(filepath.Join(dir, stateFile+suffix))
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range [][]byte{request[:16], approval[:16], reply[:16], key[:]} {
			if bytes.Contains(raw, secret) {
				t.Fatal("private workflow data exposed")
			}
		}
	}
}

func TestWorkflowJournalAtomicity(t *testing.T) {
	ctx := t.Context()
	s := mustOpen(t, privateDir(t))
	scope, key, id := workflowOperation(), workflowOperation(), workflowOperation()
	j := workflowJournal(t, s, scope, key)
	if _, err := s.Workflows(scope, [32]byte{}); !errors.Is(err, ErrState) {
		t.Fatal("accepted zero key", err)
	}
	if _, err := s.Workflows(policy.Digest{}, key); !errors.Is(err, ErrState) {
		t.Fatal("accepted zero scope", err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	next := WorkflowEntry{Phase: "queued", Request: []byte("original")}
	if err := j.Change(canceled, id, "", next, (*sql.Tx).Commit); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := j.Get(canceled, id); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	for _, cb := range []func(*sql.Tx) error{nil, func(*sql.Tx) error { return nil }, (*sql.Tx).Rollback, func(*sql.Tx) error { return policy.ErrDenied }} {
		if err := j.Change(ctx, id, "", next, cb); err == nil {
			t.Fatal("missing commit allowed")
		}
		if _, err := j.Get(ctx, id); !errors.Is(err, ErrWorkflowMissing) {
			t.Fatal("failed commit left a record", err)
		}
	}
	for _, bad := range []WorkflowEntry{
		{Phase: "queued"},
		{Phase: "queued", Request: make([]byte, 32769)},
		{Phase: "queued", Request: next.Request, Approval: make([]byte, 4097)},
		{Phase: "pending_approval", Request: next.Request, Approval: []byte("unexpected")},
		{Phase: "uncertain", Request: next.Request},
		{Phase: "queued", Request: next.Request, Reply: []byte("unexpected")},
		{Phase: "other", Request: next.Request},
	} {
		if err := j.Change(ctx, id, "", bad, (*sql.Tx).Commit); !errors.Is(err, ErrWorkflowConflict) {
			t.Fatal("invalid insert allowed", err)
		}
	}
	if err := j.Change(ctx, id, "", next, (*sql.Tx).Commit); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []WorkflowEntry{
		{Phase: "uncertain", Request: []byte("changed")},
		{Phase: "uncertain", Request: next.Request, Approval: []byte("changed")},
		{Phase: "completed", Request: next.Request, Reply: []byte("premature")},
	} {
		if err := j.Change(ctx, id, "queued", bad, (*sql.Tx).Commit); !errors.Is(err, ErrWorkflowConflict) {
			t.Fatal("invalid change allowed", err)
		}
	}
	other := workflowJournal(t, s, workflowOperation(), key)
	if _, err := other.Get(ctx, id); !errors.Is(err, ErrWorkflowConflict) {
		t.Fatal("changed scope read an operation", err)
	}
	if err := other.Change(ctx, id, "", next, (*sql.Tx).Commit); !errors.Is(err, ErrWorkflowConflict) {
		t.Fatal("changed scope reused operation", err)
	}
	if _, err := workflowJournal(t, s, scope, workflowOperation()).Get(ctx, id); !errors.Is(err, ErrState) {
		t.Fatal("accepted wrong key", err)
	}
	next.Phase = "uncertain"
	if err := j.Change(ctx, id, "queued", next, func(*sql.Tx) error { return policy.ErrDenied }); !errors.Is(err, policy.ErrDenied) {
		t.Fatal("ignored revocation", err)
	}
	if got, err := j.Get(ctx, id); err != nil || got.Phase != "queued" {
		t.Fatal("lost queue after denial", err)
	}
	// Simultaneous dispatchers and reconcilers must each have a single winner.
	for _, phase := range []string{"queued", "uncertain"} {
		if phase == "uncertain" {
			next.Phase = "completed"
			for _, invalid := range [][]byte{nil, make([]byte, 32769)} {
				next.Reply = invalid
				if err := j.Change(ctx, id, phase, next, (*sql.Tx).Commit); !errors.Is(err, ErrWorkflowConflict) {
					t.Fatal("invalid receipt", err)
				}
			}
			next.Reply = []byte("result")
		}
		var wg sync.WaitGroup
		var results [8]error
		for i := range results {
			wg.Go(func() { results[i] = j.Change(ctx, id, phase, next, (*sql.Tx).Commit) })
		}
		wg.Wait()
		winners := 0
		for _, err := range results {
			if err == nil {
				winners++
			} else if !errors.Is(err, ErrWorkflowConflict) {
				t.Fatal(err)
			}
		}
		if winners != 1 {
			t.Fatal("unexpected claim count", winners)
		}
	}
	var count int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM workflow_event WHERE operation=? AND phase=4", id[:]).Scan(&count); err != nil || count != 1 {
		t.Fatal("wrong number of completion events", err, count)
	}
}

func TestWorkflowJournalAuthenticatesHistory(t *testing.T) {
	ctx := t.Context()
	s := mustOpen(t, privateDir(t))
	j := workflowJournal(t, s, workflowOperation(), workflowOperation())
	for _, damage := range []string{
		"UPDATE workflow_event SET ciphertext=zeroblob(length(ciphertext)) WHERE operation=? AND phase=2",
		"DELETE FROM workflow_event WHERE operation=? AND phase=3",
		"DELETE FROM workflow_event WHERE operation=? AND phase=2",
		"UPDATE workflow_slot SET head=zeroblob(40) WHERE operation=?",
		"UPDATE workflow_event SET phase=4 WHERE operation=? AND phase=3",
	} {
		id := workflowOperation()
		next := WorkflowEntry{Phase: "queued", Request: []byte("test")}
		if err := j.Change(ctx, id, "", next, (*sql.Tx).Commit); err != nil {
			t.Fatal(err)
		}
		next.Phase = "uncertain"
		if err := j.Change(ctx, id, "queued", next, (*sql.Tx).Commit); err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.ExecContext(ctx, damage, id[:]); err != nil {
			t.Fatal(err)
		}
		if got, err := j.Get(ctx, id); !errors.Is(err, ErrState) || got.Request != nil {
			t.Fatal("damaged operation disclosed data", err)
		}
		if err := j.Change(ctx, id, "queued", next, (*sql.Tx).Commit); !errors.Is(err, ErrState) {
			t.Fatal("damaged claim accepted", err)
		}
	}
}

func TestWorkflowJournalOrphanRefusesReuse(t *testing.T) {
	ctx, dir := t.Context(), privateDir(t)
	s := mustOpen(t, dir)
	j := workflowJournal(t, s, workflowOperation(), workflowOperation())
	id := workflowOperation()
	entry := WorkflowEntry{Phase: "pending_approval", Request: []byte("pending")}
	if err := j.Change(ctx, id, "", entry, (*sql.Tx).Commit); err != nil {
		t.Fatal(err)
	}
	// Simulate offline slot corruption. No new request may occupy the
	// apparent gap, even if it would otherwise start at a different phase.
	if _, err := s.db.ExecContext(ctx, "PRAGMA foreign_keys=OFF; DELETE FROM workflow_slot; PRAGMA foreign_keys=ON"); err != nil {
		t.Fatal(err)
	}
	entry.Phase = "queued"
	if _, err := j.Get(ctx, id); !errors.Is(err, ErrState) {
		t.Fatal("orphan mistaken for a missing ID", err)
	}
	if err := j.Change(ctx, id, "", entry, (*sql.Tx).Commit); !errors.Is(err, ErrState) {
		t.Fatal("orphaned ID reused", err)
	}
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if reopened, err := Open(ctx, dir); !errors.Is(err, ErrState) || reopened != nil {
		t.Fatal("accepted orphaned workflow on restart", err)
	}
}

func TestWorkflowJournalCapacity(t *testing.T) {
	s := mustOpen(t, privateDir(t))
	j := workflowJournal(t, s, workflowOperation(), workflowOperation())
	entry := WorkflowEntry{Phase: "queued", Request: []byte("test")}
	first := workflowOperation()
	for i := range workflowSlots {
		id := first
		if i > 0 {
			id = workflowOperation()
		}
		if err := j.Change(t.Context(), id, "", entry, (*sql.Tx).Commit); err != nil {
			t.Fatal(err)
		}
	}
	if err := j.Change(t.Context(), workflowOperation(), "", entry, (*sql.Tx).Commit); !errors.Is(err, ErrWorkflowFull) {
		t.Fatal("exceeded quota", err)
	}
	entry.Phase = "uncertain"
	if err := j.Change(t.Context(), first, "queued", entry, (*sql.Tx).Commit); err != nil {
		t.Fatal("full journal blocked prior operation", err)
	}
}
