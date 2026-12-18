//go:build darwin || linux

package storage

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"bunker.local/node/internal/policy"
)

func TestWorkflowReviewJournal(t *testing.T) {
	ctx := t.Context()
	db := mustOpen(t, privateDir(t))
	scope, key := workflowOperation(), workflowOperation()
	j := workflowJournal(t, db, scope, key)
	old := workflowJournal(t, db, workflowOperation(), workflowOperation())
	id := workflowOperation()
	for _, journal := range []*WorkflowJournal{old, j} {
		op := id
		if journal == old {
			op = workflowOperation()
		}
		entry := WorkflowEntry{Phase: "queued", Request: []byte("private")}
		if err := journal.Change(ctx, op, "", entry, (*sql.Tx).Commit); err != nil {
			t.Fatal(err)
		}
	}
	visits := 0
	var buffer []byte
	visit := func(op policy.Digest, entry WorkflowEntry) error {
		if op != id || string(entry.Request) != "private" || entry.Phase != "queued" {
			t.Fatal("foreign or unexpected record")
		}
		buffer = entry.Request
		visits++
		return nil
	}
	if err := j.VisitCurrent(ctx, visit); err != nil || visits != 1 || string(buffer) != string(make([]byte, len("private"))) {
		t.Fatal("journal projection or cleanup failed", err)
	}
	wrong := workflowJournal(t, db, scope, workflowOperation())
	if err := wrong.VisitCurrent(ctx, visit); !errors.Is(err, ErrState) {
		t.Fatal("wrong journal key accepted", err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := j.VisitCurrent(cancelled, visit); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled read accepted", err)
	}
	if _, err := db.db.ExecContext(ctx, "UPDATE workflow_slot SET head=zeroblob(40) WHERE operation=?", id[:]); err != nil {
		t.Fatal(err)
	}
	if err := j.VisitCurrent(ctx, visit); !errors.Is(err, ErrState) || visits != 1 {
		t.Fatal("tampered head accepted", err)
	}
}
