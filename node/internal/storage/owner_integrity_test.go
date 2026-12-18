package storage

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/testkit"
)

func TestOwnerEarlierInboxTamper(t *testing.T) {
	for _, when := range []string{"before-invocation", "during-invocation"} {
		t.Run(when, func(t *testing.T) {
			ctx := t.Context()
			s := mustOpen(t, privateDir(t))
			tamper := func() {
				t.Helper()
				result, err := s.db.ExecContext(ctx, "UPDATE owner_event SET inbox_id=zeroblob(32) WHERE revision=1")
				if err != nil {
					t.Fatal(err)
				}
				if n, err := result.RowsAffected(); err != nil || n != 1 {
					t.Fatal("expected to change just the earlier identity")
				}
			}
			calls := 0
			w, msg, _ := ownerFixture(t, s, writerSeed(), func(ctx context.Context, in OwnerInvocation) (OwnerChange, error) {
				calls++
				if in.ID == "m3" {
					tamper()
				}
				return propose(ctx, in)
			})
			var head Receipt
			for _, id := range []string{"m1", "m2"} {
				msg.ID = id
				var err error
				if head, err = w.Apply(ctx, msg); err != nil {
					t.Fatal(err)
				}
			}
			if head.Revision != 2 {
				t.Fatal("bad fixture head")
			}
			msg.ID = "m3"
			wantCalls := 3
			if when == "before-invocation" {
				tamper()
				msg.ID = "m1"
				wantCalls = 2
			}
			if r, err := w.Apply(ctx, msg); !errors.Is(err, ErrWriterStale) || r.Revision != 0 || calls != wantCalls {
				t.Fatal("accepted a changed prior inbox", r.Revision, calls, err)
			}
			msg.ID = "m2"
			if _, err := w.Apply(ctx, msg); !errors.Is(err, ErrWriterStale) || calls != wantCalls {
				t.Fatal("replayed through a damaged prefix", err)
			}
			if _, data, err := w.Command(ctx, w.anchor, head.Commands[0]); data != nil || !errors.Is(err, ErrWriterStale) {
				t.Fatal("released a command through a damaged prefix", err)
			}
			var events, commands int
			err := s.db.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM owner_event), (SELECT count(*) FROM owner_outbox)").Scan(&events, &commands)
			if err != nil || events != 2 || commands != 2 {
				t.Fatal("new transition or operation persisted", err)
			}
		})
	}
}

func TestOwnerPrefixReadBound(t *testing.T) {
	ctx := t.Context()
	s := mustOpen(t, privateDir(t))
	w, msg, _ := ownerFixture(t, s, writerSeed(), propose)
	for _, id := range []string{"m1", "m2", "m3"} {
		msg.ID = id
		if _, err := w.Apply(ctx, msg); err != nil {
			t.Fatal(err)
		}
	}
	// A speculative snapshot of revision 2 may race an append to 3.
	if err := w.checkOwnerPrefix(ctx, s.db, 2); err != nil {
		t.Fatal("concurrent append invalidated the earlier prefix", err)
	}
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	if err := w.checkOwnerPrefix(stopped, s.db, 3); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled prefix produced evidence", err)
	}
	if _, commands, err := w.committedOwnerRecord(stopped, s.db, 1); commands != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("canceled record read produced evidence", err)
	}
	if _, err := s.db.ExecContext(ctx, "UPDATE owner_event SET input_box=zeroblob(length(input_box)) WHERE revision=2"); err != nil {
		t.Fatal(err)
	}
	if _, state, err := w.snapshot(ctx, s.db); state != nil || !errors.Is(err, ErrWriterStale) {
		t.Fatal("failed to authenticate an interior input", err)
	}
}

func TestOwnerOutboxMaterializationBudget(t *testing.T) {
	ctx := t.Context()
	s := mustOpen(t, privateDir(t))
	program := OwnerProgram{Agent: ownerDigest("agent"), Release: ownerDigest("release"), Schema: ownerDigest("schema"),
		StateBytes: 1024, MaxCommands: 2, SendBinding: "send"}
	auth := testkit.NewTransition(t, writerSeed(), program.Scope)
	calls := 0
	w, err := s.NewWriter(auth.Evaluator, program, auth.Limits, writerSeed(), func(ctx context.Context, in OwnerInvocation) (OwnerChange, error) {
		calls++
		return OwnerChange{Sends: []OwnerSend{{"send", make([]byte, 1<<20)}, {"send", nil}}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	msg := OwnerMessage{Sender: auth.Sender, ID: "first", Payload: []byte("public"), Grants: auth.Grants}
	first, err := w.Apply(ctx, msg)
	if err != nil || len(first.Commands) != 2 || first.Event == (policy.Digest{}) {
		t.Fatal("exact budget refused", err)
	}
	row, commands, err := w.committedOwnerRecord(ctx, s.db, 1)
	if err != nil || len(commands) != 2 || first.Event != committedEvent(row, commands) {
		t.Fatal("valid event identity changed", err)
	}
	if _, err := s.db.ExecContext(ctx, "UPDATE owner_outbox SET phase='reconcile' WHERE ordinal=0"); err != nil {
		t.Fatal(err)
	}
	again, err := w.Apply(ctx, msg)
	if err != nil || !again.Replayed || again.Event != first.Event || calls != 1 {
		t.Fatal("delivery phase altered event identity", err)
	}
	if _, body, err := w.Command(ctx, w.anchor, first.Commands[0]); body != nil || !errors.Is(err, ErrDelivery) {
		t.Fatal("reconciled command was released", err)
	}

	// Simulate damaged on-disk records on this disposable connection.
	// Keep the AEAD tags valid to isolate the SQL materialization bound.
	if _, err := s.db.ExecContext(ctx, "PRAGMA ignore_check_constraints=ON"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		a, b int
	}{
		{"aggregate", 1 << 19, 1<<19 + 1},
		{"individual", 1<<20 + 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for i, size := range []int{tc.a, tc.b} {
				ciphertext := w.seal(row, "send", i, bytes.Repeat([]byte{1}, size))
				if _, err := s.db.ExecContext(ctx, "UPDATE owner_outbox SET command_box=? WHERE ordinal=?", ciphertext, i); err != nil {
					t.Fatal(err)
				}
			}
			var ordinal int64
			var id, box []byte
			var phase string
			err := s.db.QueryRowContext(ctx, boundedCommandsSQL, row.Stream, row.Revision, row.EffectCount).Scan(&ordinal, &id, &phase, &box)
			if err != nil || box != nil {
				t.Fatal("oversized command set crossed the SQL boundary", err)
			}
			if got, err := w.Apply(ctx, msg); !errors.Is(err, ErrWriterStale) || got.Revision != 0 || calls != 1 {
				t.Fatal("replayed excessive command set", err)
			}
			if _, got, err := w.committedOwnerRecord(ctx, s.db, 1); !errors.Is(err, ErrWriterStale) || got != nil {
				t.Fatal("exported excessive command set", err)
			}
			if _, got, err := w.Command(ctx, w.anchor, first.Commands[1]); !errors.Is(err, ErrWriterStale) || got != nil {
				t.Fatal("released command from excessive set", err)
			}
		})
	}
}

func TestOwnerMalformedRecordBounds(t *testing.T) {
	for name, mutation := range map[string]string{
		"inbox":     "UPDATE owner_event SET inbox_id=zeroblob(33)",
		"payload":   "UPDATE owner_event SET payload_digest=zeroblob(31)",
		"authority": "UPDATE owner_event SET authority=zeroblob(33)",
		"program":   "UPDATE owner_event SET program=zeroblob(33)",
		"input":     "UPDATE owner_event SET input_box=zeroblob(262185)",
		"state":     "UPDATE owner_event SET state_box=zeroblob(1048617)",
		"reply":     "UPDATE owner_event SET reply_box=zeroblob(1048618)",
		"operation": "UPDATE owner_outbox SET operation_id=zeroblob(33)",
		"ordinal":   "UPDATE owner_outbox SET ordinal=1",
		"phase":     "UPDATE owner_outbox SET phase='invalid'",
		"missing":   "DELETE FROM owner_outbox",
	} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			s := mustOpen(t, privateDir(t))
			w, msg, _ := ownerFixture(t, s, writerSeed(), propose)
			if _, err := w.Apply(ctx, msg); err != nil {
				t.Fatal(err)
			}
			if _, err := s.db.ExecContext(ctx, "PRAGMA ignore_check_constraints=ON"); err != nil {
				t.Fatal(err)
			}
			if _, err := s.db.ExecContext(ctx, mutation); err != nil {
				t.Fatal(err)
			}
			row, commands, err := w.committedOwnerRecord(ctx, s.db, 1)
			if !errors.Is(err, ErrWriterStale) || row.Revision != 0 || commands != nil {
				t.Fatal("returned a partial event", err)
			}
			if got, err := w.Apply(ctx, msg); !errors.Is(err, ErrWriterStale) || got.Revision != 0 {
				t.Fatal("malformed event admitted", err)
			}
		})
	}
}
