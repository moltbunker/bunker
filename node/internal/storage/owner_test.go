package storage

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql/driver"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/testkit"
	"modernc.org/sqlite"
)

func writerSeed() (seed [32]byte) { rand.Read(seed[:]); return }

func ownerFixture(t *testing.T, s *Store, seed [32]byte, h OwnerHandler) (*Writer, OwnerMessage, *testkit.Clock) {
	t.Helper()
	p := OwnerProgram{Agent: ownerDigest("agent"), Release: ownerDigest("release"), Schema: ownerDigest("schema"), StateBytes: 1024, MaxCommands: 1, SendBinding: "send"}
	auth := testkit.NewTransition(t, seed, p.Scope)
	w, err := s.NewWriter(auth.Evaluator, p, auth.Limits, sha256.Sum256(seed[:]), h)
	if err != nil {
		t.Fatal(err)
	}
	m := OwnerMessage{Sender: auth.Sender, ID: "m1", Payload: []byte("synthetic-body-canary"), Grants: auth.Grants}
	return w, m, auth.Clock
}

func propose(_ context.Context, i OwnerInvocation) (OwnerChange, error) {
	state := append(i.Snapshot, i.Payload...)
	return OwnerChange{NextState: state, Reply: state, Sends: []OwnerSend{{"send", state}}}, nil
}

func TestOwnerCommitBoundary(t *testing.T) {
	if phase := os.Getenv("BUNKER_JOURNAL_CHILD"); phase != "" {
		var seed [32]byte
		if _, err := io.ReadFull(os.Stdin, seed[:]); err != nil {
			t.Fatal(err)
		}
		if phase == "before" {
			err := sqlite.RegisterScalarFunction("crash_before_commit", 0, func(*sqlite.FunctionContext, []driver.Value) (driver.Value, error) {
				os.Exit(77)
				return nil, nil
			})
			if err != nil {
				t.Fatal(err)
			}
		}
		path, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		if filepath.Base(path) != "journal-fixture" {
			t.Fatal("unexpected working directory")
		}
		s := mustOpen(t, path)
		if phase == "before" {
			_, err := s.db.Exec("CREATE TEMP TRIGGER interrupted AFTER INSERT ON owner_outbox BEGIN SELECT crash_before_commit(); END")
			if err != nil {
				t.Fatal(err)
			}
		}
		w, m, _ := ownerFixture(t, s, seed, propose)
		if _, err := w.Apply(t.Context(), m); err != nil {
			t.Fatal(err)
		}
		os.Exit(78)
	}
	for _, phase := range []string{"before", "after"} {
		t.Run(phase, func(t *testing.T) {
			seed := writerSeed()
			dir := filepath.Join(privateDir(t), "journal-fixture")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			exe, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			child := exec.CommandContext(ctx, exe, "-test.run=^TestOwnerCommitBoundary$")
			child.Dir = dir
			child.Stdin = bytes.NewReader(seed[:])
			child.Env = []string{"BUNKER_JOURNAL_CHILD=" + phase}
			want := 77
			if phase == "after" {
				want++
			}
			var exit *exec.ExitError
			if data, err := child.CombinedOutput(); !errors.As(err, &exit) || exit.ExitCode() != want {
				t.Fatalf("expected crash %d: %v %.320s", want, err, data)
			}
			s := mustOpen(t, dir)
			if !s.Recovered() {
				t.Fatal("abrupt exit went undetected")
			}
			w, m, _ := ownerFixture(t, s, seed, propose)
			r, err := w.Apply(ctx, m)
			if err != nil || r.Replayed != (phase == "after") || r.Revision != 1 || !bytes.Equal(r.Reply, m.Payload) || len(r.Commands) != 1 {
				t.Fatal("recovery", err)
			}
			again, err := w.Apply(ctx, m)
			if err != nil || !again.Replayed || again.Revision != 1 || !slices.Equal(r.Commands, again.Commands) {
				t.Fatal("replay", err)
			}
			for _, table := range []string{"owner_outbox", "owner_event"} {
				var n int
				if err := s.db.QueryRow("SELECT count(*) FROM " + table).Scan(&n); err != nil || n != 1 {
					t.Fatal(table, n, err)
				}
			}
			m.Payload = []byte("changed")
			if _, err := w.Apply(ctx, m); !errors.Is(err, ErrEventConflict) {
				t.Fatal("accepted changed payload", err)
			}
		})
	}
}

func TestOwnerConcurrent(t *testing.T) {
	for _, same := range []bool{false, true} {
		s := mustOpen(t, privateDir(t))
		ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
		var calls atomic.Int32
		ready := make(chan struct{}, 2)
		release := make(chan struct{})
		w, m, _ := ownerFixture(t, s, writerSeed(), func(ctx context.Context, i OwnerInvocation) (OwnerChange, error) {
			if calls.Add(1) <= 2 {
				if i.Revision != 0 {
					return OwnerChange{}, ErrState
				}
				ready <- struct{}{}
				select {
				case <-ctx.Done():
					return OwnerChange{}, ctx.Err()
				case <-release:
				}
			} else if i.Revision != 1 || !bytes.Equal(i.Snapshot, i.Payload) {
				return OwnerChange{}, ErrState
			}
			return propose(ctx, i)
		})
		results := make(chan error, 2)
		for n := range 2 {
			next := m
			if n == 1 && !same {
				next.ID = "m2"
			}
			go func() { _, err := w.Apply(ctx, next); results <- err }()
		}
		for range 2 {
			select {
			case <-ready:
			case <-ctx.Done():
				stop()
				t.Fatal("handler blocked database")
			}
		}
		close(release)
		for range 2 {
			if err := <-results; err != nil {
				stop()
				t.Fatal(err)
			}
		}
		stop()
		rev, state, err := w.snapshot(t.Context(), s.db)
		count := 2
		if same {
			count = 1
		}
		if err != nil || calls.Load() != int32(count+1) || rev != int64(count) || !bytes.Equal(state, bytes.Repeat(m.Payload, count)) {
			t.Fatal("wrong committed state", calls.Load(), rev, err)
		}
	}
}

func TestOwnerRejectsChanges(t *testing.T) {
	for _, kind := range []string{"wrong-key", "sender", "oversize", "binding", "expiry", "tamper", "cancel", "grant", "empty"} {
		t.Run(kind, func(t *testing.T) {
			s := mustOpen(t, privateDir(t))
			seed := writerSeed()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var clock *testkit.Clock
			var calls int
			w, m, c := ownerFixture(t, s, seed, func(ctx context.Context, i OwnerInvocation) (OwnerChange, error) {
				calls++
				d, err := propose(ctx, i)
				switch kind {
				case "oversize":
					d.NextState = make([]byte, 1025)
				case "binding":
					d.Sends[0].Binding = "other"
				case "expiry":
					clock.Advance(61 * time.Second)
				case "cancel":
					cancel()
				case "empty":
					d.Reply = []byte{}
				}
				return d, err
			})
			clock = c
			if kind == "sender" {
				m.Sender[0] ^= 1
			}
			if kind == "grant" {
				m.Grants[0].Grant.Permission.Maximum.Fuel++
			}
			r, err := w.Apply(ctx, m)
			switch kind {
			case "wrong-key", "tamper", "empty":
				if err != nil || r.Revision != 1 {
					t.Fatal(err)
				}
				if kind == "empty" {
					again, err := w.Apply(ctx, m)
					if err != nil || again.Reply == nil || len(again.Reply) != 0 || calls != 1 {
						t.Fatal("lost optional presence")
					}
					return
				}
				if kind == "tamper" {
					if _, err := s.db.Exec("UPDATE owner_event SET reply_box=zeroblob(length(reply_box))"); err != nil {
						t.Fatal(err)
					}
				} else {
					w, err = s.NewWriter(w.evaluator, w.program, w.limits, writerSeed(), propose)
					if err != nil {
						t.Fatal(err)
					}
				}
				if _, err := w.Apply(ctx, m); !errors.Is(err, ErrWriterStale) {
					t.Fatal("authentication", err)
				}
			default:
				if err == nil || r.Revision != 0 {
					t.Fatal("unexpected success")
				}
				if kind == "expiry" && !errors.Is(err, policy.ErrStale) {
					t.Fatal(err)
				}
				var count int
				if err := s.db.QueryRow("SELECT count(*) FROM owner_event").Scan(&count); err != nil || count != 0 {
					t.Fatal("unexpected commit")
				}
			}
		})
	}
}

func TestOwnerInputIsolation(t *testing.T) {
	s := mustOpen(t, privateDir(t))
	seed := writerSeed()
	var source OwnerMessage
	w, m, _ := ownerFixture(t, s, seed, func(ctx context.Context, in OwnerInvocation) (OwnerChange, error) {
		source.Payload[0] ^= 1
		source.Grants[0].Signature[0] ^= 1
		source.Grants[0].Grant.Generation++
		if _, ok := ctx.Deadline(); !ok || in.Limits.WallMS == 0 {
			t.Error("missing deadline")
		}
		return propose(ctx, in)
	})
	source = m
	saved := bytes.Clone(m.Payload)
	got, err := w.Apply(t.Context(), m)
	if err != nil || !bytes.Equal(got.Reply, saved) {
		t.Fatal("input ownership", err)
	}
	w, m, _ = ownerFixture(t, s, seed, propose)
	got, err = w.Apply(t.Context(), m)
	if err != nil || !got.Replayed || !bytes.Equal(got.Reply, saved) {
		t.Fatal("stored input altered", err)
	}
}

func TestOwnerIntegrity(t *testing.T) {
	for label, sql := range map[string]string{
		"reply":    "UPDATE owner_event SET reply_box=zeroblob(length(reply_box))",
		"input":    "UPDATE owner_event SET input_box=zeroblob(length(input_box))",
		"state":    "UPDATE owner_event SET state_box=zeroblob(length(state_box))",
		"outbox":   "UPDATE owner_outbox SET command_box=zeroblob(length(command_box))",
		"metadata": "UPDATE owner_event SET generation=generation+1",
		"gap":      "DELETE FROM owner_outbox WHERE revision=1; DELETE FROM owner_event WHERE revision=1",
	} {
		t.Run(label, func(t *testing.T) {
			s := mustOpen(t, privateDir(t))
			w, m, _ := ownerFixture(t, s, writerSeed(), propose)
			for _, id := range []string{"m1", "m2"} {
				m.ID = id
				if _, err := w.Apply(t.Context(), m); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := s.db.Exec(sql); err != nil {
				t.Fatal(err)
			}
			if _, err := w.Apply(t.Context(), m); !errors.Is(err, ErrWriterStale) {
				t.Fatal("replayed damaged record", err)
			}
			if label == "gap" {
				m.ID = "m1"
				if _, err := w.Apply(t.Context(), m); !errors.Is(err, ErrWriterStale) {
					t.Fatal("reused missing id", err)
				}
			}
		})
	}
}

func TestOwnerLateHandler(t *testing.T) {
	s := mustOpen(t, privateDir(t))
	w, m, _ := ownerFixture(t, s, writerSeed(), func(ctx context.Context, in OwnerInvocation) (OwnerChange, error) {
		if in.Limits.WallMS != 10 {
			t.Fatal("limits not narrowed")
		}
		<-ctx.Done()
		return propose(ctx, in)
	})
	w.limits.WallMS = 10
	if _, err := w.Apply(t.Context(), m); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("accepted late reply", err)
	}
}

func TestOwnerRevokedDuringHandler(t *testing.T) {
	s := mustOpen(t, privateDir(t))
	seed := writerSeed()
	ready, release := make(chan struct{}), make(chan struct{})
	w, m, _ := ownerFixture(t, s, seed, func(ctx context.Context, in OwnerInvocation) (OwnerChange, error) {
		close(ready)
		select {
		case <-release:
			return propose(ctx, in)
		case <-ctx.Done():
			return OwnerChange{}, ctx.Err()
		}
	})
	fixture := testkit.NewTransition(t, seed, w.program.Scope)
	done := make(chan error, 1)
	go func() { _, err := w.Apply(t.Context(), m); done <- err }()
	select {
	case <-ready:
	case <-time.After(2 * time.Second):
		t.Fatal("did not invoke")
	}
	err := w.evaluator.Advance(t.Context(), fixture.Successor, fixture.SuccessorSignature)
	close(release)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, policy.ErrStale) {
		t.Fatal("stale authorization", err)
	}
	var n int
	if err := s.db.QueryRow("SELECT count(*) FROM owner_event").Scan(&n); err != nil || n != 0 {
		t.Fatal("committed stale state")
	}
}
