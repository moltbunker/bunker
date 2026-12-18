package storage

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql/driver"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/recovery"
	"modernc.org/sqlite"
)

// A test controller holds all independent pins and disposable key material.
// The child has no filesystem input beyond its temporary journal.
func TestCheckpointProcessExit(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	if phase := os.Getenv("BUNKER_CHECKPOINT_CHILD"); phase != "" {
		dir, err := os.Getwd()
		if err != nil || filepath.Base(dir) != "checkpoint-exit" {
			t.Fatal("unexpected working directory")
		}
		var seed [32]byte
		var event, draft, auth policy.Digest
		key := make(ed25519.PrivateKey, ed25519.PrivateKeySize)
		defer clear(key)
		for _, dst := range [][]byte{seed[:], event[:], draft[:], key, auth[:]} {
			if _, err := io.ReadFull(os.Stdin, dst); err != nil {
				t.Fatal("pipe")
			}
		}
		approval, err := io.ReadAll(io.LimitReader(os.Stdin, 1153))
		if err != nil || len(approval) > 1152 {
			t.Fatal("approval")
		}
		if phase == "during" {
			if err := sqlite.RegisterScalarFunction("crash_before_signature_commit", 0, func(*sqlite.FunctionContext, []driver.Value) (driver.Value, error) {
				os.Exit(78)
				return nil, nil
			}); err != nil {
				t.Fatal(err)
			}
		}
		s := mustOpen(t, dir)
		if phase == "during" {
			if _, err := s.db.Exec("CREATE TEMP TRIGGER interrupted AFTER UPDATE OF signature ON owner_checkpoint BEGIN SELECT crash_before_signature_commit(); END"); err != nil {
				t.Fatal(err)
			}
		}
		w, _, _ := ownerFixture(t, s, seed, propose)
		p := recovery.Pin{Revision: 1, Event: event, Authority: auth, Previous: recovery.Genesis(w.scope.Destination)}
		if _, err := w.SignCheckpoint(ctx, p, approval, draft, key); err != nil {
			t.Fatal(err)
		}
		os.Exit(79)
	}
	dir := filepath.Join(privateDir(t), "checkpoint-exit")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	seed := writerSeed()
	w, msg, _, f := checkpointFixture(t, dir, seed)
	p := pinnedCheckpoint(t, w, msg, f)
	draft, err := w.FreezeCheckpoint(ctx, p, f.Approval)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.store.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for i, phase := range []string{"during", "after"} {
		cmd := exec.CommandContext(ctx, executable, "-test.run=^TestCheckpointProcessExit$")
		cmd.Dir = dir
		cmd.Env = []string{"BUNKER_CHECKPOINT_CHILD=" + phase}
		cmd.Stdin = bytes.NewReader(bytes.Join([][]byte{seed[:], p.Event[:], draft[:], f.Signer, p.Authority[:], f.Approval}, nil))
		var exit *exec.ExitError
		if err := cmd.Run(); !errors.As(err, &exit) || exit.ExitCode() != 78+i {
			t.Fatal("expected process exit", phase, err)
		}
		s := mustOpen(t, dir)
		if !s.Recovered() {
			t.Fatal("expected dirty boot")
		}
		w, _, _ = ownerFixture(t, s, seed, propose)
		progress, err := w.BackupStatus(ctx, p, f.Approval)
		if err != nil || progress.Draft != draft || progress.WaitingFor != []BackupStep{BackupSignature, BackupRetention}[i] {
			t.Fatal("incorrect recovery phase", phase, err)
		}
		if phase == "after" {
			obj, err := w.SignCheckpoint(ctx, p, f.Approval, draft, f.Signer)
			if err != nil || sha256.Sum256(obj.Signature) != progress.Signed {
				t.Fatal("lost signed checkpoint", err)
			}
		}
		replay, err := w.Apply(ctx, msg)
		if err != nil || !replay.Replayed || replay.Event != p.Event {
			t.Fatal("local receipt changed", err)
		}
		if err := s.Shutdown(ctx); err != nil {
			t.Fatal(err)
		}
	}
}
