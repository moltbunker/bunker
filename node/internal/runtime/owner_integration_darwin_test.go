//go:build integration && darwin && cgo

package runtime

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"testing"

	"bunker.local/node/internal/recovery"

	wire "bunker.local/node/internal/rpc/workerv1"
	"bunker.local/node/internal/storage"
	"bunker.local/node/internal/testkit"
)

func TestCommittedWorkerState(t *testing.T) {
	ctx := t.Context()
	dir := scratch(t)
	s, err := storage.Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	worker, cap := testWorker(t), testCapacity(t)
	component := fixture(t, "runtime-probe", "owner-append", "m1").Component
	program := storage.OwnerProgram{
		Agent: sha256.Sum256([]byte("append")), Release: sha256.Sum256(component), Schema: sha256.Sum256([]byte("bytes")),
		StateBytes: 1024, MaxCommands: 1, SendBinding: "send",
	}
	var seed, key [32]byte
	rand.Read(seed[:])
	rand.Read(key[:])
	auth := testkit.NewTransition(t, seed, program.Scope)
	calls := 0
	run := func(ctx context.Context, in storage.OwnerInvocation) (storage.OwnerChange, error) {
		calls++
		req := request(component, "owner-append", in.ID)
		req.Event.Kind = wire.Event_KIND_MESSAGE
		req.Event.Id = in.ID
		req.Event.Payload = in.Payload
		req.Revision, req.Snapshot = in.Revision, in.Snapshot
		req.Limits = &wire.Limits{
			WasmMemoryBytes: in.Limits.WasmMemoryBytes, Fuel: in.Limits.Fuel, WallMs: in.Limits.WallMS,
			ReplyBytes: in.Limits.ReplyBytes, StateBytes: in.Program.StateBytes, EffectsPerEvent: in.Program.MaxCommands,
		}
		grant := invocationGrant{
			Workload: in.Program.Agent, Component: in.Program.Release, Event: wire.Event_KIND_MESSAGE,
			Limits: in.Limits, StateBytes: in.Program.StateBytes, EffectsPerEvent: in.Program.MaxCommands,
			Bindings: []effectBinding{{Kind: wire.Effect_KIND_SEND, Name: in.Program.SendBinding, PayloadBytes: in.Limits.InputBytes}},
		}
		result, err := worker.supervise(ctx, cap, grant, req)
		if err != nil {
			return storage.OwnerChange{}, err
		}
		d := result.GetDecision()
		if d == nil || len(d.Effects) != 1 || d.Effects[0].Kind != wire.Effect_KIND_SEND {
			return storage.OwnerChange{}, storage.ErrDecision
		}
		return storage.OwnerChange{NextState: d.NextState, Reply: d.Reply, Sends: []storage.OwnerSend{{Binding: d.Effects[0].Binding, Payload: d.Effects[0].Payload}}}, nil
	}
	writer, err := s.NewWriter(auth.Evaluator, program, auth.Limits, key, run)
	if err != nil {
		t.Fatal(err)
	}
	m := storage.OwnerMessage{Sender: auth.Sender, ID: "m1", Payload: []byte("ab"), Grants: auth.Grants}
	first, err := writer.Apply(ctx, m)
	if err != nil || first.Replayed || first.Revision != 1 || string(first.Reply) != "ab" || len(first.Commands) != 1 {
		t.Fatal("first commit", err)
	}

	anchor := auth.Evaluator.Anchor()
	backup := testkit.NewRecovery(t, seed, anchor, program.Scope(anchor.Network, anchor.Owner, anchor.Audience), program.Agent, program.Release, program.Schema)
	pin := recovery.Pin{Revision: first.Revision, Event: first.Event, Previous: recovery.Genesis(backup.Permit.Stream), Authority: backup.Digest}
	interrupted, stop := context.WithCancel(ctx)
	stop()
	if _, err := writer.FreezeCheckpoint(interrupted, pin, backup.Approval); !errors.Is(err, context.Canceled) {
		t.Fatal("interrupted backup", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = storage.OpenExisting(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if !s.Recovered() {
		t.Fatal("lost dirty boot marker")
	}
	writer, err = s.NewWriter(auth.Evaluator, program, auth.Limits, key, run)
	if err != nil {
		t.Fatal(err)
	}
	if progress, err := writer.BackupStatus(ctx, pin, backup.Approval); err != nil || progress.Revision != first.Revision || progress.WaitingFor != storage.BackupEncryption {
		t.Fatal("lost committed event", err)
	}
	retry, err := writer.Apply(ctx, m)
	if err != nil || !retry.Replayed || retry.Event != first.Event || calls != 1 {
		t.Fatal("redelivered committed event", err)
	}
	draft, err := writer.FreezeCheckpoint(ctx, pin, backup.Approval)
	if err != nil {
		t.Fatal("prepare", err)
	}
	if progress, err := writer.BackupStatus(ctx, pin, backup.Approval); err != nil || progress.Draft != draft || progress.WaitingFor != storage.BackupSignature {
		t.Fatal("lost frozen checkpoint", err)
	}
	obj, err := writer.SignCheckpoint(ctx, pin, backup.Approval, draft, backup.Signer)
	if err != nil {
		t.Fatal("sign", err)
	}
	// The original head stays in the test controller across a second boot.
	head := sha256.Sum256(obj.Signature)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = storage.OpenExisting(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	writer, err = s.NewWriter(auth.Evaluator, program, auth.Limits, key, run)
	if err != nil {
		t.Fatal(err)
	}
	obj, err = writer.SignCheckpoint(ctx, pin, backup.Approval, draft, backup.Signer)
	if err != nil {
		t.Fatal("resume", err)
	}
	for _, recipient := range backup.Readers {
		raw, err := recovery.Open(anchor, backup.Approval, pin, head, obj, recipient)
		if err != nil || len(raw) == 0 {
			t.Fatal("open", err)
		}
		clear(raw)
	}
	if progress, err := writer.BackupStatus(ctx, pin, backup.Approval); err != nil || progress.WaitingFor != storage.BackupRetention || progress.Signed != head {
		t.Fatal("local signing cannot prove remote retention", err)
	}
	m.ID = "m2"
	m.Payload = []byte("cd")
	second, err := writer.Apply(ctx, m)
	if err != nil || second.Replayed || second.Revision != 2 || string(second.Reply) != "abcd" || len(second.Commands) != 1 || second.Commands[0] == first.Commands[0] {
		t.Fatal("second commit", err)
	}
	again, err := writer.Apply(ctx, m)
	if err != nil || !again.Replayed || again.Revision != 2 || calls != 2 || string(again.Reply) != "abcd" || len(again.Commands) != 1 || again.Commands[0] != second.Commands[0] {
		t.Fatal("deduplication", err)
	}
	verifyReaped(t, worker, cap)
}
