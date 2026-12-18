package storage

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"sync"
	"testing"
	"time"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/recovery"
	"bunker.local/node/internal/testkit"
)

func checkpointFixture(t *testing.T, dir string, seed [32]byte) (*Writer, OwnerMessage, *testkit.Clock, testkit.RecoveryFixture) {
	t.Helper()
	w, m, clock := ownerFixture(t, mustOpen(t, dir), seed, propose)
	return w, m, clock, testkit.NewRecovery(t, seed, w.anchor, w.scope, w.program.Agent, w.program.Release, w.program.Schema)
}

func pinnedCheckpoint(t *testing.T, w *Writer, m OwnerMessage, f testkit.RecoveryFixture) recovery.Pin {
	t.Helper()
	r, err := w.Apply(t.Context(), m)
	if err != nil || r.Replayed || r.Event == (policy.Digest{}) {
		t.Fatal("commit", err)
	}
	return recovery.Pin{Revision: r.Revision, Event: r.Event, Authority: f.Digest, Previous: recovery.Genesis(w.scope.Destination)}
}

func TestCheckpointRecovery(t *testing.T) {
	ctx, dir, seed := t.Context(), privateDir(t), writerSeed()
	w, msg, _, f := checkpointFixture(t, dir, seed)
	first := pinnedCheckpoint(t, w, msg, f)
	draft, err := w.FreezeCheckpoint(ctx, first, f.Approval)
	if err != nil {
		t.Fatal(err)
	}
	if err = w.store.Close(); err != nil {
		t.Fatal(err)
	}
	w, msg, _ = ownerFixture(t, mustOpen(t, dir), seed, propose)
	if !w.store.Recovered() {
		t.Fatal("missing recovery flag")
	}
	if got, err := w.FreezeCheckpoint(ctx, first, f.Approval); err != nil || got != draft {
		t.Fatal("changed frozen decision", err)
	}
	if _, err := w.store.db.Exec("UPDATE owner_outbox SET phase='reconcile'"); err != nil {
		t.Fatal(err)
	}
	obj, err := w.SignCheckpoint(ctx, first, f.Approval, draft, f.Signer)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(obj.Ciphertext, msg.Payload) || bytes.Contains(obj.Signature, msg.Payload) {
		t.Fatal("plaintext in envelope")
	}
	if err = w.store.Close(); err != nil {
		t.Fatal(err)
	}
	w, msg, _ = ownerFixture(t, mustOpen(t, dir), seed, propose)
	retry, err := w.SignCheckpoint(ctx, first, f.Approval, draft, f.Signer)
	if err != nil || !bytes.Equal(obj.Ciphertext, retry.Ciphertext) || !bytes.Equal(obj.Signature, retry.Signature) {
		t.Fatal("changed signed retry", err)
	}
	receipt, err := w.Apply(ctx, msg)
	if err != nil || !receipt.Replayed || receipt.Event != first.Event {
		t.Fatal("unstable event pin", err)
	}
	for _, key := range f.Readers {
		raw, err := recovery.Open(w.anchor, f.Approval, first, sha256.Sum256(obj.Signature), obj, key)
		if err != nil {
			t.Fatal(err)
		}
		record, err := decodeRevision(raw, f.Permit, 1, w.program, w.limits)
		if err != nil || !bytes.Equal(record.State, msg.Payload) || !bytes.Equal(record.Input, msg.Payload) || !bytes.Equal(record.Reply, msg.Payload) ||
			len(record.Proposals) != 1 || record.Proposals[0].Operation != receipt.Commands[0] || !bytes.Equal(record.Proposals[0].Body, msg.Payload) {
			t.Fatal("wrong record", err)
		}
		for i := range raw {
			if _, err := decodeRevision(raw[:i], f.Permit, 1, w.program, w.limits); err == nil {
				t.Fatalf("truncation %d accepted", i)
			}
		}
		if _, err := decodeRevision(append(bytes.Clone(raw), 0), f.Permit, 1, w.program, w.limits); err == nil {
			t.Fatal("trailing bytes")
		}
		if _, err := decodeRevision(raw, f.Permit, 2, w.program, w.limits); err == nil {
			t.Fatal("wrong operation revision")
		}
		clear(raw)
	}
	if _, _, err := w.Command(ctx, w.anchor, receipt.Commands[0]); err == nil {
		t.Fatal("reconciled effect was put back in pending")
	}
	msg.ID = "m2"
	second := pinnedCheckpoint(t, w, msg, f)
	if _, err := w.FreezeCheckpoint(ctx, second, f.Approval); err == nil {
		t.Fatal("genesis replay")
	}
	second.Previous = sha256.Sum256(obj.Signature)
	next, err := w.FreezeCheckpoint(ctx, second, f.Approval)
	if err != nil || next == draft {
		t.Fatal("second checkpoint", err)
	}
	if _, err := w.SignCheckpoint(ctx, second, f.Approval, next, f.Signer); err != nil {
		t.Fatal("successor", err)
	}
	if _, err := w.SignCheckpoint(ctx, first, f.Approval, draft, f.Signer); err == nil {
		t.Fatal("rollback to first checkpoint")
	}
}

func TestCheckpointAuthorization(t *testing.T) {
	ctx, seed := t.Context(), writerSeed()
	w, msg, clock, f := checkpointFixture(t, privateDir(t), seed)
	p := pinnedCheckpoint(t, w, msg, f)
	if _, err := w.FreezeCheckpoint(ctx, p, msg.Grants[0].Signature); err == nil {
		t.Fatal("transition grant became backup authority")
	}
	changed := p
	changed.Event[0] ^= 1
	if _, err := w.FreezeCheckpoint(ctx, changed, f.Approval); !errors.Is(err, ErrWriterStale) {
		t.Fatal("changed event", err)
	}
	wrong, _, _, _ := checkpointFixture(t, privateDir(t), seed)
	other := pinnedCheckpoint(t, wrong, msg, f)
	if other == p {
		t.Fatal("same event pin in another history")
	}
	if _, err := wrong.FreezeCheckpoint(ctx, p, f.Approval); err == nil {
		t.Fatal("alternate history accepted")
	}
	if _, err := w.SignCheckpoint(ctx, p, f.Approval, p.Event, f.Signer); err == nil {
		t.Fatal("signature before freeze")
	}
	draft, err := w.FreezeCheckpoint(ctx, p, f.Approval)
	if err != nil {
		t.Fatal(err)
	}
	_, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.SignCheckpoint(ctx, p, f.Approval, draft, signer); err == nil {
		t.Fatal("foreign signer")
	}
	if _, err := w.SignCheckpoint(ctx, p, f.Approval, p.Event, f.Signer); err == nil {
		t.Fatal("wrong draft")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := w.SignCheckpoint(cancelled, p, f.Approval, draft, f.Signer); !errors.Is(err, context.Canceled) {
		t.Fatal("ignored cancellation", err)
	}
	obj, err := w.SignCheckpoint(ctx, p, f.Approval, draft, f.Signer)
	if err != nil {
		t.Fatal(err)
	}
	stranger, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	head := sha256.Sum256(obj.Signature)
	if raw, err := recovery.Open(w.anchor, f.Approval, p, head, obj, stranger); err == nil || raw != nil {
		t.Fatal("unapproved reader")
	}
	if _, err := recovery.Open(w.anchor, f.Approval, p, p.Event, obj, f.Readers[0]); err == nil {
		t.Fatal("incorrect head")
	}
	obj.Ciphertext[0] ^= 1
	if _, err := recovery.Open(w.anchor, f.Approval, p, head, obj, f.Readers[0]); err == nil {
		t.Fatal("changed ciphertext")
	}
	obj.Ciphertext[0] ^= 1
	obj.Signature[len(obj.Signature)-1] ^= 1
	if _, err := recovery.Open(w.anchor, f.Approval, p, sha256.Sum256(obj.Signature), obj, f.Readers[0]); err == nil {
		t.Fatal("changed signature")
	}
	clock.Advance(40 * time.Second)
	if _, err := w.SignCheckpoint(ctx, p, f.Approval, draft, f.Signer); !errors.Is(err, policy.ErrStale) {
		t.Fatal("returned expired retry", err)
	}
}

func TestCheckpointTampering(t *testing.T) {
	for _, query := range []string{
		"UPDATE owner_checkpoint SET proposal=zeroblob(length(proposal))",
		"UPDATE owner_checkpoint SET seal=zeroblob(length(seal))",
		"UPDATE owner_checkpoint SET ciphertext=zeroblob(length(ciphertext))",
		"UPDATE owner_checkpoint SET signature=zeroblob(76)",
		"DELETE FROM owner_checkpoint",
		"DELETE FROM owner_outbox",
		"UPDATE owner_event SET state_box=zeroblob(length(state_box))",
	} {
		t.Run(query, func(t *testing.T) {
			w, msg, _, f := checkpointFixture(t, privateDir(t), writerSeed())
			p := pinnedCheckpoint(t, w, msg, f)
			draft, err := w.FreezeCheckpoint(t.Context(), p, f.Approval)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.store.db.Exec(query); err != nil {
				t.Fatal(err)
			}
			if obj, err := w.SignCheckpoint(t.Context(), p, f.Approval, draft, f.Signer); err == nil || len(obj.Signature) != 0 || len(obj.Ciphertext) != 0 {
				t.Fatal("signed or disclosed after tampering")
			}
		})
	}
}

func TestCheckpointRaces(t *testing.T) {
	w, msg, _, f := checkpointFixture(t, privateDir(t), writerSeed())
	p := pinnedCheckpoint(t, w, msg, f)
	var wg sync.WaitGroup
	objects := make([]recovery.Object, 8)
	for i := range objects {
		wg.Go(func() {
			d, err := w.FreezeCheckpoint(t.Context(), p, f.Approval)
			if err != nil {
				t.Error(err)
				return
			}
			objects[i], err = w.SignCheckpoint(t.Context(), p, f.Approval, d, f.Signer)
			if err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	for _, obj := range objects {
		if len(obj.Signature) == 0 || !bytes.Equal(obj.Signature, objects[0].Signature) || !bytes.Equal(obj.Ciphertext, objects[0].Ciphertext) {
			t.Fatal("concurrent drafts diverged")
		}
	}
}

func TestCheckpointRenewal(t *testing.T) {
	for _, rotate := range []bool{false, true} {
		ctx, seed := t.Context(), writerSeed()
		w, msg, clock, f := checkpointFixture(t, privateDir(t), seed)
		p := pinnedCheckpoint(t, w, msg, f)
		draft, err := w.FreezeCheckpoint(ctx, p, f.Approval)
		if err != nil {
			t.Fatal(err)
		}
		if rotate {
			auth := testkit.NewTransition(t, seed, w.program.Scope)
			if err := w.evaluator.Advance(ctx, auth.Successor, auth.SuccessorSignature); err != nil {
				t.Fatal(err)
			}
		} else {
			clock.Advance(40 * time.Second)
		}
		if _, err := w.SignCheckpoint(ctx, p, f.Approval, draft, f.Signer); !errors.Is(err, policy.ErrStale) {
			t.Fatal("stale policy", err)
		}
		if rotate {
			w, err = w.store.NewWriter(w.evaluator, w.program, w.limits, sha256.Sum256(seed[:]), propose)
			if err != nil {
				t.Fatal(err)
			}
			f.Permit.Head = w.anchor.Head
			f.Permit.Generation = w.anchor.Generation
			unrestricted := f.Approve(t, seed, w.anchor)
			p.Authority = unrestricted.Digest
			if _, err := w.SignCheckpoint(ctx, p, unrestricted.Approval, draft, f.Signer); err == nil {
				t.Fatal("implicit historical authorization")
			}
			wrong := p.Event
			wrong[1] ^= 1
			f.Permit.HistoricalEvent = &wrong
			incorrect := f.Approve(t, seed, w.anchor)
			p.Authority = incorrect.Digest
			if _, err := w.SignCheckpoint(ctx, p, incorrect.Approval, draft, f.Signer); err == nil {
				t.Fatal("wrong historical authorization")
			}
			f.Permit.HistoricalEvent = &p.Event
		} else {
			f.Permit.NotBefore += 40
			f.Permit.Expires += 40
		}
		narrowed := f
		narrowed.Permit.Recipients = f.Permit.Recipients[:1]
		narrowed = narrowed.Approve(t, seed, w.anchor)
		p.Authority = narrowed.Digest
		if _, err := w.SignCheckpoint(ctx, p, narrowed.Approval, draft, f.Signer); err == nil {
			t.Fatal("reused a draft for different readers")
		}
		renewed := f.Approve(t, seed, w.anchor)
		p.Authority = renewed.Digest
		again, err := w.FreezeCheckpoint(ctx, p, renewed.Approval)
		if err != nil || again != draft {
			t.Fatal("renewal changed frozen bytes", err)
		}
		obj, err := w.SignCheckpoint(ctx, p, renewed.Approval, draft, f.Signer)
		if err != nil {
			t.Fatal("authorized renewal", err)
		}
		raw, err := recovery.Open(w.anchor, renewed.Approval, p, sha256.Sum256(obj.Signature), obj, f.Readers[0])
		if err != nil {
			t.Fatal(err)
		}
		record, err := decodeRevision(raw, renewed.Permit, 1, w.program, w.limits)
		if err != nil || record.Generation != 1 || !bytes.Equal(record.Input, msg.Payload) {
			t.Fatal("lost original authority", err)
		}
	}
}

func TestCheckpointPredecessor(t *testing.T) {
	ctx := t.Context()
	w, msg, _, f := checkpointFixture(t, privateDir(t), writerSeed())
	p := pinnedCheckpoint(t, w, msg, f)
	prepare := func() recovery.Object {
		t.Helper()
		draft, err := w.FreezeCheckpoint(ctx, p, f.Approval)
		if err != nil {
			t.Fatal(err)
		}
		obj, err := w.SignCheckpoint(ctx, p, f.Approval, draft, f.Signer)
		if err != nil {
			t.Fatal(err)
		}
		return obj
	}
	obj := prepare()
	pinned := sha256.Sum256(obj.Signature)
	// Simulate rollback to the instant before a proposal was pinned. The
	// second draft is valid for this exact event, under the same signer.
	if _, err := w.store.db.Exec("DELETE FROM owner_checkpoint"); err != nil {
		t.Fatal(err)
	}
	alternate := prepare()
	if _, err := recovery.Open(w.anchor, f.Approval, p, pinned, alternate, f.Readers[0]); err == nil {
		t.Fatal("valid alternate accepted")
	}
	if _, err := w.store.db.Exec("UPDATE owner_checkpoint SET signature=?", obj.Signature); err != nil {
		t.Fatal(err)
	}
	msg.ID = "m2"
	next := pinnedCheckpoint(t, w, msg, f)
	next.Previous = pinned
	if _, err := w.FreezeCheckpoint(ctx, next, f.Approval); err == nil {
		t.Fatal("original signature paired with different ciphertext")
	}
}

func TestCheckpointLargeEvent(t *testing.T) {
	ctx, seed := t.Context(), writerSeed()
	s := mustOpen(t, privateDir(t))
	prog := OwnerProgram{Agent: ownerDigest("large"), Release: ownerDigest("release"), Schema: ownerDigest("schema"), StateBytes: 1 << 20, MaxCommands: 64, SendBinding: "send"}
	auth := testkit.NewTransition(t, seed, prog.Scope)
	w, err := s.NewWriter(auth.Evaluator, prog, auth.Limits, sha256.Sum256(seed[:]), func(context.Context, OwnerInvocation) (OwnerChange, error) {
		change := OwnerChange{NextState: bytes.Repeat([]byte{3}, 1<<20), Reply: []byte{}}
		for i := range 64 {
			change.Sends = append(change.Sends, OwnerSend{Binding: "send", Payload: bytes.Repeat([]byte{byte(i)}, 1<<14)})
		}
		return change, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	f := testkit.NewRecovery(t, seed, w.anchor, w.scope, prog.Agent, prog.Release, prog.Schema)
	msg := OwnerMessage{Sender: auth.Sender, ID: "large", Payload: bytes.Repeat([]byte{9}, 1<<18), Grants: auth.Grants}
	pin := pinnedCheckpoint(t, w, msg, f)
	draft, err := w.FreezeCheckpoint(ctx, pin, f.Approval)
	if err != nil {
		t.Fatal(err)
	}
	obj, err := w.SignCheckpoint(ctx, pin, f.Approval, draft, f.Signer)
	if err != nil || len(obj.Ciphertext) <= 2<<20 || len(obj.Signature) > recovery.MaxSignature {
		t.Fatal("large logical object", err)
	}
	raw, err := recovery.Open(w.anchor, f.Approval, pin, sha256.Sum256(obj.Signature), obj, f.Readers[1])
	if err != nil {
		t.Fatal(err)
	}
	out, err := decodeRevision(raw, f.Permit, 1, prog, auth.Limits)
	if err != nil || len(out.Proposals) != 64 || len(out.State) != 1<<20 || !bytes.Equal(out.Input, msg.Payload) ||
		out.Reply == nil || len(out.Reply) != 0 || out.Proposals[63].Body[0] != 63 {
		t.Fatal("large event changed", err)
	}
}

func TestCheckpointMalformedWatermark(t *testing.T) {
	ctx := t.Context()
	w, msg, _, f := checkpointFixture(t, privateDir(t), writerSeed())
	p := pinnedCheckpoint(t, w, msg, f)
	draft, err := w.FreezeCheckpoint(ctx, p, f.Approval)
	if err != nil {
		t.Fatal(err)
	}
	// Replace the schema in the temporary open profile to exercise a driver
	// projection even if STRICT and length checks cannot be relied on.
	if _, err := w.store.db.Exec(`ALTER TABLE owner_checkpoint RENAME TO placed;
 CREATE TABLE owner_checkpoint AS SELECT * FROM placed;
 INSERT INTO owner_checkpoint SELECT stream, zeroblob(2097152),proposal,ciphertext,seal,signature FROM placed`); err != nil {
		t.Fatal(err)
	}
	if _, err := w.SignCheckpoint(ctx, p, f.Approval, draft, f.Signer); !errors.Is(err, recovery.ErrCheckpoint) {
		t.Fatal("malformed latest revision", err)
	}
}
