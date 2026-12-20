//go:build darwin && cgo

package workflow

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/identity"
	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/profile"
	"bunker.local/node/internal/storage"
)

// The sender in this test deliberately bypasses the agent's typed signing
// helper. Every denial must therefore be enforced by the receiver as well.
func TestWorkflowHostRejectsInvalidSignedInput(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	subject, signer := key(t)
	f.enroll.Subject = subject
	for i, b := range f.enroll.Bindings {
		scope, err := b.Scope()
		check(t, err)
		g := policy.Grant{Network: f.enroll.Network, Audience: f.enroll.Audience, Head: f.enroll.Head,
			Generation: 1, ID: policy.Digest{byte(i + 1)}, Issuer: f.enroll.Owner, Subject: subject, NotBefore: time.Now().Unix() - 1,
			Expires: f.expiry, Permission: policy.Binding{Scope: scope, Phases: 15, Maximum: policy.Limits{InputBytes: 64, ReplyBytes: 64, WallMS: 2500}}}
		raw, err := g.Payload()
		check(t, err)
		f.enroll.Bindings[i].Grant = seal(t, f.owner, raw)
	}
	s, err := authorize(ctx, f.dir, f.enroll, wallClock{})
	check(t, err)
	original := f.call(t, 0, 1)
	valid := seal(t, signer, canonical(t, original))
	if _, err := s.inspect(ctx, original.Operation, valid); err != nil {
		t.Fatal(err)
	}
	for label, edit := range map[string]func(*Call){
		"url as target":       func(q *Call) { q.Target = "https://invalid.example" },
		"url as input":        func(q *Call) { q.Input = "https://invalid.example" },
		"repository write":    func(q *Call) { *q = f.call(t, 2, 1); q.Input = "push" },
		"unknown tool":        func(q *Call) { q.Binding = "repository-write" },
		"changed destination": func(q *Call) { q.Destination[0] ^= 1 },
		"wrong recipient":     func(q *Call) { q.Target = "different" },
		"spend":               func(q *Call) { q.AmountMicrounits = 1 },
		"grant":               func(q *Call) { q.Grant[0] ^= 1 },
		"time budget":         func(q *Call) { q.WallMS++ },
		"reply budget":        func(q *Call) { q.ReplyBytes++ },
		"input budget":        func(q *Call) { q.Input = strings.Repeat("x", 65) },
		"expired":             func(q *Call) { q.Expires = time.Now().Unix() },
		"grant overrun":       func(q *Call) { q.Expires++ },
		"wrong operation":     func(q *Call) { q.Operation[1]++ },
		"other node":          func(q *Call) { q.Audience, _ = key(t) },
	} {
		q := original
		edit(&q)
		packet := seal(t, signer, canonical(t, q))
		if _, err := s.inspect(ctx, original.Operation, packet); err != ErrDenied {
			t.Fatal("authorized", label, err)
		}
	}
	if strings.Contains(fmt.Sprintf("%+v %#v", original, Status{Reply: []byte(privateMarker)}), privateMarker) {
		t.Fatal("private input reflected")
	}
}

func (f *fixture) open(t *testing.T) (*Service, *storage.Store, identity.Owner) {
	t.Helper()
	lock, err := profile.OpenExisting(f.dir)
	check(t, err)
	t.Cleanup(func() { lock.Close() })
	store, err := storage.OpenExisting(t.Context(), f.dir)
	check(t, err)
	t.Cleanup(func() { store.Close() })
	owner, err := identity.PinOwner(f.enroll.Network, hex.EncodeToString(f.enroll.Owner[:]))
	check(t, err)
	service, err := Open(t.Context(), f.dir, store, owner, f.enroll.Audience, f.pin)
	check(t, err)
	return service, store, owner
}

func TestWorkflowEnrollmentAndReceiptChecks(t *testing.T) {
	f := newFixture(t)
	s, db, owner := f.open(t)
	ctx := t.Context()
	bad := f.pin
	bad[0] ^= 1
	if _, err := Open(ctx, f.dir, db, owner, f.enroll.Audience, bad); err != ErrDenied {
		t.Fatal("changed enrollment pin")
	}
	check(t, os.Chmod(filepath.Join(f.dir, "workflow.key"), 0644))
	if _, err := Open(ctx, f.dir, db, owner, f.enroll.Audience, f.pin); err != ErrDenied {
		t.Fatal("exposed journal key")
	}
	q := f.call(t, 0, 1)
	raw := f.signed(t, q)
	op, err := s.inspect(ctx, q.Operation, raw)
	check(t, err)
	wire := canonical(t, Dispatch{"bunker/workflow-dispatch", 1, raw, nil})
	receipt := Completion{"bunker/workflow-completion", 1, sha256.Sum256(wire), []byte("ok")}
	encode := func(c Completion) []byte { return seal(t, f.receipt[Model], canonical(t, c)) }
	if _, err := op.completion(wire, encode(receipt)); err != nil {
		t.Fatal(err)
	}
	if _, err := op.completion(wire, seal(t, f.receipt[Email], canonical(t, receipt))); err != ErrDenied {
		t.Fatal("wrong issuer")
	}
	if _, err := op.completion(append(wire, 0), encode(receipt)); err != ErrDenied {
		t.Fatal("wrong dispatch")
	}
	receipt.Reply = bytes.Repeat([]byte{1}, 65)
	if _, err := op.completion(wire, encode(receipt)); err != ErrDenied {
		t.Fatal("reply budget ignored")
	}
}

// Use a real local TLS socket. Keep the approved peer alive but withhold
// its reply to observe the claim through cancellation and reconciliation.
func TestWorkflowTransportBoundaries(t *testing.T) {
	f := newFixture(t)
	s, _, _ := f.open(t)
	ctx := t.Context()
	q := f.call(t, 0, 8)
	packet := f.signed(t, q)
	cancelled, stop := context.WithCancel(ctx)
	stop()
	if _, err := s.Do(cancelled, "submit", q.Operation, packet); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	state, err := s.Do(ctx, "submit", q.Operation, packet)
	if err != nil || state.Phase != Queued {
		t.Fatal("queue", err)
	}
	path := filepath.Join(f.dir, Model+".sock")
	listener, err := net.Listen("unix", path)
	check(t, err)
	defer listener.Close()
	check(t, os.Chmod(path, 0600))
	received := make(chan []byte, 1)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		for _, cert := range []tls.Certificate{f.cert[Email], f.cert[Model]} {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			if conn.SetDeadline(time.Now().Add(4*time.Second)) != nil {
				return
			}
			pipe := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
			var length uint32
			if binary.Read(pipe, binary.BigEndian, &length) != nil {
				continue
			}
			if length == 0 || length > 40960 {
				return
			}
			raw := make([]byte, length)
			if _, err := io.ReadFull(pipe, raw); err != nil {
				return
			}
			received <- raw
			var extra [1]byte
			_, _ = pipe.Read(extra[:])
		}
	}()
	if _, err := s.Do(ctx, "dispatch", q.Operation, nil); err != ErrDenied {
		t.Fatal("foreign certificate accepted", err)
	}
	if state, err := s.Do(ctx, "status", q.Operation, nil); err != nil || state.Phase != Queued {
		t.Fatal("connection failure consumed request")
	}
	delivery, cancel := context.WithCancel(ctx)
	defer cancel()
	ended := make(chan Status, 1)
	go func() { out, _ := s.Do(delivery, "dispatch", q.Operation, nil); ended <- out }()
	var raw []byte
	select {
	case raw = <-received:
	case <-time.After(4 * time.Second):
		t.Fatal("no authorized dispatch")
	}
	if !bytes.Equal(raw, canonical(t, Dispatch{"bunker/workflow-dispatch", 1, packet, nil})) {
		t.Fatal("unexpected framing or changed request")
	}
	if _, err := VerifyDelivery(ctx, f.enroll, Model, raw, wallClock{}); err != nil {
		t.Fatal(err)
	}
	if state, err := s.Do(ctx, "dispatch", q.Operation, nil); err != nil || state.Phase != Uncertain {
		t.Fatal("attempt replayed", err)
	}
	cancel()
	select {
	case out := <-ended:
		if out.Phase != Uncertain {
			t.Fatal("lost claim on cancel")
		}
	case <-time.After(time.Second):
		t.Fatal("blocked on cancellation")
	}
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("transport still open")
	}
	body := canonical(t, Completion{"bunker/workflow-completion", 1, sha256.Sum256(raw), []byte("confirmed")})
	proof := seal(t, f.receipt[Model], body)
	results := make(chan Status, 2)
	for range 2 {
		go func() { v, _ := s.Do(ctx, "reconcile", q.Operation, proof); results <- v }()
	}
	for range 2 {
		out := <-results
		if out.Phase != Completed || string(out.Reply) != "confirmed" {
			t.Fatal("concurrent recovery lost receipt")
		}
	}
}
