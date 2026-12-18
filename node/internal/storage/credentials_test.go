package storage

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
)

func TestControlEnrollmentPreservesCaller(t *testing.T) {
	s := mustOpen(t, privateDir(t))
	ctx := t.Context()
	want := ControlPins{CLI: sha256.Sum256([]byte("disposable cli")), Desktop: sha256.Sum256([]byte("disposable desktop"))}
	if p, required, err := s.ControlEnrollment(ctx); err != nil || required || p != (ControlPins{}) {
		t.Fatal("fresh profile should allow enrollment")
	}
	caller := "cli-" + hex.EncodeToString(want.CLI[:])
	if _, err := s.BeginIntent(ctx, caller, "id", sha256.Sum256([]byte("plan")), testApproval); err != nil {
		t.Fatal(err)
	}
	if p, required, err := s.ControlEnrollment(ctx); err != nil || !required || p != (ControlPins{}) {
		t.Fatal("older profile allowed a replacement cli key")
	}
	changed := want
	changed.CLI = sha256.Sum256([]byte("replacement"))
	if !errors.Is(s.BindControl(ctx, changed), ErrState) {
		t.Fatal("orphaned an existing caller")
	}
	if err := s.BindControl(ctx, want); err != nil {
		t.Fatal(err)
	}
	if p, required, err := s.ControlEnrollment(ctx); err != nil || !required || p != want {
		t.Fatal("lost caller binding")
	}
	if !errors.Is(s.BindControl(ctx, changed), ErrState) {
		t.Fatal("replaced a pinned cli key")
	}
	withLifecycle := want
	withLifecycle.Lifecycle = want.Desktop
	if !errors.Is(s.BindControl(ctx, withLifecycle), ErrState) {
		t.Fatal("reused a credential for another role")
	}
	withLifecycle.Lifecycle = sha256.Sum256([]byte("optional role"))
	if s.BindControl(ctx, withLifecycle) != nil || s.BindControl(ctx, want) != nil {
		t.Fatal("could not enable then disable optional lifecycle controls")
	}
	if p, required, err := s.ControlEnrollment(ctx); err != nil || !required || p != withLifecycle {
		t.Fatal("disabling a role discarded its pin")
	}
}
