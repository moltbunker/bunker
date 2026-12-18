//go:build darwin && arm64 && cgo

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/profile"
	v1 "bunker.local/node/internal/rpc/controlv1"
)

func TestRecoveryKitSelection(t *testing.T) {
	home := testDirectory(t)
	s := &ownerService{profile: profile.DefaultDir(home)}
	q := &v1.RecoveryKitRequest{Action: v1.RecoveryKitRequest_ACTION_CHECK}
	path := filepath.Join(home, ".bunker-owner", "owner.vault")
	if _, _, _, err := s.recoveryTarget(q); err == nil {
		t.Fatal("missing vault accepted")
	}
	if _, err := os.Lstat(filepath.Dir(path)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("checked kit created a directory")
	}
	q.Action = v1.RecoveryKitRequest_ACTION_RESTORE
	got, action, prior, err := s.recoveryTarget(q)
	if err != nil || got != path || action != "kit-restore" || prior != nil {
		t.Fatal("restore selection", err)
	}
	if err := os.WriteFile(path, []byte("synthetic"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := s.recoveryTarget(q); err == nil {
		t.Fatal("restore could overwrite an existing vault")
	}
	for kind, want := range map[v1.RecoveryKitRequest_Action]string{v1.RecoveryKitRequest_ACTION_CHECK: "kit-check", v1.RecoveryKitRequest_ACTION_MAKE: "kit-make"} {
		q.Action = kind
		got, action, prior, err := s.recoveryTarget(q)
		if err != nil || got != path || action != want || prior == nil {
			t.Fatal("invalid owner selection", err)
		}
	}
	s.busy.Lock()
	if _, err := s.Recover(t.Context(), q, nil); !errors.Is(err, api.ErrAgentBusy) {
		t.Fatal("concurrent prompt allowed")
	}
	s.busy.Unlock()
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.Recover(cancelled, q, nil); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled prompt allowed")
	}
	alias := filepath.Join(home, "alias")
	if err := os.Symlink(filepath.Dir(path), alias); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{filepath.Join(alias, "owner.vault"), filepath.Join(s.profile, "owner.vault"), filepath.Join(home, "other"), "relative/owner.vault"} {
		q.Selection = bad
		if _, _, _, err := s.recoveryTarget(q); err == nil {
			t.Fatal("invalid path accepted")
		}
	}
}
