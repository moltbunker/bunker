//go:build darwin && arm64 && cgo

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/profile"
	v1 "bunker.local/node/internal/rpc/controlv1"
)

func TestOwnerSelection(t *testing.T) {
	f := newAgentFixture(t)
	base := filepath.Dir(f.profile)
	path := filepath.Join(base, "owner", "owner.vault")
	s := &ownerService{profile: f.profile, opened: make(map[[32]byte]ownerSelection)}
	q := &v1.OpenOwnerRequest{Action: v1.OpenOwnerRequest_ACTION_SETUP}
	if _, _, err := s.selection(q); err == nil {
		t.Fatal("inferred a home from a nonstandard profile")
	}
	s.profile = profile.DefaultDir(base)
	if p, a, err := s.selection(q); err != nil || p != filepath.Join(base, ".bunker-owner", "owner.vault") || a != "init-new" {
		t.Fatal("default setup", err)
	}
	s.profile = f.profile
	q.Action = v1.OpenOwnerRequest_ACTION_CREATE
	for _, bad := range []string{"relative/owner.vault", base + "/../owner.vault", base + "/bad\nname/owner.vault", f.profile + "/owner/owner.vault", base + "/owner.vault", base + "/new/other.vault"} {
		q.Selection = bad
		if _, _, err := s.selection(q); err == nil {
			t.Fatalf("allowed %q", bad)
		}
	}
	q.Selection = path
	s.prompt = func(ctx context.Context, args ...string) ([]byte, error) {
		if !slices.Equal(args, []string{"init-new", path}) {
			t.Fatal("incorrect creation arguments")
		}
		if _, err := s.Open(ctx, q); !errors.Is(err, api.ErrAgentBusy) {
			t.Fatal("overlapping prompt", err)
		}
		return nil, api.ErrOwnerCancelled
	}
	if _, err := s.Open(t.Context(), q); !errors.Is(err, api.ErrOwnerCancelled) || exists(t, filepath.Dir(path)) {
		t.Fatal("cancelled creation", err)
	}
	if err := os.Mkdir(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.selection(q); err == nil {
		t.Fatal("explicit create reused an existing directory")
	}
	q.Action = v1.OpenOwnerRequest_ACTION_OPEN
	if _, _, err := s.selection(q); err == nil {
		t.Fatal("missing vault")
	}
	if err := os.Symlink(filepath.Join(f.build, "agent.wasm"), path); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.selection(q); err == nil {
		t.Fatal("vault symlink")
	}
}

func TestOwnerBoundRelease(t *testing.T) {
	f := newAgentFixture(t)
	h := f.open(t)
	a, payload := f.prepare(t, h, f.request("owner-release", 600))
	path := filepath.Join(filepath.Dir(f.profile), "owner", "owner.vault")
	if err := os.Mkdir(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("test vault"), 0600); err != nil {
		t.Fatal(err)
	}
	s := &ownerService{profile: f.profile, opened: make(map[[32]byte]ownerSelection)}
	open := &v1.OpenOwnerRequest{Action: v1.OpenOwnerRequest_ACTION_OPEN, Selection: path}
	q := &v1.OwnerAgentRequest{Agent: a.Id, Release: a.Release, Owner: f.owner, Decision: f.component[:]}
	ctx := t.Context()
	calls := 0
	cancel := true
	s.prompt = func(_ context.Context, args ...string) ([]byte, error) {
		calls++
		if slices.Equal(args, []string{"public-key", path}) {
			return f.owner, nil
		}
		if !slices.Equal(args, []string{"approve-wasm", path, hex.EncodeToString(f.owner), hex.EncodeToString(a.Release), hex.EncodeToString(f.component[:]), hex.EncodeToString(payload)}) {
			t.Fatal("prompt was not bound to the exact release")
		}
		if cancel {
			return nil, api.ErrOwnerCancelled
		}
		return f.seal(t, f.key, payload), nil
	}
	if _, err := s.ApproveRelease(ctx, h, q); !errors.Is(err, api.ErrOwnerRefused) || calls != 0 {
		t.Fatal("unselected owner", err)
	}
	if key, err := s.Open(ctx, open); err != nil || !bytes.Equal(key[:], f.owner) {
		t.Fatal("opening owner", err)
	}
	if _, err := s.ApproveActivation(ctx, h, q); err == nil || calls != 1 {
		t.Fatal("unsigned activation")
	}
	for _, field := range []*[]byte{&q.Agent, &q.Owner, &q.Release, &q.Decision} {
		old := *field
		*field = bytes.Repeat([]byte{7}, 32)
		if _, err := s.ApproveRelease(ctx, h, q); err == nil || calls != 1 {
			t.Fatal("mismatched release reached signer")
		}
		*field = old
	}
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("replacement"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApproveRelease(ctx, h, q); !errors.Is(err, api.ErrOwnerRefused) || calls != 1 {
		t.Fatal("accepted replaced selection", err)
	}
	if _, err := s.Open(ctx, open); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApproveRelease(ctx, h, q); !errors.Is(err, api.ErrOwnerCancelled) || calls != 3 || agentState(t, h, a.Id) != v1.Agent_STATE_PREPARED {
		t.Fatal("cancelled release", err)
	}
	cancel = false
	if _, err := s.ApproveRelease(ctx, h, q); err != nil || calls != 4 {
		t.Fatal("release", err)
	}
	clear(s.opened)
	if _, err := s.ApproveRelease(ctx, h, q); err != nil || calls != 4 {
		t.Fatal("lost response asked for another signature", err)
	}
}
