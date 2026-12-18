package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/profile"
	v1 "bunker.local/node/internal/rpc/controlv1"
)

type providerReady chan string

func (ready providerReady) Write(p []byte) (int, error) {
	ready <- strings.TrimSuffix(string(p), "\n")
	return len(p), nil
}

func TestProviderControlMaintenance(t *testing.T) {
	if !profile.ManagedLimitsSupported {
		t.Skip("no managed limits on this platform")
	}
	dir := filepath.Join(testDirectory(t), "local-node")
	call := func(action, preset, revision string) *v1.ProviderControlReply {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		ready, done := make(providerReady, 1), make(chan error, 1)
		go func() { done <- serveProviderControl(ctx, dir, ready) }()
		var temp string
		select {
		case temp = <-ready:
		case err := <-done:
			t.Fatal("maintenance did not start", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		if temp == dir || !strings.HasPrefix(filepath.Base(temp), "bunker-maint-") {
			t.Fatal("not a disposable endpoint")
		}
		role := "lifecycle"
		if action == "read" {
			role = "desktop"
		}
		c, err := api.Dial(ctx, temp, role)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if action == "read" {
			if _, err := c.GetStatus(ctx, &v1.StatusRequest{Header: c.Header("")}); err == nil {
				t.Fatal("maintenance answered unrelated status request")
			}
		}
		// A brand new disposable database has its first boot generation.
		r, err := c.ProviderControl(ctx, &v1.ProviderControlRequest{Header: c.Header(""), Generation: 1, Action: action, Preset: preset, Revision: revision})
		if err != nil {
			t.Fatal("provider control failed", action, err)
		}
		select {
		case err := <-done:
			if err != nil {
				t.Fatal("shutdown", err)
			}
		case <-ctx.Done():
			t.Fatal("did not exit after one call")
		}
		if _, err := os.Lstat(temp); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("left maintenance state behind")
		}
		return r
	}
	initial := call("read", "", "")
	if initial.State != "ready" || initial.Preset != "unset" {
		t.Fatal("initial limits")
	}
	if r := call("check", "", ""); r.State != "installation" {
		t.Fatal("unpinned build accepted")
	}
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("diagnostics initialized the target")
	}
	saved := call("save", "local", initial.Revision)
	if saved.State != "ready" || saved.Preset != "local" || saved.Revision == initial.Revision {
		t.Fatal("save failed")
	}
	if r := call("save", "paused", initial.Revision); r.State != "limits_conflict" {
		t.Fatal("stale revision accepted")
	}
	if r := call("read", "", ""); r.Revision != saved.Revision || r.Preset != "local" {
		t.Fatal("lost settings across boots")
	}
	contents, err := os.ReadDir(dir)
	if err != nil || len(contents) != 1 || contents[0].Name() != "node.toml" {
		t.Fatal("maintenance created node state in target")
	}
	lock, err := profile.OpenExisting(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if r := call("save", "paused", saved.Revision); r.State != "profile_busy" {
		t.Fatal("wrote locked profile")
	}
	active := providerHandler(dir, false)
	for _, action := range []string{"read", "save"} {
		r, err := active(t.Context(), &v1.ProviderControlRequest{Action: action})
		if err != nil || r.State != "profile_busy" {
			t.Fatal("active daemon allowed settings change")
		}
	}
}

func TestProviderControlCancelledBoot(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ready, done := make(providerReady, 1), make(chan error, 1)
	dir := filepath.Join(testDirectory(t), "local-node")
	go func() { done <- serveProviderControl(ctx, dir, ready) }()
	select {
	case temp := <-ready:
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
		case <-time.After(4 * time.Second):
			t.Fatal("did not stop after cancellation")
		}
		if _, err := os.Lstat(temp); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("did not clean up")
		}
	case err := <-done:
		t.Fatal("maintenance did not start", err)
	case <-time.After(5 * time.Second):
		t.Fatal("startup timeout")
	}
}
