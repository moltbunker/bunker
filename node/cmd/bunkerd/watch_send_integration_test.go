//go:build integration

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bunker.local/node/internal/appclient"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/profile"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/storage"
)

func TestWatchSend(t *testing.T) {
	ctx := t.Context()
	dir := testDirectory(t)
	enroll, err := profile.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	id := watchIdentity(t, dir)
	pin := id.Public()
	db, err := storage.Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	boot := db.Generation()
	if err := db.BindPeer(ctx, pin); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(db.Shutdown(ctx), id.Close(), enroll.Close()); err != nil {
		t.Fatal(err)
	}
	provider, reader := watchIdentity(t, testDirectory(t)), watchIdentity(t, testDirectory(t))
	pair, lines := watchClaims(t, provider)
	path := filepath.Join(testDirectory(t), "claims")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := p2p.Config{Network: "research", Enabled: true, Listen: []string{"/ip4/127.0.0.1/tcp/0"}, Invited: []ed25519.PublicKey{pin}}
	remote, err := p2p.Start(ctx, provider, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	inbox := make(chan []byte, 2)
	cfg.Watch = func(_ context.Context, sender ed25519.PublicKey, raw []byte) error {
		if !bytes.Equal(sender, pin) {
			return p2p.ErrDenied
		}
		select {
		case inbox <- bytes.Clone(raw):
			return nil
		default:
			return p2p.ErrBusy
		}
	}
	host, err := p2p.Start(ctx, reader, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()

	activation := [32]byte{47}
	enc := hex.EncodeToString
	base := []string{"--profile", dir, "--reader", enc(reader.Public()) + "@" + host.Contact().Addrs[0], "--activation", enc(activation[:]), "--member", "2"}
	probe := []string{"--probe", enc(provider.Public()) + "@" + remote.Contact().Addrs[0]}
	proof := []string{"--provider", enc(provider.Public()), "--evidence", path, "--share-with", enc(reader.Public())}
	run := func(ctx context.Context, want watchResult, fail error, args ...string) {
		t.Helper()
		cmd := watchCommand()
		var out bytes.Buffer
		cmd.SilenceUsage, cmd.SilenceErrors = true, true
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(append(base, args...))
		err := cmd.ExecuteContext(ctx)
		if !errors.Is(err, fail) {
			t.Fatal("unexpected command result", err)
		}
		if fail != nil {
			if out.Len() != 0 || strings.Contains(err.Error(), dir) {
				t.Fatal("watcher error leaked input")
			}
			return
		}
		raw, err := json.Marshal(want)
		if err != nil || out.String() != string(raw)+"\n" {
			t.Fatal("unexpected command output")
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	run(canceled, watchResult{}, context.Canceled, probe...)
	run(ctx, watchResult{}, errWatchArgs, proof[:4]...)
	run(ctx, watchResult{}, errWatchArgs, append(proof[:4:4], "--share-with", enc(provider.Public()))...)
	run(ctx, watchResult{}, errWatchArgs, append(proof, probe...)...)
	run(ctx, watchResult{}, errWatchArgs, append(probe, "--profile", dir)...)
	run(ctx, watchResult{}, errWatchArgs, "--probe", enc(provider.Public())+"@/ip4/0.0.0.0/tcp/5678")
	held, err := profile.OpenExisting(dir)
	if err != nil {
		t.Fatal(err)
	}
	run(ctx, watchResult{}, profile.ErrLocked, probe...)
	if storage.CheckStoppedPeer(ctx, dir, [32]byte(provider.Public())) == nil {
		t.Fatal("wrong local peer accepted")
	}
	if err := held.Close(); err != nil {
		t.Fatal(err)
	}

	run(ctx, watchResult{Observation: "reachable"}, nil, probe...)
	if len(inbox) != 0 {
		t.Fatal("reachable probe triggered a report")
	}
	if err := remote.Close(); err != nil {
		t.Fatal(err)
	}
	run(ctx, watchResult{Observation: "unreachable", Reported: true}, nil, probe...)
	run(ctx, watchResult{Observation: "conflict", Reported: true}, nil, proof...)
	for _, evidence := range []*routing.Conflict{nil, &pair} {
		want, err := appclient.EncodeWatch(activation, 2, [32]byte(provider.Public()), evidence)
		if err != nil || len(inbox) == 0 || !bytes.Equal(want, <-inbox) {
			t.Fatal("unexpected watcher payload")
		}
	}
	if err := host.Close(); err != nil {
		t.Fatal(err)
	}
	run(ctx, watchResult{}, errWatchDelivery, proof...)
	held, err = profile.OpenExisting(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	next, err := storage.OpenExisting(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	if next.Generation() != boot+1 || next.Recovered() {
		t.Fatal("watch reports changed boot lifecycle")
	}
	if err := next.Close(); err != nil {
		t.Fatal(err)
	}
	if storage.CheckStoppedPeer(ctx, dir, [32]byte(pin)) == nil {
		t.Fatal("accepted a dirty shutdown")
	}
}
