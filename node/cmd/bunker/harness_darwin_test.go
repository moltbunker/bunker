//go:build darwin && arm64 && cgo && builder_vm

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/harness"
	"bunker.local/node/internal/profile"
	pb "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/storage"
	"bunker.local/node/internal/testkit"
)

func TestHarnessInput(t *testing.T) {
	build := `{"operation_id":"abcdef0123456789","language":"rust","route":"upper","input":"a","expected":"A","source":"public"}`
	req, ok := harness.Parse([]byte(build), "bunker_build")
	if !ok || req.Version != 1 || req.Language != "rust" {
		t.Fatal("valid MCP input rejected")
	}
	cli := `{"version":1,"operation":"build",` + build[1:]
	if req2, ok := harness.Parse([]byte(cli), ""); !ok || req2 != req {
		t.Fatal("inconsistent CLI request")
	}
	for _, language := range harness.Languages() {
		call := strings.Replace(build, "rust", language, 1)
		got, valid := harness.Parse([]byte(call), "bunker_build")
		plain, accepted := harness.Parse([]byte(strings.Replace(cli, "rust", language, 1)), "")
		if !valid || !accepted || got.Language != language || got != plain {
			t.Errorf("inconsistent recipe request for %s", language)
		}
	}
	for _, input := range []string{
		strings.Replace(cli, `"a"`, `"\ud800"`, 1),
		strings.Replace(cli, `"a"`, `null`, 1),
		strings.Replace(cli, "abcdef0123456789", "../../../../..", 1),
		strings.Replace(cli, "upper", "../a", 1),
		strings.Replace(cli, "public", strings.Repeat("x", 65537), 1),
		strings.Replace(cli, "public", `\u0000`, 1),
		strings.Replace(cli, "rust", "ruby", 1),
		strings.Replace(cli, `"a"`, `"`+strings.Repeat("é", 513)+`"`, 1),
		`{"version":1,` + cli[1:],
		`{"path":"/tmp",` + cli[1:],
		`{"version":1,"operation":"deploy","operation_id":"abcdef0123456789","component_sha256":"abcd"}`,
	} {
		if _, ok := harness.Parse([]byte(input), ""); ok {
			t.Fatal("invalid agent input accepted")
		}
	}
}

func startHarnessNode(t *testing.T, dir string, cfg api.Config) {
	t.Helper()
	p, err := profile.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	db, err := storage.Open(t.Context(), p.Dir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	pin, err := db.PeerPin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if pin == nil {
		pin = testkit.NewSigner(t).Public
	}
	if err := db.BindPeer(t.Context(), pin); err != nil {
		t.Fatal(err)
	}
	cfg.Dir, cfg.State, cfg.Agents = p.Dir(), db, projectHost{}
	server, err := api.Start(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(ctx); err != nil {
			t.Error(err)
		}
	})
}

func TestHarnessScopedBootstrap(t *testing.T) {
	node := projectNodeDir(t)
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	if err := startHarnessDaemon(ctx, node, "", ""); err == nil {
		t.Fatal("missing socket bypassed daemon verification")
	}
	path := filepath.Join(node, "control.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if os.Chmod(path, 0600) != nil || os.WriteFile(filepath.Join(node, "control-cli.key"), bytes.Repeat([]byte{77}, 32), 0600) != nil {
		t.Fatal("creating synthetic endpoint")
	}
	if err := startHarnessDaemon(ctx, node, "", ""); err != nil || ctx.Err() != nil {
		t.Fatal("bootstrap probed or tried to replace an unresponsive listener")
	}
	if err := listener.SetDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if conn, err := listener.Accept(); err == nil {
		conn.Close()
		t.Fatal("launcher made a preflight connection")
	} else if !os.IsTimeout(err) {
		t.Fatal(err)
	}
	if os.Chmod(path, 0644) != nil || api.ControlSocketAbsent(node) {
		t.Fatal("unsafe socket counted as absent")
	}
}

func TestHarnessUpgrade(t *testing.T) {
	for _, test := range []struct {
		config *api.HarnessConfig
		reason string
	}{
		{nil, "check_scope_or_upgrade_daemon"},
		{&api.HarnessConfig{}, "upgrade_daemon"},
	} {
		t.Run(test.reason, func(t *testing.T) {
			node := projectNodeDir(t)
			startHarnessNode(t, node, api.Config{Harness: test.config})
			a := macHarness{actor: "codex", control: agentControl{node}, start: func(ctx context.Context) error {
				return startHarnessDaemon(ctx, node, "", "")
			}}
			for _, req := range []harness.Request{
				{Version: 1, Operation: "capabilities"},
				{Version: 1, Operation: "build", ID: "abcdef0123456789", Language: "rust", Route: "upper", Source: "public", Input: "a", Expected: "A"},
			} {
				r := a.request(t.Context(), req)
				if r.State != "denied" || r.Reason != test.reason || r.ID != req.ID || r.Attempts != 0 || len(r.Languages) != 0 {
					t.Fatalf("unexpected %s refusal %q %q", req.Operation, r.State, r.Reason)
				}
			}
		})
	}
}

func TestHarnessJournal(t *testing.T) {
	node, dir := projectNodeDir(t), projectNodeDir(t)
	ctx := t.Context()
	a := macHarness{actor: "codex", control: agentControl{node}, start: func(context.Context) error { return errNodeOffline }}
	caps := harness.Request{Version: 1, Operation: "capabilities"}
	if r := a.request(ctx, caps); r.Reason != "node_unavailable" || r.State != "denied" || len(r.Languages) != 0 {
		t.Fatal("reported local recipes while offline")
	}
	a.start = func(context.Context) error { return nil }
	var decisions, measurements atomic.Int32
	cfg := api.Config{
		Diagnostics: func(context.Context) (*pb.DiagnosticsReply, error) {
			measurements.Add(1)
			return &pb.DiagnosticsReply{Recipes: []string{"c", "rust"}}, nil
		},
		Harness: &api.HarnessConfig{Root: dir, Consent: func(context.Context, string) bool { decisions.Add(1); return false }},
	}
	build := harness.Request{Version: 1, ID: "abcdef0123456789", Operation: "build", Language: "go", Input: "a", Expected: "A", Source: "public", Route: "upper"}
	t.Run("denied", func(t *testing.T) {
		startHarnessNode(t, node, cfg)
		if r := a.request(ctx, caps); r.State != "succeeded" || !slices.Equal(r.Languages, []string{"c", "rust"}) {
			t.Fatal("missing recipes", r.Reason)
		}
		if r := a.request(ctx, build); r.Reason != "recipe_unavailable" || r.Attempts != 0 {
			t.Fatal("unavailable recipe spent an attempt", r.Reason)
		}
		build.Language = "rust"
		if r := a.request(ctx, build); r.Reason != "approval_denied" || decisions.Load() != 1 || r.Attempts != 0 {
			t.Fatal("expected approval denial", r.Reason)
		}
	})
	// Simulate the original launcher journal for an exhausted operation.
	raw, _ := json.Marshal(build)
	pin := buildHex(sha256.Sum256([]byte(a.actor + "\n" + string(raw))))
	job := filepath.Join(dir, a.actor, build.ID)
	data, _ := json.Marshal(map[string]any{"ID": build.ID, "Actor": a.actor, "Phase": "failed", "RequestPin": pin, "Version": 1})
	if os.Mkdir(job, 0700) != nil || os.WriteFile(filepath.Join(job, "state.json"), data, 0600) != nil {
		t.Fatal("write original journal")
	}
	t.Run("restart", func(t *testing.T) {
		startHarnessNode(t, node, cfg)
		before := measurements.Load()
		if r := a.request(ctx, build); r.State != "failed" || r.Attempts != 2 {
			t.Fatal("replayed failed build", r.Reason)
		}
		build.Expected = "B"
		if r := a.request(ctx, build); r.Reason != "operation_conflict" {
			t.Fatal("conflicting retry", r.Reason)
		}
		a.actor = "claude-code"
		if r := a.request(ctx, harness.Request{Version: 1, Operation: "status", ID: build.ID}); r.Reason != "unknown_operation" {
			t.Fatal("wrong actor", r.Reason)
		}
		if measurements.Load() != before || decisions.Load() != 1 {
			t.Fatal("replay attempted discovery or consent")
		}
	})
}

func TestHarnessMCP(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	reader, client := io.Pipe()
	output, writer := io.Pipe()
	defer output.Close()
	defer reader.Close()
	done := make(chan error, 1)
	go func() {
		done <- harness.Serve(ctx, reader, writer, func(ctx context.Context, r harness.Request) harness.Result {
			<-ctx.Done()
			return harness.Result{Version: 1, Operation: r.Operation, State: "cancelled"}
		})
		writer.Close()
	}()
	send := func(line string) {
		if _, err := io.WriteString(client, line+"\n"); err != nil {
			t.Fatal(err)
		}
	}
	decoder := json.NewDecoder(output)
	expect := func(fragment string) {
		var response json.RawMessage
		if decoder.Decode(&response) != nil || !bytes.Contains(response, []byte(fragment)) {
			t.Fatalf("expected %s", fragment)
		}
	}
	send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	expect("bunker-local")
	send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	send(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	expect("bunker_deploy")
	send(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"bunker_build","arguments":{"path":"/tmp"}}}`)
	expect("-32602")
	send(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"bunker_capabilities","arguments":{}}}`)
	send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":4}}`)
	expect("cancelled")
	client.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
