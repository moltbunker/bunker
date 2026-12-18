//go:build darwin && arm64 && cgo && builder_vm && harness_fixture

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/darwinacl"
	"bunker.local/node/internal/harness"
	pb "bunker.local/node/internal/rpc/controlv1"
)

// The caller verifies the ad hoc package and creates a new, empty private
// test root. This compilation unit never ships in the CLI or desktop.
func fixtureHarness(t *testing.T) (macHarness, string) {
	t.Helper()
	work := os.Getenv("BUNKER_FIXTURE_WORK")
	bin := os.Getenv("BUNKER_FIXTURE_BIN")
	language := os.Getenv("BUNKER_FIXTURE_RECIPE")
	if !strings.HasPrefix(work, "/private/tmp/bunker-package-") || filepath.Dir(work) != "/private/tmp" ||
		!darwinacl.RuntimeDir(work) || !filepath.IsAbs(bin) ||
		!slices.Contains(harness.Languages(), language) {
		t.Fatal("missing disposable fixture")
	}
	pin := func(path string) string {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal("missing executable")
		}
		return buildHex(sha256.Sum256(raw))
	}
	// A disposable node profile, never the one shared with the Mac app.
	node, daemon := filepath.Join(work, "node"), filepath.Join(bin, "bunkerd")
	daemonPin := pin(daemon)
	a := macHarness{actor: "codex",
		control: agentControl{node},
		start: func(ctx context.Context) error {
			return startHarnessDaemon(ctx, node, daemon, daemonPin)
		},
	}
	// The node outlives a coding-agent session by design. Stop this one.
	t.Cleanup(func() {
		stop, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), 20*time.Second)
		defer cancel()
		_ = a.control.call(stop, func(ctx context.Context, c *api.Client) error {
			_, err := c.Stop(ctx, &pb.StopRequest{Header: c.Header("")})
			return err
		})
	})
	return a, language
}

func TestMacHarnessRecipes(t *testing.T) {
	a, _ := fixtureHarness(t)
	for _, actor := range []string{"claude-code", "codex"} {
		a.actor = actor
		req, ok := harness.Parse([]byte(`{"version":1,"operation":"capabilities"}`), "")
		if !ok {
			t.Fatal("invalid capability request")
		}
		caps := a.request(t.Context(), req)
		mcp := harnessCalls(t, t.Context(), a, nil)(req)
		if caps.State != "succeeded" || !slices.Equal(caps.Languages, harness.Languages()) ||
			!slices.Equal(mcp.Languages, caps.Languages) || mcp.Scope != caps.Scope {
			t.Fatal("unexpected packaged recipes", actor, caps.State, caps.Reason, caps.Languages)
		}
	}
}

func TestMacCodingAgent(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 370*time.Second)
	defer cancel()
	a, language := fixtureHarness(t)
	work := filepath.Dir(a.control.dir)
	if language == "typescript" || language == "python" {
		a.actor = "claude-code"
	}
	const id = "a1234567abcdef01"
	source, err := readPrivateBuildFile(ctx, filepath.Join(work, "source"), 65536)
	if err != nil {
		t.Fatal("fixture source unavailable")
	}
	build := harness.Request{Version: 1, ID: id, Operation: "build", Language: language, Source: string(source),
		Route: "upper", Input: "Bunker 2.0", Expected: "BUNKER 2.0"}
	job := filepath.Join(a.control.dir+".harness", a.actor, id)
	reused := darwinacl.RuntimeDir(filepath.Join(job, "build"))
	if reused {
		// Simulate the precise recovery boundary after a successful VM
		// pair and before the harness receives the build acknowledgment.
		canonical, _ := json.Marshal(build)
		state, err := json.Marshal(map[string]any{
			"ID": id, "Actor": a.actor, "Version": 1, "Phase": "building",
			"RequestPin": buildHex(sha256.Sum256([]byte(a.actor + "\n" + string(canonical)))),
			"Source":     buildHex(sha256.Sum256(source)), "Language": language, "Input": build.Input, "Expected": build.Expected, "Route": build.Route,
		})
		if err != nil || os.WriteFile(filepath.Join(job, "state.json"), state, 0600) != nil {
			t.Fatal("fixture persistence")
		}
	}
	call := harnessCalls(t, ctx, a, source)
	built := call(build)
	if built.Reply == nil || *built.Reply != build.Expected || built.Attempts != 2 {
		t.Fatal("unverified build")
	}
	if again := call(build); again.Component != built.Component || again.Receipt != built.Receipt {
		t.Fatal("replayed build")
	}
	test := harness.Request{Version: 1, ID: id, Operation: "test", Component: built.Component, Input: "A test!"}
	if trial := call(test); trial.Reply == nil || *trial.Reply != "A TEST!" {
		t.Fatal("independent test")
	}
	deploy := harness.Request{Version: 1, ID: id, Operation: "deploy", Component: built.Component}
	live := call(deploy)
	stop := harness.Request{Version: 1, ID: id, Operation: "stop", Release: live.Release}
	defer call(stop)
	if live.Reply == nil || *live.Reply != build.Expected || live.Activation == "" || live.Provider == "" ||
		live.Serving == nil || *live.Serving != 3 {
		t.Fatal("missing native evidence")
	}
	status := call(harness.Request{Version: 1, ID: id, Operation: "status"})
	if status.Activation != live.Activation || status.Release != live.Release {
		t.Fatal("status mismatch")
	}
	deploy.Operation = "resume"
	again := call(deploy)
	if again.Activation != live.Activation || again.Release != live.Release {
		t.Fatal("lost response replay")
	}
	got := call(harness.Request{Version: 1, ID: id, Operation: "query", Release: live.Release, Input: test.Input})
	if got.Reply == nil || *got.Reply != "A TEST!" || got.Provider == "" {
		t.Fatal("query mismatch")
	}
	t.Logf("%s reused=%v component=%s release=%s", language, reused, live.Component, live.Release)
}

func harnessCalls(t *testing.T, ctx context.Context, a macHarness, source []byte) func(harness.Request) harness.Result {
	t.Helper()
	client, server := io.Pipe()
	output, writer := io.Pipe()
	t.Cleanup(func() { _ = server.Close() })
	t.Cleanup(func() { _ = client.Close() })
	t.Cleanup(func() { _ = output.Close() })
	go func() { defer writer.Close(); _ = harness.Serve(ctx, client, writer, a.request) }()
	enc := json.NewEncoder(server)
	dec := json.NewDecoder(output)
	rpc := func(method string, params map[string]any, response any) {
		request := map[string]any{"jsonrpc": "2.0", "method": method, "params": params}
		if response != nil {
			request["id"] = 1
		}
		if enc.Encode(request) != nil || response != nil && dec.Decode(response) != nil {
			t.Fatal("JSON-RPC unavailable")
		}
	}
	var initialize json.RawMessage
	rpc("initialize", map[string]any{"protocolVersion": "2025-06-18"}, &initialize)
	rpc("notifications/initialized", map[string]any{}, nil)
	return func(req harness.Request) harness.Result {
		var arguments map[string]any
		raw, _ := json.Marshal(req)
		_ = json.Unmarshal(raw, &arguments)
		delete(arguments, "version")
		delete(arguments, "operation")
		var response struct {
			Result struct{ StructuredContent harness.Result }
		}
		rpc("tools/call", map[string]any{"name": "bunker_" + req.Operation, "arguments": arguments}, &response)
		r := response.Result.StructuredContent
		sanitized, _ := json.Marshal(r)
		if bytes.Contains(sanitized, []byte(filepath.Dir(a.control.dir))) || len(source) != 0 && bytes.Contains(sanitized, source) {
			t.Fatal("private detail in response")
		}
		if r.Version != 1 || r.Operation != req.Operation || r.ID != req.ID || r.State != "succeeded" {
			t.Fatalf("%s: %s %s %s", req.Operation, r.State, r.Phase, r.Reason)
		}
		return r
	}
}
