//go:build darwin && arm64 && cgo && builder_vm

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/harness"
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

func TestHarnessJournal(t *testing.T) {
	dir, err := os.MkdirTemp("/private/tmp", "bunker-harness-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	ctx := t.Context()
	node := projectNodeDir(t)
	a := macHarness{actor: "codex", root: dir, control: agentControl{node},
		start:   func(context.Context) error { return errNodeOffline },
		consent: func(string) bool { t.Fatal("unexpected consent"); return false }}
	caps := harness.Request{Version: 1, Operation: "capabilities"}
	if r := a.request(ctx, caps); r.Reason != "node_unavailable" || r.State != "denied" || len(r.Languages) != 0 {
		t.Fatal("reported local recipes while offline")
	}
	startAuthoringNode(t, node, nil, "c", "rust")
	a.start = func(context.Context) error { return nil }
	if r := a.request(ctx, caps); r.State != "succeeded" || !slices.Equal(r.Languages, []string{"c", "rust"}) {
		t.Fatal("did not use daemon recipe availability")
	}
	build := harness.Request{Version: 1, ID: "abcdef0123456789", Operation: "build", Language: "go", Input: "a", Expected: "A", Source: "public", Route: "upper"}
	if r := a.request(ctx, build); r.Reason != "recipe_unavailable" || r.Attempts != 0 {
		t.Fatal("unavailable recipe spent an attempt")
	}
	build.Language = "rust"
	gotConsent := false
	a.consent = func(string) bool { gotConsent = true; return false }
	if r := a.request(ctx, build); r.Reason != "approval_denied" || !gotConsent || r.Attempts != 0 {
		t.Fatalf("expected denial before build, got %s", r.Reason)
	}
	gotConsent = false
	raw, _ := json.Marshal(build)
	j := harnessJob{adapter: &a, Version: 1, ID: build.ID, Actor: a.actor, RequestPin: harnessHash(a.actor + "\n" + string(raw))}
	if os.Mkdir(j.path(), 0700) != nil || j.save("failed") != nil {
		t.Fatal("save")
	}
	a.start = func(context.Context) error { t.Fatal("replayed job queried the current kit"); return errNodeOffline }
	if r := a.request(ctx, build); r.State != "failed" || r.Attempts != 2 {
		t.Fatal("replayed failed build")
	}
	build.Expected = "B"
	if r := a.request(ctx, build); r.Reason != "operation_conflict" || gotConsent {
		t.Fatal("conflicting retry")
	}
	a.actor = "claude-code"
	if r := a.request(ctx, build); r.Reason != "journal_unavailable" || gotConsent {
		t.Fatal("wrong actor")
	}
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
