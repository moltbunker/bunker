package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/creations"
	"bunker.local/node/internal/harness"
)

func TestCreationsMCP(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("BUNKER_CREATIONS_PORT", "14310")
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	in, send := io.Pipe()
	read, out := io.Pipe()
	defer read.Close()
	defer send.Close()
	defer in.Close()
	done := make(chan error, 1)
	go func() {
		defer out.Close()
		cmd := creationsMCPCommand()
		cmd.SetIn(in)
		cmd.SetOut(out)
		cmd.SetArgs([]string{})
		done <- cmd.ExecuteContext(ctx)
	}()
	decoder := json.NewDecoder(read)
	rpc := func(method, params string) string {
		t.Helper()
		if _, err := fmt.Fprintf(send, `{"jsonrpc":"2.0","id":1,"method":%q,"params":%s}`+"\n", method, params); err != nil {
			t.Fatal(err)
		}
		var row json.RawMessage
		if err := decoder.Decode(&row); err != nil {
			t.Fatal(err)
		}
		return string(row)
	}
	if !strings.Contains(rpc("initialize", `{"protocolVersion":"2025-06-18"}`), "bunker-local") {
		t.Fatal("server unavailable")
	}
	if _, err := io.WriteString(send, `{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n"); err != nil {
		t.Fatal(err)
	}
	listing := rpc("tools/list", "{}")
	if strings.Contains(listing, "bunker_build") || strings.Count(listing, `"name":"bunker_creations_`) != 9 {
		t.Fatal("unexpected tools")
	}
	call := func(name, args string) string {
		t.Helper()
		return rpc("tools/call", fmt.Sprintf(`{"name":"bunker_creations_%s","arguments":%s}`, name, args))
	}
	for _, args := range []string{`{"actor":"codex"}`, `{"version":1}`, `{"action":"discard"}`, `{"privateKey":"forbidden"}`, `{"home":"/"}`, `null`} {
		if !strings.Contains(call("drafts", args), "-32602") {
			t.Fatal("accepted injected parameter")
		}
	}
	if !strings.Contains(rpc("tools/call", `{"name":"bunker_capabilities"}`), "-32602") {
		t.Fatal("daemon dispatch exposed")
	}
	if !strings.Contains(call("prepare", `{"name":"Nova","symbol":"NV","symbol":"XX"}`), "-32600") {
		t.Fatal("duplicate key accepted")
	}
	for _, action := range []string{"launch", "launch_status"} {
		if !strings.Contains(listing, "bunker_creations_"+action) || !strings.Contains(call(action, `{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","account":"0x1111111111111111111111111111111111111111","origin":"https://example.org"}`), "-32602") {
			t.Fatal("launcher must be operator-selected")
		}
	}
	if !strings.Contains(call("claim", `{"account":"0x0","poolId":"0x0"}`), "-32602") {
		t.Fatal("invalid claim accepted")
	}
	if !strings.Contains(call("discard", `{}`), "-32602") {
		t.Fatal("unregistered action accepted")
	}

	result := func(action, args string) creations.Result {
		t.Helper()
		row := call(action, args)
		var reply struct {
			Result struct {
				StructuredContent creations.Result
				Content           []struct{ Text string }
				IsError           bool
			}
		}
		if json.Unmarshal([]byte(row), &reply) != nil || reply.Result.IsError || len(reply.Result.Content) != 1 {
			t.Fatalf("missing %s result", action)
		}
		r := reply.Result.StructuredContent
		encoded, _ := json.Marshal(r)
		if r.Action != action || string(encoded) != reply.Result.Content[0].Text || strings.Contains(row, home) {
			t.Fatal("inconsistent or private MCP response")
		}
		return r
	}
	draft := result("prepare", `{"name":"Nova","symbol":"NV","agent":"3-stars","category":"Research"}`)
	if len(draft.Drafts) != 1 || !strings.HasPrefix(draft.ReviewURL, "http://127.0.0.1:14310/#/create?draft=") {
		t.Fatal("missing local draft review")
	}
	id := draft.Drafts[0].ID
	if rows := result("drafts", "{}").Drafts; len(rows) != 1 || rows[0].ID != id {
		t.Fatal("draft not saved")
	}
	if result("resume", fmt.Sprintf(`{"id":%q}`, id)).ReviewURL != draft.ReviewURL {
		t.Fatal("changed review after resume")
	}
	if !strings.Contains(call("resume", `{"id":"00000000000000000000000000000000"}`), `"isError":true`) {
		t.Fatal("missing draft succeeded")
	}
	send.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	// The OS-selected home wins over HOME for the packaged Mac adapter.
	t.Setenv("HOME", "/")
	for _, actor := range []string{"claude-code", "codex"} {
		var listing bytes.Buffer
		input := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/list"}
`)
		tools := creationsTools(actor)
		if err := harness.Serve(ctx, input, &listing, func(context.Context, harness.Request) harness.Result { return harness.Result{} }, tools...); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(listing.String(), "bunker_deploy") || !strings.Contains(listing.String(), "bunker_creations_prepare") {
			t.Fatal("missing combined tools")
		}
		for _, tool := range tools {
			if tool.Name == "bunker_creations_drafts" {
				r, failed := tool.Prepare(json.RawMessage("{}"))(creations.WithHome(ctx, home))
				if failed || len(r.(creations.Result).Drafts) != 0 {
					t.Fatal("cross-client draft exposure")
				}
			}
		}
	}
}
