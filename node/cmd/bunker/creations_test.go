package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/creations"
)

func TestCreationsMenu(t *testing.T) {
	s := screen{}
	s.press("c")
	s.press("up")
	if lines := s.body(time.Now(), 1); s.tab != 2 || len(lines) != 1 || !strings.Contains(lines[0], "Launch status") {
		t.Fatal("Creations keyboard selection", lines)
	}
	s.press("right")
	if s.tab != 0 {
		t.Fatal("menu did not wrap")
	}
	s.press("left")
	if s.tab != 2 {
		t.Fatal("Creations tab is unreachable")
	}
	s.press("3")
	s.press("down")
	if s.creation != 0 {
		t.Fatal("first entry")
	}
}

func TestCreationsCommands(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("BUNKER_CREATIONS_PORT", "")
	for _, args := range [][]string{{"--agent", "pulsar"}, {"--agent", "pulsar", "--name", "Sky"}, {"--agent", "pulsar", "--symbol", "SKY"}} {
		if _, _, err := runProduct(t, append([]string{"create", "token"}, args...)...); err == nil {
			t.Fatal("local label used as public token data")
		}
	}
	out, _, err := runProduct(t, "create", "token", "--agent", "pulsar", "--name", "Sky", "--symbol", "SKY", "--json")
	var draft creations.Result
	if err != nil || json.Unmarshal([]byte(out), &draft) != nil || len(draft.Drafts) != 1 || draft.Drafts[0].Symbol != "SKY" {
		t.Fatal("draft", err)
	}
	id := draft.Drafts[0].ID
	for _, args := range [][]string{{"create", "token", "--agent", "pulsar", "--agent", "other"}, {"creations", "discard", id}, {"creations", "resume", id, "--actor", "mcp"}} {
		if _, _, err = runProduct(t, args...); err == nil {
			t.Fatalf("unexpected success %v", args)
		}
	}
	root, _ := productRoot()
	root.SetIn(strings.NewReader(`{"version":1,"action":"discard","id":"` + id + `"}`))
	root.SetOut(&bytes.Buffer{})
	root.SetErr(&bytes.Buffer{})
	root.SetArgs([]string{"creations", "request"})
	if err := root.ExecuteContext(t.Context()); err == nil {
		t.Fatal("unconfirmed deletion")
	}
	out, _, err = runProduct(t, "creations", "resume", id)
	if err != nil || !strings.Contains(out, draft.ReviewURL) {
		t.Fatal("local review changed", err)
	}
	if _, _, err = runProduct(t, "creations", "discard", id, "--yes"); err != nil {
		t.Fatal(err)
	}
	out, _, err = runProduct(t, "creations", "drafts")
	if err != nil || !strings.Contains(out, "No drafts") {
		t.Fatal("expected empty draft list", err)
	}
}

func TestCreationsAgentAndWebsite(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", dir)
	node := projectNodeDir(t)
	startProjectNode(t, node)
	if _, _, err = runProduct(t, "--node", node, "create", "agent", "prism", "--lang", "rust", "--dir", dir, "--json"); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(filepath.Join(dir, "prism", "agent.rs")); err != nil {
		t.Fatal(err)
	}
	web := filepath.Join(dir, "web")
	if err = os.Mkdir(web, 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(web, "index.html"), []byte("<!doctype html><title>Prism</title>"), 0600); err != nil {
		t.Fatal(err)
	}
	out, _, err := runProduct(t, "create", "website", web, "--out", filepath.Join(dir, "site"), "--json")
	if err != nil || !strings.Contains(out, `"pages":1`) {
		t.Fatal(out, err)
	}
}
