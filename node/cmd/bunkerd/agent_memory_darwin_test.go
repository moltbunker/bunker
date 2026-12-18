//go:build darwin && arm64 && cgo

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/artifacts"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/wasmapp"
)

// The clone budget is the smallest preset that holds one compile or one
// request of this program, the clone's own hold and its cache.
func TestClonePreset(t *testing.T) {
	for _, tc := range []struct {
		size   uint32
		memory uint64
		want   string
	}{
		{32, 512 << 20, "standard"},
		{artifacts.MaxSize, 512 << 20, "expanded"},
		{32, 1 << 30, "expanded"},
		{artifacts.MaxSize, 1 << 30, "expanded"},
		{32, 4 << 30, ""},
		{artifacts.MaxSize, 4 << 30, ""},
	} {
		got, ok := clonePreset(wasmapp.Release{Version: 3, Size: tc.size, Memory: tc.memory})
		if got != tc.want || ok != (tc.want != "") {
			t.Errorf("program %d, memory %d: %q %v", tc.size, tc.memory, got, ok)
		}
	}
	if got, _ := clonePreset(wasmapp.Release{Version: 2, Size: 2 << 20}); got != "standard" {
		t.Errorf("a version 2 release needs %q", got)
	}
}

func (f agentFixture) release(t *testing.T, payload []byte) wasmapp.Release {
	t.Helper()
	r, err := wasmapp.VerifyRelease(f.seal(t, f.key, payload), [32]byte(f.owner), sha256.Sum256(payload), time.Now())
	if err != nil {
		t.Fatal("draft is not a valid release", err)
	}
	return r
}

// A draft is a version 3 release that names the requested memory, 512 MiB
// by default. A request that no clone budget can hold leaves nothing behind.
func TestAgentPrepareMemory(t *testing.T) {
	f := newAgentFixture(t)
	h := f.open(t)
	// Every clone profile of the agent gets the chosen budget.
	budget := func(a *v1.Agent, want string) {
		t.Helper()
		for _, clone := range []string{"primary-1", "spare-3"} {
			raw, err := os.ReadFile(filepath.Join(agentDir(h.root, [32]byte(a.Id)), clone, "node.toml"))
			if err != nil || !strings.HasPrefix(string(raw), "# Bunker Desktop provider limits v1 ("+want+")\n") {
				t.Fatalf("%s is not %s: %v", clone, want, err)
			}
		}
	}
	a, payload := f.prepare(t, h, f.request("default", 600))
	if r := f.release(t, payload); r.Version != 3 || r.Memory != 512<<20 {
		t.Fatal("default memory", r.Version, r.Memory)
	}
	budget(a, "standard")
	req := f.request("standard", 600)
	req.MemoryBytes = 1 << 30
	a, payload = f.prepare(t, h, req)
	if r := f.release(t, payload); r.Memory != 1<<30 {
		t.Fatal("requested memory", r.Memory)
	}
	budget(a, "expanded")
	before, err := os.ReadDir(h.root)
	if err != nil {
		t.Fatal(err)
	}
	req = f.request("performance", 600)
	req.MemoryBytes = 4 << 30
	if _, _, err := h.Prepare(t.Context(), req); !errors.Is(err, api.ErrAgentTooLarge) {
		t.Fatal("4 GiB agent", err)
	}
	if after, err := os.ReadDir(h.root); err != nil || len(after) != len(before) {
		t.Fatal("a refused agent left a folder")
	}
}

// A program over 2 MiB gets one hash per piece, so that its draft is a
// valid version 3 release.
func TestAgentPrepareLargeProgram(t *testing.T) {
	f := newAgentFixture(t)
	component := make([]byte, 3<<20)
	copy(component, "\x00asm\x0d\x00\x01\x00")
	f.component = sha256.Sum256(component)
	pin := func(s string) string { d := sha256.Sum256([]byte(s)); return hex.EncodeToString(d[:]) }
	receipt, err := json.Marshal(wasmapp.Receipt{Profile: "local-c-v1", Source: pin("source"), Image: pin("image"), Kit: pin("kit"),
		Route: "shift", Input: pin("xyz"), Expected: pin("abc"), Core: pin("core"), Component: hex.EncodeToString(f.component[:]), Builds: 2})
	if err != nil {
		t.Fatal(err)
	}
	f.receipt = sha256.Sum256(receipt)
	for name, data := range map[string][]byte{"agent.wasm": component, "receipt.json": receipt} {
		path := filepath.Join(f.build, name)
		if os.Remove(path) != nil || os.WriteFile(path, data, 0400) != nil {
			t.Fatal("write build")
		}
	}
	h := f.open(t)
	a, payload, err := h.Prepare(t.Context(), f.request("large", 600))
	if err != nil {
		t.Fatal("a 3 MiB program was refused:", err)
	}
	r := f.release(t, payload)
	if r.Size != 3<<20 || len(r.Chunks) != 96 || r.CheckContent(component) != nil || [32]byte(a.Release) != sha256.Sum256(payload) {
		t.Fatal("large program draft", r.Size, len(r.Chunks))
	}
}
