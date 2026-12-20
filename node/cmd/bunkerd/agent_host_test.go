//go:build (darwin && arm64 && cgo) || linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/records"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/wasmapp"
)

type agentFixture struct {
	profile, build     string
	component, receipt [32]byte
	owner              ed25519.PublicKey
	key                ed25519.PrivateKey
}

// On macOS use /private/tmp to avoid the symlink at /tmp. A Linux
// container can provide its own private, executable temporary filesystem.
func newAgentFixture(t *testing.T) agentFixture {
	t.Helper()
	parent := "/private/tmp"
	if runtime.GOOS == "linux" {
		parent = os.TempDir()
	}
	dir, err := os.MkdirTemp(parent, "bk-agents-")
	if err != nil || os.Chmod(dir, 0700) != nil {
		t.Fatal("create disposable profile")
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	f := agentFixture{profile: filepath.Join(dir, "node"), build: filepath.Join(dir, "build")}
	if os.Mkdir(f.profile, 0700) != nil || os.Mkdir(f.build, 0700) != nil {
		t.Fatal("create folders")
	}
	f.owner, f.key, err = ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	component := append([]byte("\x00asm\x0d\x00\x01\x00"), []byte("synthetic test component")...)
	f.component = sha256.Sum256(component)
	pin := func(s string) string { d := sha256.Sum256([]byte(s)); return hex.EncodeToString(d[:]) }
	receipt, err := json.Marshal(wasmapp.Receipt{Profile: "local-c-v1", Source: pin("source"), Image: pin("image"), Kit: pin("kit"),
		Route: "shift", Input: pin("xyz"), Expected: pin("abc"), Core: pin("core"), Component: hex.EncodeToString(f.component[:]), Builds: 2})
	if err != nil {
		t.Fatal(err)
	}
	f.receipt = sha256.Sum256(receipt)
	for name, data := range map[string][]byte{"agent.wasm": component, "receipt.json": receipt} {
		if os.WriteFile(filepath.Join(f.build, name), data, 0400) != nil {
			t.Fatal("write build")
		}
	}
	return f
}

func failingClone() string {
	if runtime.GOOS == "linux" {
		return "/bin/false"
	}
	return "/usr/bin/false"
}

// open never runs this test binary as a clone: the children exit at once.
func (f agentFixture) open(t *testing.T) *agentHost {
	t.Helper()
	h := f.openWithLogger(t, slog.New(slog.DiscardHandler))
	t.Cleanup(h.Close)
	return h
}

// The caller closes each host before reopening the same profile.
func (f agentFixture) openWithLogger(t *testing.T, logger *slog.Logger) *agentHost {
	t.Helper()
	s, err := newAgentHost(t.Context(), f.profile, agentNet{}, logger)
	if err != nil {
		t.Fatal("open agents", err)
	}
	h := s.(*agentHost)
	h.exe = failingClone()
	// Never depend on how much memory the test machine has free.
	h.free = func(context.Context) (uint64, bool) { return 16 << 30, true }
	return h
}

func (f agentFixture) request(id string, seconds uint32) *v1.PrepareAgentRequest {
	return &v1.PrepareAgentRequest{Header: &v1.Header{RequestId: id}, Name: "shift", BuildDir: f.build, Component: f.component[:],
		Receipt: f.receipt[:], Owner: f.owner, Input: []byte("xyz"), Seconds: seconds}
}

func (f agentFixture) prepare(t *testing.T, h *agentHost, req *v1.PrepareAgentRequest) (*v1.Agent, []byte) {
	t.Helper()
	a, payload, err := h.Prepare(t.Context(), req)
	if err != nil || a.State != v1.Agent_STATE_PREPARED || sha256.Sum256(payload) != [32]byte(a.Release) {
		t.Fatal("prepare", err)
	}
	return a, payload
}

func (f agentFixture) seal(t *testing.T, key ed25519.PrivateKey, payload []byte) []byte {
	t.Helper()
	signed, err := records.Seal(key, payload)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func agentState(t *testing.T, h *agentHost, id []byte) v1.Agent_State {
	t.Helper()
	agents, _, _ := h.Snapshot()
	for _, a := range agents {
		if bytes.Equal(a.Id, id) {
			return a.State
		}
	}
	return v1.Agent_STATE_UNSPECIFIED
}

func exists(t *testing.T, path string) bool {
	t.Helper()
	_, err := os.Lstat(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	return err == nil
}

// A repeated request ID returns the same draft. The same ID with other
// content is refused. Two agents never share a port.
func TestAgentPrepareRepeatsAndPorts(t *testing.T) {
	f := newAgentFixture(t)
	h := f.open(t)
	req := f.request("request-one", 600)
	a, payload := f.prepare(t, h, req)
	again, repeated := f.prepare(t, h, f.request("request-one", 600))
	if !bytes.Equal(again.Id, a.Id) || !bytes.Equal(again.Release, a.Release) || !bytes.Equal(repeated, payload) {
		t.Fatal("repeated request created another draft")
	}
	changed := f.request("request-one", 900)
	if _, _, err := h.Prepare(t.Context(), changed); !errors.Is(err, api.ErrAgentState) {
		t.Fatal("same request ID with other content", err)
	}
	b, _ := f.prepare(t, h, f.request("request-two", 600))
	if bytes.Equal(a.Id, b.Id) {
		t.Fatal("second request reused the first agent")
	}
	entries, err := os.ReadDir(h.root)
	entries = slices.DeleteFunc(entries, func(e os.DirEntry) bool { return !e.IsDir() }) // the history is a file
	if err != nil || len(entries) != 2 {
		t.Fatal("expected exactly two agent folders")
	}
	used := map[string]bool{}
	for _, id := range [][]byte{a.Id, b.Id} {
		for _, e := range h.agents[[32]byte(id)].record.Endpoints {
			if used[e] {
				t.Fatal("two clones share", e)
			}
			used[e] = true
		}
	}
}

// Only the owner's exact signature over the exact draft starts clones. A
// repeated enroll after a lost reply never restarts an agent that was stopped
// in between, and a running agent cannot be removed.
func TestAgentEnrollSignatures(t *testing.T) {
	f := newAgentFixture(t)
	h := f.open(t)
	a, payload := f.prepare(t, h, f.request("request-one", 600))
	_, other := f.prepare(t, h, f.request("request-two", 600))
	id, release := [32]byte(a.Id), [32]byte(a.Release)
	dir := agentDir(h.root, id)
	signed := f.seal(t, f.key, payload)
	_, foreign, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Clone(signed)
	tampered[len(tampered)-1] ^= 1
	for name, approval := range map[string][]byte{
		"foreign key": f.seal(t, foreign, payload), "tampered": tampered, "other draft": f.seal(t, f.key, other), "empty": {},
	} {
		if _, err := h.Enroll(t.Context(), id, release, approval); !errors.Is(err, api.ErrAgentInvalid) {
			t.Fatal(name, "signature accepted", err)
		}
	}
	if _, err := h.Enroll(t.Context(), id, sha256.Sum256(other), signed); !errors.Is(err, api.ErrAgentState) {
		t.Fatal("wrong release accepted", err)
	}
	if _, err := h.Enroll(t.Context(), [32]byte{9}, release, signed); !errors.Is(err, api.ErrAgentMissing) {
		t.Fatal("unknown agent", err)
	}
	if exists(t, filepath.Join(dir, "release.hex")) || exists(t, filepath.Join(dir, "pins")) || agentState(t, h, a.Id) != v1.Agent_STATE_PREPARED {
		t.Fatal("a refused signature changed the draft")
	}

	got, err := h.Enroll(t.Context(), id, release, signed)
	if err != nil || got.State != v1.Agent_STATE_STARTING || !exists(t, filepath.Join(dir, agentWishFile)) {
		t.Fatal("enroll", err)
	}
	if _, err := h.Change(t.Context(), id, release, v1.ChangeAgentRequest_CHANGE_REMOVE, 0); !errors.Is(err, api.ErrAgentState) || !exists(t, dir) {
		t.Fatal("removed a running agent", err)
	}
	if _, err := h.Change(t.Context(), id, sha256.Sum256(other), v1.ChangeAgentRequest_CHANGE_STOP, 0); !errors.Is(err, api.ErrAgentState) {
		t.Fatal("stopped with the wrong release", err)
	}
	if got, err = h.Change(t.Context(), id, release, v1.ChangeAgentRequest_CHANGE_STOP, 0); err != nil || got.State != v1.Agent_STATE_STOPPED {
		t.Fatal("stop", err)
	}
	if exists(t, filepath.Join(dir, agentWishFile)) {
		t.Fatal("stop kept the wish to run")
	}
	// The reply to the first enroll was lost. The owner stopped it meanwhile.
	if got, err = h.Enroll(t.Context(), id, release, signed); err != nil || got.State != v1.Agent_STATE_STOPPED || h.agents[id].run != nil {
		t.Fatal("repeated enroll restarted a stopped agent", err)
	}
	if _, _, err := h.Prove(t.Context(), id, release); !errors.Is(err, api.ErrAgentState) {
		t.Fatal("proved a stopped agent", err)
	}
	if _, err := h.Query(t.Context(), id, release, "shift", nil); !errors.Is(err, api.ErrAgentState) {
		t.Fatal("asked a stopped agent", err)
	}
	if _, err := h.Change(t.Context(), id, release, v1.ChangeAgentRequest_CHANGE_REMOVE, 0); err != nil || exists(t, dir) ||
		agentState(t, h, a.Id) != v1.Agent_STATE_UNSPECIFIED {
		t.Fatal("remove", err)
	}
}

// A crash between release.hex and pins leaves a draft that the owner can
// sign again. A damaged folder is skipped and kept, and the other agents
// still load and resume.
func TestAgentReloadAfterCrashAndDamage(t *testing.T) {
	f := newAgentFixture(t)
	h := f.open(t)
	crashed, payload := f.prepare(t, h, f.request("crashed", 600))
	damaged, _ := f.prepare(t, h, f.request("damaged", 600))
	healthy, healthyPayload := f.prepare(t, h, f.request("healthy", 600))
	h.Close()

	signed := f.seal(t, f.key, payload)
	crashDir := agentDir(h.root, [32]byte(crashed.Id))
	if saveFleetFile(t.Context(), crashDir, "release.hex", []byte(hex.EncodeToString(signed))) != nil {
		t.Fatal("simulate crash")
	}
	record := filepath.Join(agentDir(h.root, [32]byte(damaged.Id)), agentRecordFile)
	if os.Chmod(record, 0600) != nil || os.WriteFile(record, []byte(`{"version":1}`), 0600) != nil {
		t.Fatal("damage record")
	}
	junk := filepath.Join(h.root, "junk")
	if os.Mkdir(junk, 0700) != nil {
		t.Fatal("junk folder")
	}

	h = f.open(t)
	if agentState(t, h, damaged.Id) != v1.Agent_STATE_UNSPECIFIED || !exists(t, record) || !exists(t, junk) {
		t.Fatal("damaged folder loaded or deleted")
	}
	if agentState(t, h, crashed.Id) != v1.Agent_STATE_PREPARED || exists(t, filepath.Join(crashDir, "release.hex")) {
		t.Fatal("half-enrolled agent not reset to its draft")
	}
	if a, err := h.Enroll(t.Context(), [32]byte(crashed.Id), [32]byte(crashed.Release), signed); err != nil || a.State != v1.Agent_STATE_STARTING {
		t.Fatal("enroll after crash", err)
	}
	if _, err := h.Enroll(t.Context(), [32]byte(healthy.Id), [32]byte(healthy.Release), f.seal(t, f.key, healthyPayload)); err != nil {
		t.Fatal("enroll healthy agent", err)
	}
	h.Close()

	// Closing keeps the wish. The next boot brings both back.
	h = f.open(t)
	h.Resume()
	for _, a := range []*v1.Agent{crashed, healthy} {
		if s := agentState(t, h, a.Id); s != v1.Agent_STATE_STARTING && s != v1.Agent_STATE_DEGRADED {
			t.Fatal("agent not resumed", s)
		}
	}
}

// An expired draft shows as expired, cannot be prepared again or enrolled,
// and can be removed.
func TestAgentExpiry(t *testing.T) {
	f := newAgentFixture(t)
	h := f.open(t)
	// The lease includes creation of six private profiles. The first
	// snapshot must precede expiry or it already consumed the event.
	req := f.request("short", 8)
	a, payload := f.prepare(t, h, req)
	initial, cursor, changed := h.Snapshot()
	if len(initial) != 1 || initial[0].State != v1.Agent_STATE_PREPARED {
		t.Fatal("missing prepared snapshot before expiry")
	}
	time.Sleep(time.Until(time.Unix(int64(a.ExpiresUnix), 0)) + 50*time.Millisecond)
	if agentState(t, h, a.Id) != v1.Agent_STATE_EXPIRED {
		t.Fatal("expired agent not shown as expired")
	}
	select {
	case <-changed:
	default:
		t.Fatal("expiry not announced to watchers")
	}
	if _, now, _ := h.Snapshot(); now <= cursor {
		t.Fatal("cursor did not move")
	}
	if _, _, err := h.Prepare(t.Context(), req); !errors.Is(err, api.ErrAgentState) {
		t.Fatal("prepared an expired draft again", err)
	}
	id, release := [32]byte(a.Id), [32]byte(a.Release)
	if _, _, err := h.ExistingDeploymentTerms(t.Context(), id, release); !errors.Is(err, api.ErrAgentState) {
		t.Fatal("resumed expired terms", err)
	}
	if _, err := h.Enroll(t.Context(), id, release, f.seal(t, f.key, payload)); !errors.Is(err, api.ErrAgentInvalid) {
		t.Fatal("enrolled an expired release", err)
	}
	if _, err := h.Change(t.Context(), id, release, v1.ChangeAgentRequest_CHANGE_START, 0); err == nil {
		t.Fatal("started an expired agent")
	}
	if _, err := h.Change(t.Context(), id, release, v1.ChangeAgentRequest_CHANGE_REMOVE, 0); err != nil || exists(t, agentDir(h.root, id)) {
		t.Fatal("remove expired agent", err)
	}
}
