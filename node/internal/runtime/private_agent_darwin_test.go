//go:build integration && darwin && arm64 && cgo

package runtime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/settings"
)

// Exercise the same two public fixtures used for the Linux storage lab
// through the isolated worker, including a cached second invocation.
func TestPrivateAgentWorker(t *testing.T) {
	if _, err := exec.LookPath("wat2wasm"); err != nil {
		t.Skip("requires wat2wasm for the local storage fixtures")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	dir := scratch(t)
	build := exec.CommandContext(ctx, "python3", localFile(t, "tests/fixtures/private/build.py"), dir)
	if err := build.Run(); err != nil {
		t.Fatal("pack local storage fixtures", err)
	}
	worker, pin := signedWorker(t, "target/debug/bunker-worker")
	runner := NewLocalRunner(worker, pin, scratch(t))
	capacity, err := scheduler.New(settings.Limits{MaxJobs: 1, MemoryBytes: 1 << 30, StorageBytes: 1 << 30})
	if err != nil {
		t.Fatal(err)
	}
	err = capacity.Update(scheduler.Sample{ObservedAt: time.Now(), FreeMemoryBytes: 2 << 30,
		FreeDiskBytes: 2 << 30, PowerKnown: true, SleepKnown: true, PressureKnown: true})
	if err != nil {
		t.Fatal(err)
	}
	load := func(name string) ([]byte, [32]byte) {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, name+".wasm"))
		if err != nil {
			t.Fatal(err)
		}
		expected := sha256.Sum256(data)
		reply, err := runner.Run(ctx, capacity, data, expected, "storage", nil)
		if err != nil || string(reply) != "ok" {
			t.Fatal("public readiness probe", err)
		}
		return data, expected
	}
	appendX, appendPin := load("append")
	search, searchPin := load("search")
	var state []byte
	for _, want := range []string{"x", "xx"} {
		var err error
		state, err = runner.RunPrivate(ctx, capacity, appendX, appendPin, state, "")
		if err != nil || !bytes.Equal(state, []byte(want)) {
			t.Fatal("snapshot update", err)
		}
	}
	initial := bytes.Repeat([]byte{0x81}, maxPrivateState-1)
	result, err := runner.RunPrivate(ctx, capacity, appendX, appendPin, initial, "")
	if err != nil || len(result) != maxPrivateState || !bytes.Equal(result[:len(initial)], initial) || result[len(initial)] != 'x' {
		t.Fatal("maximum snapshot update", err)
	}
	if v, err := runner.RunPrivate(ctx, capacity, search, searchPin, nil, "search"); err != nil || v != nil {
		t.Fatal("tool request", err)
	}
	if v, err := runner.RunPrivate(ctx, capacity, search, searchPin, nil, "other"); err == nil || v != nil {
		t.Fatal("unexpected binding admitted")
	}
	if v, err := runner.RunPrivate(ctx, capacity, appendX, appendPin, nil, "search"); err == nil || v != nil {
		t.Fatal("state in tool mode")
	}
	if v, err := runner.RunPrivate(ctx, capacity, search, searchPin, nil, ""); err == nil || v != nil {
		t.Fatal("tool in snapshot mode")
	}
	if v, err := runner.RunPrivate(ctx, capacity, appendX, appendPin, result, ""); err == nil || v != nil {
		t.Fatal("oversized snapshot accepted")
	}
	if capacity.Stats().ActiveJobs != 0 {
		t.Fatal("worker slot leaked")
	}
}
