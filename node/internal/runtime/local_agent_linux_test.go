//go:build integration && linux

package runtime

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"bunker.local/node/internal/monitor"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/settings"
)

// nativeHost is a real Linux host for one test: the static worker, a
// private profile folder and a scheduler with live host readings. It needs
// the opt-in and an ordinary account inside a delegated service.
func nativeHost(t *testing.T) (context.Context, string, string, [32]byte, *scheduler.Scheduler) {
	t.Helper()
	if os.Getenv("BUNKER_NATIVE_LINUX") != "1" {
		t.Skip("requires opt-in native Linux service")
	}
	if os.Geteuid() == 0 || controlParent() == "" {
		t.Fatal("requires non-root delegated control subgroup")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	dir := scratch(t)
	path, err := filepath.Abs("../../../target/debug/bunker-worker")
	if err != nil {
		t.Fatal(err)
	}
	image, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256(image)
	capacity, err := scheduler.New(settings.Limits{MaxJobs: 2, MemoryBytes: 2 << 30, StorageBytes: 1 << 30})
	if err != nil {
		t.Fatal(err)
	}
	stopped := monitor.Start(ctx, dir, capacity, slog.New(slog.NewTextHandler(io.Discard, nil)))
	t.Cleanup(func() {
		cancel()
		select {
		case <-stopped:
		case <-time.After(3 * time.Second):
			t.Error("telemetry did not stop")
		}
	})
	until := time.Now().Add(6 * time.Second)
	for !capacity.Stats().Available {
		if time.Now().After(until) {
			t.Fatalf("host not ready (%s)", capacity.Stats().Reason)
		}
		time.Sleep(25 * time.Millisecond)
	}
	return ctx, dir, path, pin, capacity
}

// A clone's runner on Linux: the pinned static worker answers public
// requests under the launcher, and a launch may use what it reserved.
func TestNativeLinuxLocalRunner(t *testing.T) {
	ctx, dir, path, pin, capacity := nativeHost(t)
	data, err := os.ReadFile("../../../target/paper-index.component.wasm")
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data)
	runner := NewLocalRunner(path, pin, dir)
	for range 2 {
		reply, err := runner.Run(ctx, capacity, data, digest, "search", []byte("search"))
		if err != nil || string(reply) != "p002\np003" {
			t.Fatalf("reply %q %v", reply, err)
		}
	}
	// The smallest tier's grant, which needs more than the least reservation.
	if reply, err := runner.RunWithin(ctx, capacity, 512<<20, 64<<10, data, digest, "document", []byte("p002")); err != nil || string(reply) != "Encrypted search" {
		t.Fatalf("reply within 512 MiB: %q %v", reply, err)
	}
	if reply, err := runner.Run(ctx, capacity, data, digest, "search", []byte("absent")); err != nil || reply == nil || len(reply) != 0 {
		t.Fatalf("a search with no result: %q %v", reply, err)
	}

	// Refusals, none of which starts a worker.
	wrong := digest
	wrong[0] ^= 1
	if _, err := runner.Run(ctx, capacity, data, wrong, "search", nil); !errors.Is(err, ErrInvocation) {
		t.Fatal("ran a program that is not the approved one", err)
	}
	// One byte over the largest program is refused before any compile.
	over := make([]byte, maxPortable+1)
	copy(over, data)
	if _, err := runner.Run(ctx, capacity, over, sha256.Sum256(over), "search", nil); !errors.Is(err, ErrInvocation) {
		t.Fatal("took a program over the limit", err)
	}
	other := pin
	other[0] ^= 1
	if _, err := NewLocalRunner(path, other, dir).Run(ctx, capacity, data, digest, "search", nil); err == nil {
		t.Fatal("started a worker other than the pinned one")
	}
	// The program was compiled once into the profile. Nothing else stays.
	forms := func() []os.DirEntry {
		entries, err := os.ReadDir(filepath.Join(dir, "compiled"))
		if err != nil {
			t.Fatal(err)
		}
		return entries
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 || len(forms()) != 1 || capacity.Stats().ActiveJobs != 0 {
		t.Fatal("resource leak", entries, forms(), err)
	}

	// A program with far more code than one request could compile, packed
	// on another machine: compiled once inside its reservation, then
	// answered from the stored form.
	if path := os.Getenv("BUNKER_TEST_LARGE_AGENT"); path != "" {
		large, err := os.ReadFile(path)
		if err != nil || len(large) <= maxInlineProgram {
			t.Fatal("large agent", len(large), err)
		}
		long, stop := context.WithTimeout(t.Context(), prepareAllowance(len(large))+30*time.Second)
		defer stop()
		sum := sha256.Sum256(large)
		var took []time.Duration
		for range 3 {
			start := time.Now()
			reply, err := runner.RunWithin(long, capacity, 64<<20, 64<<10, large, sum, "large", nil)
			if err != nil || string(reply) != "large-ok" {
				t.Fatalf("large program: %q %v", reply, err)
			}
			took = append(took, time.Since(start))
		}
		t.Logf("%d byte program, %d MiB reserved for its compile, %v allowed: first request %v, then %v", len(large), prepareMemory(len(large))>>20, prepareAllowance(len(large)), took[0], took[1:])
		if len(forms()) != 2 || took[2] >= time.Second {
			t.Fatal("not answered from a stored form", len(forms()), took)
		}
	}

	// The launcher starts no worker with a stored program that it could
	// write to, or with anything other than a file.
	writable := filepath.Join(t.TempDir(), "form")
	if err := os.WriteFile(writable, []byte("form"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{writable, "/dev/null"} {
		handed, err := os.OpenFile(name, os.O_RDWR, 0)
		if name == "/dev/null" {
			handed, err = os.Open(name)
		}
		if err != nil {
			t.Fatal(err)
		}
		p, err := (workerImage{binary: path, pin: pin, scratch: dir, compiled: handed}).prepare(ctx)
		if err != nil {
			t.Fatal(err)
		}
		out, _ := p.cmd.Output()
		if p.cmd.ProcessState == nil || p.cmd.ProcessState.ExitCode() != 126 || len(out) != 0 {
			t.Fatal("launcher took", name, p.cmd.ProcessState, out)
		}
		if err := errors.Join(p.cleanup(), handed.Close()); err != nil {
			t.Fatal(err)
		}
	}

	// The group's memory ceiling follows what the launch reserved, up to
	// the end of its last page.
	page := uint64(os.Getpagesize())
	for _, tc := range []struct{ reserved, ceiling uint64 }{{0, workerReservation}, {1, workerReservation}, {576 << 20, 576 << 20}, {576<<20 + 1, 576<<20 + page}, {2 << 30, 2 << 30}} {
		p, err := (workerImage{binary: path, pin: pin, scratch: dir, memory: tc.reserved}).prepare(ctx)
		if err != nil {
			t.Fatal(err)
		}
		g := &jobGroup{fd: p.cmd.SysProcAttr.CgroupFD}
		got := g.read("memory.max")
		if err := p.cleanup(); err != nil || got != strconv.FormatUint(tc.ceiling, 10) {
			t.Fatal("memory ceiling", tc.reserved, got, err)
		}
	}
}
