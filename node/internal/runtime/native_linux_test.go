//go:build integration && linux

package runtime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"bunker.local/node/internal/monitor"
	wire "bunker.local/node/internal/rpc/workerv1"
	"bunker.local/node/internal/runtime/paper"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/settings"
)

// The native integration test never modifies system policy. Run it explicitly
// in a delegated, non-root service with only locally built fixture inputs.
func TestNativeLinuxWorker(t *testing.T) {
	if os.Getenv("BUNKER_NATIVE_LINUX") != "1" {
		t.Skip("requires opt-in native Linux service")
	}
	if os.Geteuid() == 0 || controlParent() == "" {
		t.Fatal("requires non-root delegated control subgroup")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	dir := scratch(t)
	path, err := filepath.Abs("../../../target/debug/bunker-worker")
	if err != nil {
		t.Fatal(err)
	}
	image, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	worker := supervisor{image: workerImage{binary: path, pin: sha256.Sum256(image), scratch: dir}}
	capacity, err := scheduler.New(settings.Limits{MaxJobs: 2, MemoryBytes: 1 << 30, StorageBytes: 1 << 30})
	if err != nil {
		t.Fatal(err)
	}
	stopped := monitor.Start(ctx, dir, capacity, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer func() {
		cancel()
		select {
		case <-stopped:
		case <-time.After(3 * time.Second):
			t.Error("telemetry did not stop")
		}
	}()
	until := time.Now().Add(6 * time.Second)
	for !capacity.Stats().Available {
		if time.Now().After(until) {
			t.Fatalf("host not ready (%s)", capacity.Stats().Reason)
		}
		time.Sleep(25 * time.Millisecond)
	}
	for _, item := range []struct {
		name, route, input, reply string
		failure                   wire.Failure
	}{
		{"paper-index", "search", "search", "p002\np003", 0},
		{"paper-index", "document", "p002", "Encrypted search", 0},
		{"runtime-probe", "loop", "", "", wire.Failure_FAILURE_LIMIT},
		{"runtime-probe", "memory", "", "\x00", 0},
		{"runtime-probe", "memory", "", "\x00", 0},
		{"paper-index", "search", "absent", "", 0},
	} {
		data, err := os.ReadFile("../../../target/" + item.name + ".component.wasm")
		if err != nil {
			t.Fatal(err)
		}
		req := request(data, item.route, "native-test")
		if item.name == "paper-index" && hex.EncodeToString(req.ComponentSha256) != paper.ComponentSHA256 {
			t.Fatal("wrong public artifact")
		}
		req.Event.Payload = []byte(item.input)
		if item.route == "loop" {
			req.Limits.WallMs = 20
			req.Limits.Fuel = 1000000000
		}
		result, err := worker.supervise(ctx, capacity, testGrant(req), req)
		if err != nil {
			if errors.Is(err, ErrIsolation) {
				t.Fatal("mandatory native worker isolation failed")
			}
			t.Fatal("native supervisor", err)
		}
		if result.GetFailure() != item.failure {
			t.Fatal("unexpected worker outcome", result.GetFailure())
		}
		if item.failure == 0 {
			d := result.GetDecision()
			if d == nil || d.Reply == nil || string(d.Reply) != item.reply || d.NextState != nil || len(d.Effects) != 0 {
				t.Fatal("incorrect decision")
			}
		}
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 || capacity.Stats().ActiveJobs != 0 {
			t.Fatal("resource leak")
		}
	}
}

// The Linux worker, under the Linux launcher, gives the answers every
// platform must give.
func TestNativeLinuxSameResults(t *testing.T) {
	if os.Getenv("BUNKER_NATIVE_LINUX") != "1" {
		t.Skip("requires opt-in native Linux service")
	}
	if os.Geteuid() == 0 || controlParent() == "" {
		t.Fatal("requires non-root delegated control subgroup")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	dir := scratch(t)
	path, err := filepath.Abs("../../../target/debug/bunker-worker")
	if err != nil {
		t.Fatal(err)
	}
	image, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	worker := supervisor{image: workerImage{binary: path, pin: sha256.Sum256(image), scratch: dir}}
	capacity, err := scheduler.New(settings.Limits{MaxJobs: 2, MemoryBytes: 1 << 30, StorageBytes: 1 << 30})
	if err != nil {
		t.Fatal(err)
	}
	stopped := monitor.Start(ctx, dir, capacity, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer func() {
		cancel()
		<-stopped
	}()
	for until := time.Now().Add(6 * time.Second); !capacity.Stats().Available; time.Sleep(25 * time.Millisecond) {
		if time.Now().After(until) {
			t.Fatalf("host not ready (%s)", capacity.Stats().Reason)
		}
	}
	sameResults(t, func(req *wire.Invoke) (*wire.Result, error) {
		out, err := worker.supervise(ctx, capacity, testGrant(req), req)
		if entries, e := os.ReadDir(dir); e != nil || len(entries) != 0 || capacity.Stats().ActiveJobs != 0 {
			t.Fatal("resource leak")
		}
		return out, err
	})
}
