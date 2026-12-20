//go:build integration && darwin && cgo

package runtime

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"bunker.local/node/internal/profile"
	wire "bunker.local/node/internal/rpc/workerv1"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/settings"
	"bunker.local/node/internal/storage"
)

func testCapacity(t *testing.T) *scheduler.Scheduler {
	t.Helper()
	s, err := scheduler.New(settings.Limits{MaxJobs: 2, MemoryBytes: 1 << 30, StorageBytes: 1 << 30})
	if err != nil {
		t.Fatal(err)
	}
	err = s.Update(scheduler.Sample{ObservedAt: time.Now(), FreeMemoryBytes: 2 << 30, FreeDiskBytes: 2 << 30, PowerKnown: true, SleepKnown: true, PressureKnown: true})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func localFile(t *testing.T, name string) string {
	t.Helper()
	path, err := filepath.Abs(filepath.Join("../../..", name))
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func hardenFixture(t *testing.T, name string) string {
	t.Helper()
	path := filepath.Join(scratch(t), "worker")
	data, err := os.ReadFile(localFile(t, name))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/codesign", "--force", "--sign", "-", "--timestamp=none", "--options", "runtime", path)
	cmd.Env = []string{}
	if err := cmd.Run(); err != nil {
		t.Fatal("fixture signing", err)
	}
	return path
}

func testWorker(t *testing.T) *supervisor {
	t.Helper()
	path := hardenFixture(t, "target/debug/bunker-worker")
	binary, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return &supervisor{image: workerImage{binary: path, pin: sha256.Sum256(binary), scratch: scratch(t)}}
}

func fixture(t *testing.T, component, route, id string) *wire.Invoke {
	t.Helper()
	data, err := os.ReadFile(localFile(t, "target/"+component+".component.wasm"))
	if err != nil {
		t.Fatal(err)
	}
	return request(data, route, id)
}

func verifyReaped(t *testing.T, w *supervisor, s *scheduler.Scheduler) {
	t.Helper()
	if entries, err := os.ReadDir(w.image.scratch); err != nil || len(entries) != 0 {
		t.Fatal("leftover worker files")
	}
	if st := s.Stats(); st.ActiveJobs != 0 || st.MemoryBytes != 0 || st.StorageBytes != 0 {
		t.Fatal("leaked slot", st)
	}
}

func TestSandboxedWorker(t *testing.T) {
	w, s := testWorker(t), testCapacity(t)
	for _, tc := range []struct {
		component, route string
		failure          wire.Failure
	}{
		{"runtime-probe", "echo", 0},
		{"runtime-probe", "loop", wire.Failure_FAILURE_LIMIT},
		{"runtime-probe", "bad", wire.Failure_FAILURE_UNSUPPORTED},
		{"paper-index", "search", 0},
	} {
		t.Run(tc.route, func(t *testing.T) {
			req := fixture(t, tc.component, tc.route, "job")
			req.Event.Payload = []byte("search")
			if tc.route == "loop" {
				req.Limits.WallMs = 15
				req.Limits.Fuel = 1000000000
			}
			out, err := w.supervise(t.Context(), s, testGrant(req), req)
			if err != nil {
				t.Fatal(err)
			}
			if out.GetFailure() != tc.failure {
				t.Fatalf("failure %v expected %v", out.GetFailure(), tc.failure)
			}
			if tc.failure == 0 {
				want := "search"
				if tc.route == "search" {
					want = "p002\np003"
				}
				if string(out.GetDecision().GetReply()) != want {
					t.Error("wrong reply")
				}
			}
			verifyReaped(t, w, s)
		})
	}
}

// The Mac's sandboxed worker gives the answers every platform must give.
func TestSameResults(t *testing.T) {
	w, s := testWorker(t), testCapacity(t)
	sameResults(t, func(req *wire.Invoke) (*wire.Result, error) {
		defer verifyReaped(t, w, s)
		return w.supervise(t.Context(), s, testGrant(req), req)
	})
}

// RunCompetingJobAndCLI keeps worker internals in this package. The external
// test supplies the API server because the API itself depends on runtime.
func RunCompetingJobAndCLI(t *testing.T, startServer func(string, *storage.Store, *scheduler.Scheduler) func(context.Context) error) {
	t.Helper()
	w, s := testWorker(t), testCapacity(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	dir, err := os.MkdirTemp("/private/tmp", "bunker-runtime-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	p, err := profile.Open(filepath.Join(dir, "fixture"))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	state, err := storage.Open(ctx, p.Dir())
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	shutdownServer := startServer(p.Dir(), state, s)
	defer func() {
		shutdown, stop := context.WithTimeout(context.Background(), 2*time.Second)
		defer stop()
		if err := shutdownServer(shutdown); err != nil {
			t.Error(err)
		}
	}()
	status := func() int {
		t.Helper()
		call, stop := context.WithTimeout(ctx, 4*time.Second)
		defer stop()
		cli := exec.CommandContext(call, localFile(t, ".build/bin/bunker"), "status", "--profile", p.Dir())
		cli.Env = []string{}
		cli.Dir = dir
		out, err := cli.Output()
		var st struct {
			State      string
			ActiveJobs int
		}
		if err != nil || json.Unmarshal(out, &st) != nil || st.State != "STATE_READY" {
			t.Fatal("CLI status unavailable", err)
		}
		return st.ActiveJobs
	}
	if status() != 0 {
		t.Fatal("initial status busy")
	}
	bad := fixture(t, "runtime-probe", "loop", "busy")
	bad.Limits.WallMs = 250
	bad.Limits.Fuel = 1000000000
	good := fixture(t, "paper-index", "document", "healthy")
	good.Event.Payload = []byte("p002")
	type outcome struct {
		r   *wire.Result
		err error
	}
	start := func(req *wire.Invoke) <-chan outcome {
		ch := make(chan outcome, 1)
		go func() { r, err := w.supervise(ctx, s, testGrant(req), req); ch <- outcome{r, err} }()
		return ch
	}
	stuck := start(bad)
	for s.Stats().ActiveJobs != 1 {
		select {
		case <-ctx.Done():
			t.Fatal("no job")
		case x := <-stuck:
			t.Fatal("job ended before admission", x.err)
		case <-time.After(time.Millisecond):
		}
	}
	healthy := start(good)
	if status() < 1 {
		t.Fatal("no concurrent worker observed")
	}
	a, b := <-stuck, <-healthy
	if a.err != nil || a.r.GetFailure() != wire.Failure_FAILURE_LIMIT {
		t.Fatalf("loop outcome %v %v", a.err, a.r.GetFailure())
	}
	if b.err != nil || string(b.r.GetDecision().GetReply()) != "Encrypted search" {
		t.Fatal("healthy worker failed", b.err)
	}
	if status() != 0 {
		t.Fatal("stale worker count")
	}
	verifyReaped(t, w, s)
}

func TestCancellationAndRecovery(t *testing.T) {
	w, s := testWorker(t), testCapacity(t)
	req := fixture(t, "runtime-probe", "loop", "again")
	req.Limits.Fuel = 1000000000
	for _, tc := range []struct {
		timeout time.Duration
		want    error
	}{{time.Nanosecond, context.DeadlineExceeded}, {150 * time.Millisecond, context.DeadlineExceeded}, {10 * time.Second, context.Canceled}} {
		ctx, cancel := context.WithTimeout(t.Context(), tc.timeout)
		var timer *time.Timer
		if tc.want == context.Canceled {
			timer = time.AfterFunc(100*time.Millisecond, cancel)
		}
		result, err := w.supervise(ctx, s, testGrant(req), req)
		cancel()
		if timer != nil {
			timer.Stop()
		}
		if !errors.Is(err, tc.want) || result != nil {
			t.Fatal("stale result after cancellation", err)
		}
		verifyReaped(t, w, s)
	}
	req.Event.Route = "echo"
	req.Event.Payload = []byte("fresh")
	out, err := w.supervise(t.Context(), s, testGrant(req), req)
	if err != nil || string(out.GetDecision().GetReply()) != "fresh" {
		t.Fatal("failed to recover", err)
	}
	verifyReaped(t, w, s)
}

func TestSandboxedDecisionQuarantine(t *testing.T) {
	w, capacity := testWorker(t), testCapacity(t)
	req := fixture(t, "runtime-probe", "empty-write", "first")
	g := testGrant(req)
	if out, err := w.supervise(t.Context(), capacity, g, req); out != nil || !errors.Is(err, ErrDenied) {
		t.Fatalf("present-empty write got %v", err)
	}
	verifyReaped(t, w, capacity)
	req.RequestId, req.Event.Route = "second", "effect"
	g.EffectsPerEvent, req.Limits.EffectsPerEvent = 1, 1
	g.Bindings = []effectBinding{{Kind: wire.Effect_KIND_SEND, Name: "send", PayloadBytes: 64}}
	if out, err := w.supervise(t.Context(), capacity, g, req); out != nil || !errors.Is(err, ErrDenied) {
		t.Fatalf("wrong send binding got %v", err)
	}
	verifyReaped(t, w, capacity)
	req.RequestId, req.Event.Route = "third", "echo"
	req.Event.Payload = []byte("excess")
	req.Limits.ReplyBytes = 1
	if out, err := w.supervise(t.Context(), capacity, g, req); err != nil || out.GetFailure() != wire.Failure_FAILURE_LIMIT {
		t.Fatalf("oversized reply got %v, %v", out.GetFailure(), err)
	}
	verifyReaped(t, w, capacity)
	req.RequestId, req.Limits.ReplyBytes = "fourth", 16
	if out, err := w.supervise(t.Context(), capacity, g, req); out != nil || !errors.Is(err, ErrQuarantine) {
		t.Fatalf("fresh request ID evaded quarantine, got %v", err)
	}
	verifyReaped(t, w, capacity)
	other := fixture(t, "paper-index", "search", "neighbor")
	other.Event.Payload = []byte("search")
	out, err := w.supervise(t.Context(), capacity, testGrant(other), other)
	if err != nil || string(out.GetDecision().GetReply()) != "p002\np003" {
		t.Fatalf("neighboring digest blocked, got %v", err)
	}
	verifyReaped(t, w, capacity)
}

func TestSandboxedPressure(t *testing.T) {
	w, capacity := testWorker(t), testCapacity(t)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	existing, err := capacity.Reserve(ctx, scheduler.Job{ID: "existing", MemoryBytes: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer existing.Release()
	req := fixture(t, "runtime-probe", "loop", "pressure")
	req.Limits.WallMs = 350
	req.Limits.Fuel = 1_000_000_000
	done := make(chan error, 1)
	go func() {
		result, err := w.supervise(ctx, capacity, testGrant(req), req)
		if result != nil {
			err = errors.New("returned a decision while under pressure")
		}
		done <- err
	}()
	for {
		entries, err := os.ReadDir(w.image.scratch)
		if err == nil && len(entries) > 0 && capacity.Stats().ActiveJobs == 2 {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("no worker started")
		case err := <-done:
			t.Fatalf("worker stopped early, got %v", err)
		case <-time.After(time.Millisecond):
		}
	}
	if err := capacity.Update(scheduler.Sample{
		ObservedAt: time.Now(), PowerKnown: true, PressureKnown: true, SleepKnown: true,
		FreeDiskBytes: 2 << 30, FreeMemoryBytes: 2 << 30, MemoryPressure: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, ErrPressure) {
		t.Fatalf("pressure got %v", err)
	}
	if capacity.Stats().ActiveJobs != 1 || len(w.history.entries) != 0 {
		t.Fatal("pressure affected an unrelated reservation or quarantined the workload")
	}
	existing.Release()
	verifyReaped(t, w, capacity)
}
