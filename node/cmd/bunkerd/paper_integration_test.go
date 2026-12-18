//go:build integration && ((darwin && cgo) || linux)

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"bunker.local/node/internal/api"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/runtime/paper"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// TestPaperWorkflow runs installed binaries and the live OS capacity monitor.
// No failed platform checks are suppressed once the host operator opts in.
func TestPaperWorkflow(t *testing.T) {
	if runtime.GOOS == "linux" && os.Getenv("BUNKER_NATIVE_LINUX") != "1" {
		t.Skip("requires opt-in non-root worker service with delegated cgroups")
	}
	if os.Geteuid() == 0 {
		t.Fatal("requires an unprivileged user")
	}
	testPaperWorkflow(t)
}

type paperWorkflow struct {
	root, dir, pin string
}

func (w paperWorkflow) command(t *testing.T, binary string, args ...string) *exec.Cmd {
	t.Helper()
	limit := 10 * time.Second
	if binary == "bunkerd" {
		limit = 45 * time.Second
	}
	ctx, cancel := context.WithTimeout(t.Context(), limit)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, filepath.Join(w.root, ".build/bin", binary), append(args, "--profile", w.dir)...)
	cmd.Dir = w.dir
	cmd.Env = []string{}
	cmd.WaitDelay = time.Second
	return cmd
}

func installPaper(t *testing.T) paperWorkflow {
	t.Helper()
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	dir := testDirectory(t)
	const config = "version=1\n[limits]\nmax_jobs=1\nmemory_bytes=536870912\nstorage_bytes=134217728\ntraffic_bytes_per_second=0\nshutdown_ms=5000\n"
	if err := os.WriteFile(filepath.Join(dir, "node.toml"), []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	service := filepath.Join(dir, "paper")
	if err := os.Mkdir(service, 0700); err != nil {
		t.Fatal(err)
	}
	install := func(source string, mode os.FileMode) string {
		from, err := os.Open(filepath.Join(root, "target", source))
		if err != nil {
			t.Fatal(err)
		}
		defer from.Close()
		name := filepath.Join(service, filepath.Base(source))
		to, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
		if err != nil {
			t.Fatal(err)
		}
		_, copyErr := io.Copy(to, from)
		if err := errors.Join(copyErr, to.Close()); err != nil {
			t.Fatal(err)
		}
		return name
	}
	install("paper-index.component.wasm", 0400)
	worker := install("debug/bunker-worker", 0700)
	if runtime.GOOS == "darwin" {
		// Ad hoc hardened signatures are for this private developer fixture only.
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "/usr/bin/codesign", "--force", "--sign", "-", "--timestamp=none", "--options", "runtime", worker)
		cmd.Env = []string{}
		if err := cmd.Run(); err != nil {
			t.Fatal("ad hoc fixture signing failed", err)
		}
	}
	if err := os.Chmod(worker, 0500); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(worker)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		t.Fatal(err)
	}
	return paperWorkflow{root, dir, hex.EncodeToString(h.Sum(nil))}
}

func (w paperWorkflow) start(t *testing.T, enabled, recovered bool) *child {
	t.Helper()
	args := []string{"run", "--desktop-lifecycle"}
	if enabled {
		args = append(args, "--paper-worker-sha256", w.pin)
	}
	c := &child{cmd: w.command(t, "bunkerd", args...)}
	c.cmd.Stderr = &c.stderr
	stream, err := c.cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if c.cmd.ProcessState == nil {
			_ = c.cmd.Process.Kill()
			_ = c.cmd.Wait()
		}
	})
	reader := bufio.NewReaderSize(stream, 1024)
	var event struct {
		Msg, Generation, Reason string
		Recovered               *bool
	}
	line, err := reader.ReadSlice('\n')
	if err != nil {
		_ = c.cmd.Wait()
		_ = json.Unmarshal(c.stderr.Bytes(), &event)
		t.Fatal("daemon start failed", event.Reason)
	}
	if bytes.Contains(line, []byte(w.dir)) || json.Unmarshal(line, &event) != nil || event.Msg != "ready" || event.Recovered == nil || *event.Recovered != recovered {
		t.Fatal("invalid daemon startup")
	}
	c.generation, err = strconv.ParseUint(event.Generation, 10, 64)
	if err != nil || c.generation == 0 {
		t.Fatal("missing generation")
	}
	line, err = reader.ReadSlice('\n')
	if err != nil || json.Unmarshal(line, &event) != nil || event.Msg != "provider_capacity" {
		t.Fatal("missing capacity sample")
	}
	t.Log("first provider capacity observation", event.Reason)
	return c
}

func (w paperWorkflow) cli(t *testing.T, wantErr string, args ...string) map[string]any {
	t.Helper()
	cmd := w.command(t, "bunker", args...)
	var log bytes.Buffer
	cmd.Stderr = &log
	out, err := cmd.Output()
	if (err == nil) != (wantErr == "") || strings.TrimSpace(log.String()) != wantErr || (err != nil && len(out) > 0) || bytes.Contains(out, []byte(w.dir)) {
		t.Fatalf("%s produced unexpected output or status %v, diagnostic %q", args[0], err, log.String())
	}
	var data map[string]any
	if err == nil && json.Unmarshal(out, &data) != nil {
		t.Fatalf("invalid %s receipt", args[0])
	}
	return data
}

func (w paperWorkflow) checkScope(t *testing.T, generation uint64) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for _, role := range []string{"desktop", "lifecycle", "cli"} {
		client, err := api.Dial(ctx, w.dir, role)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		request := &v1.InvokeRequest{Header: client.Header("scope"), Generation: generation, Route: v1.InvokeRequest_ROUTE_DOCUMENT, Payload: []byte("p002")}
		if role != "cli" {
			if _, err := client.Invoke(ctx, request); status.Code(err) != codes.PermissionDenied {
				t.Fatal("invocation scope escalation", role, err)
			}
			if _, err := client.CancelInvocation(ctx, &v1.CancelInvocationRequest{Header: client.Header("stop"), Generation: generation, InvocationId: "scope"}); status.Code(err) != codes.PermissionDenied {
				t.Fatal("cancel scope escalation", role, err)
			}
			continue
		}
		for _, bad := range [][]byte{[]byte("../../file"), {0xff}, bytes.Repeat([]byte("x"), paper.MaxInput+1)} {
			request.Payload = bad
			if _, err := client.Invoke(ctx, request); status.Code(err) != codes.InvalidArgument {
				t.Fatal("invalid input accepted", err)
			}
		}
		if _, err := client.CancelInvocation(ctx, &v1.CancelInvocationRequest{Header: client.Header("same"), Generation: generation, InvocationId: "same"}); status.Code(err) != codes.InvalidArgument {
			t.Fatal("cancel shared target ID", err)
		}
	}
}

func (w paperWorkflow) checkQueries(t *testing.T, generation string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(w.root, "tests/fixtures/papers.json"))
	if err != nil {
		t.Fatal(err)
	}
	var corpus []struct{ Route, Input, Reply, Failure string }
	if json.Unmarshal(data, &corpus) != nil || len(corpus) == 0 {
		t.Fatal("missing golden replies")
	}
	for i, row := range corpus {
		want := ""
		if row.Failure != "" {
			want = "control resource not found"
			if row.Route != "document" {
				want = "invalid control arguments"
			}
		}
		id := "fixture-" + strconv.Itoa(i)
		result := w.cli(t, want, "invoke", row.Route, row.Input, "--id", id)
		if want == "" && (result["request_id"] != id || result["generation"] != generation || result["component_sha256"] != paper.ComponentSHA256 || result["reply"] != row.Reply) {
			t.Fatalf("fixture %d mismatch", i)
		}
	}
	w.cli(t, "control request conflicts with existing state", "invoke", "document", "p002", "--id", "fixture-0")
	w.cli(t, "control resource not found", "cancel-invocation", "fixture-0", "--generation", generation)
	w.cli(t, "context deadline exceeded", "invoke", "search", "search", "--id", "expired", "--timeout", "1ns")
}

func (w paperWorkflow) checkCancel(t *testing.T, generation string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	client, err := api.Dial(ctx, w.dir, "cli")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	cmd := w.command(t, "bunker", "invoke", "search", "search", "--id", "active", "--generation", generation)
	var stdout, stderr bytes.Buffer
	cmd.Stderr, cmd.Stdout = &stderr, &stdout
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	for {
		s, err := client.GetStatus(ctx, &v1.StatusRequest{Header: client.Header("")})
		if err != nil {
			t.Fatal("did not observe active query", err)
		}
		if s.ActiveJobs == 1 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	ack := w.cli(t, "", "cancel-invocation", "active", "--generation", generation)
	if id, _ := ack["request_id"].(string); id == "" || id == "active" {
		t.Fatal("wrong cancellation receipt")
	}
	if err := cmd.Wait(); err == nil || stdout.Len() != 0 || strings.TrimSpace(stderr.String()) != "context canceled" {
		t.Fatal("canceled invocation returned an unexpected response")
	}
	if s := w.cli(t, "", "status"); s["activeJobs"] != float64(0) || s["generation"] != generation {
		t.Fatal("reservation remained after cancellation")
	}
	if entries, err := os.ReadDir(filepath.Join(w.dir, "paper")); err != nil || len(entries) != 2 {
		t.Fatal("worker staging leak")
	}
	w.cli(t, "control request conflicts with existing state", "invoke", "search", "search", "--id", "active")
}

func testPaperWorkflow(t *testing.T) {
	w := installPaper(t)
	daemon := w.start(t, true, false)
	generation := strconv.FormatUint(daemon.generation, 10)
	if s := w.cli(t, "", "status"); s["generation"] != generation || s["capabilities"] != float64(511) || s["state"] != "STATE_READY" {
		t.Fatal("mismatched daemon profile")
	}
	w.checkScope(t, daemon.generation)
	w.checkQueries(t, generation)
	w.checkCancel(t, generation)
	daemon.stop(t, syscall.SIGKILL)
	next := w.start(t, true, true)
	if next.generation <= daemon.generation {
		t.Fatal("stale generation")
	}
	w.cli(t, "control precondition failed", "invoke", "search", "search", "--id", "active", "--generation", generation)
	w.cli(t, "control precondition failed", "cancel-invocation", "active", "--generation", generation)
	generation = strconv.FormatUint(next.generation, 10)
	if got := w.cli(t, "", "invoke", "document", "p002", "--id", "active", "--generation", generation); got["reply"] != "Encrypted search" || got["generation"] != generation {
		t.Fatal("restart did not reset invocation namespace")
	}
	w.cli(t, "", "drain")
	w.cli(t, "control resource limit reached", "invoke", "search", "x", "--id", "drained")
	w.cli(t, "", "stop")
	if err := next.cmd.Wait(); err != nil {
		t.Fatal("graceful exit", err)
	}
	off := w.start(t, false, false)
	w.cli(t, "control precondition failed", "invoke", "search", "x", "--id", "off")
	w.cli(t, "", "stop")
	if err := off.cmd.Wait(); err != nil {
		t.Fatal("disabled daemon exit", err)
	}
	bad := w.command(t, "bunkerd", "run", "--paper-worker-sha256", strings.Repeat("a", 64))
	var log bytes.Buffer
	bad.Stderr = &log
	if out, err := bad.Output(); err == nil || len(out) != 0 || !strings.Contains(log.String(), "paper_unavailable") {
		t.Fatal("worker pin mismatch not refused at startup")
	}
}
