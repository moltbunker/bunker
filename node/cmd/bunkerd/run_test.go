package main

import (
	"bufio"
	worker "bunker.local/node/internal/runtime"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"
)

// Each child enters the real daemon main, including Cobra and OS signals.
// Only the parent runs the test suite. No child inherits the user's environment.
func TestMain(m *testing.M) {
	worker.MaybeEnterLauncher()
	if os.Getenv("BUNKERD_TEST_CHILD") == "1" && len(os.Args) > 1 && os.Args[1] == "run" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func testDirectory(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil || os.Chmod(dir, 0o700) != nil {
		t.Fatal("resolve disposable directory")
	}
	return dir
}

func childCommand(t *testing.T, dir string, limit time.Duration, args ...string) *exec.Cmd {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal("locate test executable")
	}
	ctx, cancel := context.WithTimeout(t.Context(), limit)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, exe, append([]string{"run"}, args...)...)
	cmd.Dir = dir
	cmd.Env = []string{"BUNKERD_TEST_CHILD=1", "GORACE=atexit_sleep_ms=0"}
	cmd.WaitDelay = time.Second
	return cmd
}

type child struct {
	cmd        *exec.Cmd
	generation uint64
	stderr     bytes.Buffer
}

func start(t *testing.T, path string, wantRecovered bool) *child {
	t.Helper()
	c := &child{cmd: childCommand(t, filepath.Dir(path), 25*time.Second, "--profile", path)}
	c.cmd.Stderr = &c.stderr
	out, err := c.cmd.StdoutPipe()
	if err != nil {
		t.Fatal("prepare daemon output")
	}
	if err := c.cmd.Start(); err != nil {
		t.Fatal("start daemon child")
	}
	t.Cleanup(func() {
		if c.cmd.ProcessState == nil {
			_ = c.cmd.Process.Kill()
			_ = c.cmd.Wait()
		}
	})
	// CommandContext also bounds this read if the child never becomes ready.
	line, err := bufio.NewReaderSize(out, 1024).ReadSlice('\n')
	if err != nil || bytes.Contains(line, []byte(path)) {
		t.Fatal("missing or unredacted daemon readiness event")
	}
	var ready struct {
		Msg, Level, Generation string
		Recovered              *bool
	}
	if json.Unmarshal(line, &ready) != nil || ready.Msg != "ready" || ready.Level != "INFO" ||
		ready.Recovered == nil || *ready.Recovered != wantRecovered {
		t.Fatal("incorrect daemon readiness or recovery state")
	}
	c.generation, err = strconv.ParseUint(ready.Generation, 10, 64)
	if err != nil || c.generation == 0 {
		t.Fatal("invalid daemon generation")
	}
	return c
}

func (c *child) stop(t *testing.T, signal syscall.Signal) {
	t.Helper()
	if err := c.cmd.Process.Signal(signal); err != nil {
		t.Fatal("signal daemon child")
	}
	err := c.cmd.Wait()
	if c.stderr.Len() != 0 {
		t.Fatal("unexpected daemon diagnostics")
	}
	if signal == syscall.SIGKILL {
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != signal {
			t.Fatal("expected abrupt exit")
		}
	} else if err != nil {
		t.Fatal("daemon did not shut down cleanly")
	}
}

func expectRefusal(t *testing.T, dir, reason string, args ...string) {
	t.Helper()
	cmd := childCommand(t, dir, 5*time.Second, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	var exit *exec.ExitError
	if err := cmd.Run(); !errors.As(err, &exit) || exit.ExitCode() != 1 || stdout.Len() != 0 {
		t.Fatal("expected refusal before readiness")
	}
	var event struct{ Msg, Level, Reason string }
	if json.Unmarshal(stderr.Bytes(), &event) != nil || event.Msg != "failed" || event.Level != "ERROR" ||
		event.Reason != reason || bytes.Contains(stderr.Bytes(), []byte(dir)) || bytes.Contains(stderr.Bytes(), []byte("sensitive-marker")) {
		t.Fatal("unexpected or unredacted daemon error")
	}
}

func TestDaemonLifecycle(t *testing.T) {
	dir := testDirectory(t)
	path := filepath.Join(dir, "node")
	first := start(t, path, false)
	expectRefusal(t, dir, "profile_locked", "--profile", path)
	other := start(t, filepath.Join(dir, "other"), false)
	other.stop(t, syscall.SIGINT)
	first.stop(t, syscall.SIGTERM)

	second := start(t, path, false)
	second.stop(t, syscall.SIGKILL)
	recovered := start(t, path, true)
	recovered.stop(t, syscall.SIGTERM)
	clean := start(t, path, false)
	clean.stop(t, syscall.SIGINT)

	if !(first.generation < second.generation && second.generation < recovered.generation && recovered.generation < clean.generation) {
		t.Fatal("generation did not advance across process restarts")
	}
}

func TestDaemonRefusesUnsafeInput(t *testing.T) {
	dir := testDirectory(t)
	expectRefusal(t, dir, "invalid_profile")
	expectRefusal(t, dir, "invalid_profile", "--profile", "sensitive-marker")
	expectRefusal(t, dir, "invalid_command", "--sensitive-marker")
	expectRefusal(t, dir, "paper_unavailable", "--profile", dir, "--paper-worker-sha256=")
	if err := os.WriteFile(filepath.Join(dir, "node.toml"), []byte("sensitive-marker = true"), 0o600); err != nil {
		t.Fatal("write invalid disposable settings")
	}
	expectRefusal(t, dir, "invalid_profile", "--profile", dir)
}

func TestDaemonLeavesInvalidStoreIntact(t *testing.T) {
	dir := testDirectory(t)
	db := filepath.Join(dir, "node.sqlite")
	data := []byte("sensitive-marker invalid database")
	if err := os.WriteFile(db, data, 0o600); err != nil {
		t.Fatal("write disposable invalid database")
	}
	expectRefusal(t, dir, "storage_unavailable", "--profile", dir)
	if got, err := os.ReadFile(db); err != nil || !bytes.Equal(data, got) {
		t.Fatal("modified invalid database during startup")
	}
}

func TestCancelledStartupCreatesNothing(t *testing.T) {
	path := filepath.Join(testDirectory(t), "node")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := run(ctx, path, slog.New(slog.DiscardHandler), runOptions{}); !errors.Is(err, context.Canceled) {
		t.Fatal("ignored cancellation")
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("created a profile after cancellation")
	}
}

func TestProviderCanStartWithoutOwnerButCannotRotateSilently(t *testing.T) {
	dir := testDirectory(t)
	path := filepath.Join(dir, "first")
	other := filepath.Join(dir, "second")
	start(t, path, false).stop(t, syscall.SIGTERM)
	start(t, other, false).stop(t, syscall.SIGTERM)
	keys := filepath.Join(path, "peer-identity")
	saved := filepath.Join(dir, "saved")
	if err := os.Rename(keys, saved); err != nil {
		t.Fatal(err)
	}
	expectRefusal(t, dir, "identity_unavailable", "--profile", path)
	if _, err := os.Lstat(keys); !os.IsNotExist(err) {
		t.Fatal("silently provisioned new peer")
	}
	if err := os.Rename(filepath.Join(other, "peer-identity"), keys); err != nil {
		t.Fatal(err)
	}
	expectRefusal(t, dir, "identity_unavailable", "--profile", path)
	if err := os.Rename(keys, filepath.Join(other, "peer-identity")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(saved, keys); err != nil {
		t.Fatal(err)
	}
	start(t, path, true).stop(t, syscall.SIGTERM)
}
