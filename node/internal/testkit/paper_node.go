//go:build integration

package testkit

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// PaperNode starts the matching test daemon with no owner or network. A
// stopped controller for checkpoint and qualification must be a different
// profile. The command receives only this disposable node's absolute path.
func PaperNode(t testing.TB, daemon string) string {
	t.Helper()
	root, err := os.MkdirTemp("/tmp", "bk-paper-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "node")
	ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), 5*time.Minute)
	cmd := exec.CommandContext(ctx, daemon, "run", "--profile", dir, "--agents")
	cmd.Dir, cmd.Env = root, []string{}
	if err = cmd.Start(); err != nil {
		cancel()
		t.Fatal("paper node start", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	t.Cleanup(func() {
		defer cancel()
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case err := <-done:
			if err != nil {
				t.Error("paper node stop", err)
			}
		case <-time.After(15 * time.Second):
			cancel()
			<-done
			t.Error("paper node shutdown timed out")
		}
	})
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if conn, err := net.DialTimeout("unix", filepath.Join(dir, "control.sock"), time.Second); err == nil {
			conn.Close()
			return dir
		}
	}
	t.Fatal("paper node did not start")
	return ""
}
