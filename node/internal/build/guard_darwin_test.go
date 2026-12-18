//go:build darwin && cgo

package build

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"bunker.local/node/internal/build/vmimage"
	"bunker.local/node/internal/runtime"
)

func TestMain(m *testing.M) {
	runtime.MaybeEnterLauncher()
	if len(os.Args) > 1 && os.Args[1] == guardMode {
		os.Exit(bootGuardMain())
	}
	if filepath.Base(os.Args[0]) == hvfExecutable {
		os.Exit(testGuardVM())
	}
	os.Exit(m.Run())
}

// Exercise the handoff independently of any compiler or actual VM.
// Only the disposable copy of this test binary can act as a silent child.
func launchGuardFixture(t *testing.T, budget time.Duration) (*bootGuard, string) {
	t.Helper()
	dir, err := hvfTempDir(testBootRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	c := vmimage.NewConsole()
	t.Cleanup(c.Discard)
	ctx, cancel := context.WithTimeout(t.Context(), budget)
	t.Cleanup(cancel)
	g, err := startBootGuard(ctx, dir, c, 1024, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.abort)
	return g, dir
}

func checkGuardFailure(t *testing.T, g *bootGuard, dir string) {
	t.Helper()
	select {
	case <-g.done:
	case <-time.After(4 * time.Second):
		t.Fatal("unreaped guard")
	}
	if g.success {
		t.Fatal("guard accepted a failed launch")
	}
	if _, err := os.Lstat(dir); !os.IsNotExist(err) {
		t.Fatal("stale staging directory", err)
	}
}

func TestBootGuardHandoff(t *testing.T) {
	for _, test := range []struct {
		name    string
		message []byte
	}{
		{"eof", nil}, {"invalid", []byte{'X'}}, {"duplicate", []byte{guardStart, guardStart}}, {"missing-media", []byte{guardStart}},
	} {
		t.Run(test.name, func(t *testing.T) {
			g, dir := launchGuardFixture(t, 12*time.Second)
			if test.message == nil {
				g.abort()
				g.abort()
			} else if _, err := g.life.Write(test.message); err != nil {
				t.Fatal(err)
			}
			checkGuardFailure(t, g, dir)
		})
	}
}

func TestBootGuardTimeoutWhileStaging(t *testing.T) {
	g, dir := launchGuardFixture(t, 1500*time.Millisecond)
	if err := g.root.WriteFile("kernel", []byte("partial"), 0400); err != nil {
		t.Fatal(err)
	}
	// The controller remains alive with its writer open. The guardian has
	// an independent absolute deadline, even if the caller never invokes run.
	checkGuardFailure(t, g, dir)
	if result, err := g.run(t.Context()); result != nil || err != ErrEnvironment {
		t.Fatal("late launch", err)
	}
}

func stageSilentGuardFixture(t *testing.T, g *bootGuard) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	image, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []struct {
		name string
		data []byte
		mode os.FileMode
	}{
		{"kernel", []byte("kernel"), 0400},
		{"boot.cpio", []byte("boot"), 0400},
		{hvfExecutable, image, 0500},
	} {
		if err := g.root.WriteFile(part.name, part.data, part.mode); err != nil {
			t.Fatal(err)
		}
	}
}

func TestBootGuardCancelsSilentVM(t *testing.T) {
	g, dir := launchGuardFixture(t, 15*time.Second)
	stageSilentGuardFixture(t, g)
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	observed := make(chan bool, 1)
	go func() {
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				observed <- false
				return
			case <-ticker.C:
			}
			markers, err := filepath.Glob(filepath.Join(filepath.Dir(dir), "vm-*"))
			if err == nil && len(markers) == 1 {
				// The child must never exist before durable quarantine.
				st, err := os.Lstat(filepath.Join(filepath.Dir(dir), flightName))
				observed <- err == nil && st.Mode() == 0600 && st.Size() > 0
				cancel()
				return
			}
		}
	}()
	result, err := g.run(ctx)
	cancel()
	if !<-observed || result != nil || err != context.Canceled || g.console.Fresh() || g.console.Refusal() != "" {
		t.Fatal("cancellation lost or output retained", err)
	}
	checkGuardFailure(t, g, dir)
	if _, err := os.Lstat(filepath.Join(filepath.Dir(dir), flightName)); !os.IsNotExist(err) || g.uncertain {
		t.Fatal("cancellation with confirmed wait did not clear the flight", err)
	}
	if result, err := g.run(t.Context()); result != nil || err != ErrConsumed {
		t.Fatal("reused guard", err)
	}
}

func TestBootGuardCleanupScope(t *testing.T) {
	g, dir := launchGuardFixture(t, 10*time.Second)
	// A replaced file can't grant cleanup permission over the target.
	target := filepath.Join(filepath.Dir(dir), "unrelated")
	if err := os.WriteFile(target, []byte("intact"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "kernel")); err != nil {
		t.Fatal(err)
	}
	if err := g.root.WriteFile("unknown", []byte("retain"), 0600); err != nil {
		t.Fatal(err)
	}
	if result, err := g.run(t.Context()); result != nil || err != ErrEnvironment {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(target); err != nil || string(b) != "intact" {
		t.Fatal("target changed", err)
	}
	if names, err := os.ReadDir(dir); err != nil || len(names) != 1 || names[0].Name() != "unknown" {
		t.Fatal("unexpected cleanup", err)
	}
}

func TestBootGuardRefusesInvalidExecutable(t *testing.T) {
	g, dir := launchGuardFixture(t, 12*time.Second)
	for _, file := range []struct {
		name string
		mode os.FileMode
	}{
		{"kernel", 0400}, {"boot.cpio", 0400}, {hvfExecutable, 0500},
	} {
		// Native spawn must decline a non-executable image without a
		// shell fallback. The guardian still owns and clears its marker.
		if err := g.root.WriteFile(file.name, []byte{0, 0, 0, 0}, file.mode); err != nil {
			t.Fatal(err)
		}
	}
	if result, err := g.run(t.Context()); result != nil || err != ErrEnvironment {
		t.Fatal("accepted invalid executable", err)
	}
	checkGuardFailure(t, g, dir)
	if !g.transferred || g.uncertain {
		t.Fatal("refusal to spawn left unconfirmed custody")
	}
	if entries, err := os.ReadDir(filepath.Dir(dir)); err != nil || len(entries) != 0 {
		t.Fatal("workspace remained quarantined", err)
	}
}

func TestBootGuardFailureRetriesOnlyKnownFiles(t *testing.T) {
	g, dir := launchGuardFixture(t, 12*time.Second)
	// A directory at the first expected name must not suppress the
	// remaining unlink attempts. It must not be recursively deleted.
	if err := g.root.Mkdir("kernel", 0700); err != nil {
		t.Fatal(err)
	}
	if err := g.root.WriteFile("boot.cpio", []byte("partial"), 0400); err != nil {
		t.Fatal(err)
	}
	if err := g.life.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-g.done:
	case <-time.After(4 * time.Second):
		t.Fatal("guardian did not finish")
	}
	if _, err := g.root.Stat("boot.cpio"); !os.IsNotExist(err) || g.success {
		t.Fatal("failed cleanup skipped a known file")
	}
	// Simulate staging one more file after the guardian's final unlink.
	if err := g.root.WriteFile(hvfExecutable, []byte("late"), 0400); err != nil {
		t.Fatal(err)
	}
	g.abort()
	if left, err := os.ReadDir(dir); err != nil || len(left) != 1 || left[0].Name() != "kernel" || !left[0].IsDir() {
		t.Fatal("controller failed to reconcile known files", err)
	}
}

func TestBootGuardCancelledBeforeStart(t *testing.T) {
	dir, err := hvfTempDir(testBootRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if g, err := startBootGuard(ctx, dir, vmimage.NewConsole(), 1024, [32]byte{1}); err != context.Canceled || g != nil {
		t.Fatal("pre-cancelled guard admitted", err)
	}
	if _, err := os.Lstat(dir); !os.IsNotExist(err) {
		t.Fatal("empty directory left behind", err)
	}
}

func TestBootGuardExclusiveWorkspace(t *testing.T) {
	root := testBootRoot(t)
	start := func() (*bootGuard, error) {
		t.Helper()
		dir, err := hvfTempDir(root)
		if err != nil {
			t.Fatal(err)
		}
		c := vmimage.NewConsole()
		t.Cleanup(c.Discard)
		g, err := startBootGuard(t.Context(), dir, c, 1024, [32]byte{1})
		if g != nil {
			t.Cleanup(g.abort)
		}
		return g, err
	}
	first, err := start()
	if err != nil {
		t.Fatal(err)
	}
	if other, err := start(); err != ErrEnvironment || other != nil {
		t.Fatal("two independent controllers entered a shared workspace")
	}
	if dirs, err := os.ReadDir(root); err != nil || len(dirs) != 1 {
		t.Fatal("rejected admission left a second staging directory")
	}
	first.abort()
	next, err := start()
	if err != nil {
		t.Fatal("workspace still busy after confirmed exit", err)
	}
	next.abort()
	if dirs, err := os.ReadDir(root); err != nil || len(dirs) != 0 {
		t.Fatal("unexpected persistent lock file or stage", err)
	}
}
