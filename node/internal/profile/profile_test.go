//go:build darwin || linux

package profile

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"bunker.local/node/internal/settings"
	"golang.org/x/sys/unix"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func opened(t *testing.T, path string) *Profile {
	t.Helper()
	p, err := Open(path)
	must(t, err)
	t.Cleanup(func() { must(t, p.Close()) })
	return p
}

func denied(t *testing.T, path string, want error) {
	t.Helper()
	p, err := Open(path)
	if p != nil {
		p.Close()
		t.Fatal("unexpectedly opened a profile")
	}
	if !errors.Is(err, want) {
		t.Fatalf("expected %v, got %v", want, err)
	}
	if strings.Contains(err.Error(), "private-test-marker") {
		t.Fatal("exposed private input")
	}
}

func TestExistingProfile(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "absent", "node")
	if p, err := OpenExisting(dir); p != nil || err == nil {
		t.Fatal("created a profile")
	}
	if _, err := os.Lstat(filepath.Dir(dir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("created an intermediate directory", err)
	}
	original := opened(t, dir)
	if p, err := OpenExisting(dir); p != nil || !errors.Is(err, ErrLocked) {
		t.Fatal("stole the lock", err)
	}
	must(t, original.Close())
	other := filepath.Join(root, "other")
	must(t, os.Symlink(dir, other))
	if p, err := OpenExisting(other); p != nil || err == nil {
		t.Fatal("accepted a symlink")
	}
	p, err := OpenExisting(dir)
	must(t, err)
	denied(t, dir, ErrLocked)
	must(t, p.Close())
}

func TestPrivateDefaultsAndSettings(t *testing.T) {
	t.Setenv("TMPDIR", "/tmp")
	path := filepath.Join(t.TempDir(), "missing", "node")
	p := opened(t, path)
	resolved, err := filepath.EvalSymlinks(path)
	must(t, err)
	if p.Dir() != resolved || !filepath.IsAbs(p.Dir()) || p.Settings() != settings.Defaults() {
		t.Fatal("unexpected profile path or default settings")
	}
	for _, dir := range []string{p.Dir(), filepath.Dir(p.Dir())} {
		info, err := os.Stat(dir)
		must(t, err)
		if !info.IsDir() || info.Mode().Perm() != 0o700 {
			t.Fatal("unsafe created directory")
		}
	}
	denied(t, resolved, ErrLocked)
	must(t, p.Close())
	settingsFile := filepath.Join(path, "node.toml")
	must(t, os.WriteFile(settingsFile, []byte("version=1\n[limits]\nmax_jobs=2\n"), 0o400))
	next := opened(t, path+"/")
	if next.Settings().Limits.MaxJobs != 2 {
		t.Fatal("did not load local settings")
	}
	must(t, p.Close())
	denied(t, path, ErrLocked)
}

func TestConcurrentAcquireAndClose(t *testing.T) {
	const attempts = 16
	path := filepath.Join(t.TempDir(), "node")
	start := make(chan struct{})
	results := make(chan *Profile, attempts)
	var wg sync.WaitGroup
	for range attempts {
		wg.Go(func() {
			<-start
			p, err := Open(path)
			if err != nil && !errors.Is(err, ErrLocked) {
				t.Errorf("open: %v", err)
			}
			if p != nil {
				results <- p
			}
		})
	}
	close(start)
	wg.Wait()
	close(results)
	if len(results) != 1 {
		t.Fatalf("expected exactly one writer, got %d", len(results))
	}
	winner := <-results
	// A different profile remains usable during contention.
	opened(t, filepath.Join(filepath.Dir(path), "other"))
	for range attempts {
		wg.Go(func() {
			if err := winner.Close(); err != nil {
				t.Errorf("close: %v", err)
			}
		})
	}
	wg.Wait()
	opened(t, path)
}

func TestProcessExit(t *testing.T) {
	// The test child intentionally skips deferred cleanup and exits without
	// calling Close. An independent process must then be able to acquire it.
	if path := os.Getenv("BUNKER_TEST_CHILD_PROFILE"); path != "" {
		p, err := Open(path)
		if os.Getenv("BUNKER_TEST_CHILD_LOCKED") == "yes" {
			if p == nil && errors.Is(err, ErrLocked) {
				os.Exit(0)
			}
		} else if err == nil && p != nil {
			os.Exit(0)
		}
		os.Exit(1)
	}
	path := filepath.Join(t.TempDir(), "node")
	testBin, err := os.Executable()
	must(t, err)
	child := func(locked bool) {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, testBin, "-test.run=^TestProcessExit$")
		cmd.Env = []string{"BUNKER_TEST_CHILD_PROFILE=" + path}
		if locked {
			cmd.Env = append(cmd.Env, "BUNKER_TEST_CHILD_LOCKED=yes")
		}
		must(t, cmd.Run())
	}
	p := opened(t, path)
	child(true)
	must(t, p.Close())
	child(false)
	opened(t, path)
}

func TestBadSettingsReleaseLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private-test-marker")
	must(t, os.Mkdir(path, 0o700))
	file := filepath.Join(path, "node.toml")
	for _, invalid := range []string{"version=1\nprivate-test-marker=1", strings.Repeat(" ", settings.MaxBytes+1)} {
		must(t, os.WriteFile(file, []byte(invalid), 0o600))
		denied(t, path, settings.ErrInvalid)
	}
	must(t, os.WriteFile(file, []byte("version=1"), 0o600))
	opened(t, path)
}

func TestRejectUnsafePaths(t *testing.T) {
	parent := t.TempDir()
	real := filepath.Join(parent, "private-test-marker")
	must(t, os.Mkdir(real, 0o700))
	link := filepath.Join(parent, "link")
	must(t, os.Symlink(real, link))
	regular := filepath.Join(parent, "regular")
	must(t, os.WriteFile(regular, []byte("test"), 0o600))
	for _, path := range []string{"", "/", "relative", "./node", parent + "/../node", parent + "/./node", real + "\x00", link, link + "/", filepath.Join(link, "node"), regular} {
		denied(t, path, ErrUnsafe)
	}
	must(t, os.Chmod(real, 0o750))
	denied(t, real, ErrUnsafe)
	must(t, os.Chmod(real, 0o770))
	denied(t, filepath.Join(real, "child"), ErrUnsafe)
	if _, err := os.Stat(filepath.Join(real, "child")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("created child under unsafe parent")
	}
	must(t, os.Chmod(real, os.ModeSticky|0o777))
	opened(t, filepath.Join(real, "child"))
}

func TestRejectUnsafeSettings(t *testing.T) {
	for _, kind := range []string{"readable", "writable", "executable", "symlink", "dangling", "hardlink", "directory", "fifo"} {
		t.Run(kind, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "node")
			must(t, os.Mkdir(path, 0o700))
			config := filepath.Join(path, "node.toml")
			other := filepath.Join(path, "private-test-marker")
			must(t, os.WriteFile(other, []byte("version=1"), 0o600))
			switch kind {
			case "symlink":
				must(t, os.Symlink(other, config))
			case "dangling":
				must(t, os.Symlink(other+"-missing", config))
			case "hardlink":
				must(t, os.Link(other, config))
			case "directory":
				must(t, os.Mkdir(config, 0o700))
			case "fifo":
				must(t, unix.Mkfifo(config, 0o600))
			default:
				mode := map[string]os.FileMode{"readable": 0o644, "writable": 0o620, "executable": 0o700}[kind]
				must(t, os.WriteFile(config, []byte("version=1"), 0o600))
				must(t, os.Chmod(config, mode))
			}
			denied(t, path, ErrUnsafe)
		})
	}
}

func TestForeignOwnership(t *testing.T) {
	// Check foreign UIDs without requiring administrator privileges.
	const uid = 1000
	st := unix.Stat_t{Uid: 1001, Mode: unix.S_IFDIR | 0o700}
	if trustedDirectory(&st, uid, true) || trustedDirectory(&st, uid, false) {
		t.Fatal("foreign directory accepted")
	}
	st.Mode = unix.S_IFREG | 0o600
	st.Nlink = 1
	if privateFile(&st, uid) {
		t.Fatal("foreign configuration accepted")
	}
}
