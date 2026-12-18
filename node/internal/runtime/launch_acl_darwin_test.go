//go:build darwin && cgo

package runtime

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/darwinacl"
)

// Tests only modify private disposable fixtures. Check the mode separately
// so a refusal based solely on traditional permission bits cannot pass.
func testACL(t *testing.T, path, rule string) {
	t.Helper()
	before, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	args := []string{"-N", path}
	if rule != "" {
		args = []string{"+a", rule, path}
	}
	cmd := exec.CommandContext(ctx, "/bin/chmod", args...)
	cmd.Env = []string{"LC_ALL=C"}
	if err := cmd.Run(); err != nil {
		t.Fatal("disposable ACL change", err)
	}
	after, err := os.Lstat(path)
	if err != nil || after.Mode() != before.Mode() || !os.SameFile(before, after) {
		t.Fatal("ACL fixture changed identity or mode")
	}
}

func TestRuntimeDirectoryACL(t *testing.T) {
	root := scratch(t)
	path := filepath.Join(root, "launch")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if !privateDir(path) || !darwinacl.StrictDir(path) {
		t.Fatal("private baseline rejected")
	}
	if strings.HasPrefix(path, "/private/var/") || strings.HasPrefix(path, "/private/tmp/") {
		if !privateDir(strings.TrimPrefix(path, "/private")) {
			t.Fatal("system temporary directory alias refused")
		}
	}
	alias := filepath.Join(root, "alias")
	if err := os.Symlink(root, alias); err != nil {
		t.Fatal(err)
	}
	if privateDir(filepath.Join(alias, "launch")) {
		t.Fatal("followed a private ancestor symlink")
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if f.Close() != nil || darwinacl.Empty(f) {
		t.Fatal("failed ACL lookup granted access")
	}
	// A conventional home directory can deny deletion. The builder
	// independently requires an entirely ACL-free hierarchy.
	testACL(t, root, "everyone deny delete")
	defer testACL(t, root, "")
	if !privateDir(path) || privateDir(root) || darwinacl.StrictDir(path) {
		t.Fatal("misclassified deny-only ancestor")
	}
	testACL(t, root, "everyone allow delete_child")
	if privateDir(path) {
		t.Fatal("an additional access grant was hidden by a denial")
	}
}

func TestRuntimeStagedDigest(t *testing.T) {
	scratchDir := scratch(t)
	dir := filepath.Join(scratchDir, "launch")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "worker")
	w := workerImage{scratch: scratchDir, pin: sha256.Sum256([]byte("original"))}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0500)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString("original"); err != nil {
		t.Fatal(err)
	}
	expected, err := f.Stat()
	if err != nil || !w.stageMatches(dir, expected, true) {
		t.Fatal("valid pinned staging refused", err)
	}
	// A pre-existing descriptor can alter content without a path,
	// permission, inode, link count or size change.
	if _, err := f.WriteAt([]byte("modified"), 0); err != nil {
		t.Fatal(err)
	}
	if !w.stageMatches(dir, expected, false) || w.stageMatches(dir, expected, true) {
		t.Fatal("same-size staging drift missed")
	}
}

func TestRuntimeInstalledACL(t *testing.T) {
	ctx := t.Context()
	pin := strings.Repeat("a", 64)
	for _, change := range []string{"profile", "paper", "file", "inherited", "during-copy"} {
		t.Run(change, func(t *testing.T) {
			profile := scratch(t)
			dir := filepath.Join(profile, "paper")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(dir)
			if err != nil {
				t.Fatal(err)
			}
			data := []byte("pinned")
			w := workerImage{binary: filepath.Join(dir, "bunker-worker"), scratch: dir, installed: info, pin: sha256.Sum256(data)}
			if err := os.WriteFile(w.binary, data, 0500); err != nil {
				t.Fatal(err)
			}
			f, err := w.open()
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			want := ErrIsolation
			switch change {
			case "profile", "paper":
				path := profile
				if change == "paper" {
					path = dir
				}
				testACL(t, path, "everyone allow list")
				if files, err := loadPaperFiles(ctx, profile, pin, nil); files != nil || !errors.Is(err, ErrIsolation) {
					t.Fatal("unsafe installation reached component loading", err)
				}
			case "file":
				testACL(t, w.binary, "everyone allow write")
				want = ErrExecutable
			case "inherited":
				testACL(t, dir, "everyone allow read,file_inherit,directory_inherit")
				if err := os.Remove(w.binary); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(w.binary, data, 0500); err != nil {
					t.Fatal(err)
				}
				testACL(t, dir, "")
				if !privateDir(dir) {
					t.Fatal("fixture directory ACL not cleared")
				}
				want = ErrExecutable
			case "during-copy":
				mutate := duringSnapshot(func() { testACL(t, w.binary, "everyone allow write") })
				if err := w.snapshot(mutate, f, int64(len(data))); !errors.Is(err, ErrExecutable) {
					t.Fatal("ignored new access on an open descriptor", err)
				}
				want = ErrExecutable
			}
			if opened, err := w.open(); opened != nil || !errors.Is(err, want) {
				t.Fatal("reopened image after ACL change", err)
			}
		})
	}
}
