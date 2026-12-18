package runtime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func scratch(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil || os.Chmod(dir, 0700) != nil {
		t.Fatal("temporary directory permissions")
	}
	return dir
}

type duringSnapshot func()

func (mutate duringSnapshot) Write(p []byte) (int, error) {
	mutate()
	return len(p), nil
}

func TestInstalledSnapshotChecksOriginalDescriptor(t *testing.T) {
	for _, drift := range []string{"mode", "link"} {
		t.Run(drift, func(t *testing.T) {
			dir := scratch(t)
			parent, err := os.Stat(dir)
			if err != nil {
				t.Fatal(err)
			}
			data := []byte("pinned")
			path := filepath.Join(dir, "bunker-worker")
			if err := os.WriteFile(path, data, 0500); err != nil {
				t.Fatal(err)
			}
			image := workerImage{binary: path, pin: sha256.Sum256(data), scratch: dir, installed: parent}
			f, err := image.open()
			if !launchChecksSupported {
				if f != nil || !errors.Is(err, ErrIsolation) {
					t.Fatal("opened an image without directory checks", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			// Leave a perfectly valid replacement at the original name while
			// changing only the inode already open in the snapshotter.
			moved := filepath.Join(dir, "original")
			changed := false
			mutate := duringSnapshot(func() {
				if changed {
					return
				}
				if err := os.Rename(path, moved); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, data, 0500); err != nil {
					t.Fatal(err)
				}
				if drift == "mode" {
					if err := os.Chmod(moved, 0700); err != nil {
						t.Fatal(err)
					}
				} else if err := os.Link(moved, filepath.Join(dir, "alias")); err != nil {
					t.Fatal(err)
				}
				changed = true
			})
			if err := image.snapshot(mutate, f, int64(len(data))); !changed || !errors.Is(err, ErrExecutable) {
				t.Fatal("snapshot accepted metadata drift", err)
			}
			unsafe := image
			unsafe.binary = moved
			if opened, err := unsafe.open(); opened != nil || !errors.Is(err, ErrExecutable) {
				t.Fatal("reopened unsafe executable", err)
			}
			replacement, err := image.open()
			if err != nil {
				t.Fatal(err)
			}
			defer replacement.Close()
			var dst bytes.Buffer
			if err := image.snapshot(&dst, replacement, int64(len(data))); err != nil || !bytes.Equal(dst.Bytes(), data) {
				t.Fatal("valid pinned replacement refused", err)
			}
		})
	}
}

func TestInstalledLaunchRejectsDirectoryReplacement(t *testing.T) {
	dir := scratch(t)
	path := filepath.Join(dir, "paper")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	parent, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, filepath.Join(dir, "old")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	data := []byte("pinned")
	image := workerImage{binary: filepath.Join(path, "bunker-validator"), pin: sha256.Sum256(data), scratch: path, installed: parent}
	if err := os.WriteFile(image.binary, data, 0500); err != nil {
		t.Fatal(err)
	}
	if p, err := image.prepare(t.Context()); p != nil || !errors.Is(err, ErrIsolation) {
		t.Fatal("accepted replacement installation", err)
	}
	if f, err := image.open(); f != nil || !errors.Is(err, ErrIsolation) {
		t.Fatal("read replacement installation", err)
	}
}

func TestDenyUnpinnedAndUnsafeImage(t *testing.T) {
	dir := scratch(t)
	path := filepath.Join(dir, "worker")
	if err := os.WriteFile(path, []byte("fixture"), 0500); err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256([]byte("fixture"))
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	for _, img := range []workerImage{
		{binary: path, scratch: dir},
		{binary: path, pin: sha256.Sum256(nil), scratch: dir},
		{binary: link, pin: pin, scratch: dir},
		{binary: dir, pin: pin, scratch: dir},
		{binary: "relative", pin: pin, scratch: dir},
	} {
		if p, err := img.prepare(t.Context()); err == nil {
			_ = p.cleanup()
			t.Fatal("accepted unsafe launch")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	good := workerImage{binary: path, pin: pin, scratch: dir}
	if _, err := good.prepare(ctx); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
	if matches, _ := filepath.Glob(filepath.Join(dir, "launch-*")); len(matches) > 0 {
		t.Fatal("retained failed preparation")
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := good.prepare(t.Context()); !errors.Is(err, ErrIsolation) {
		t.Fatal(err)
	}
}
