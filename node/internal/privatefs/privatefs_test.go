//go:build (darwin && cgo) || linux

package privatefs

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func folder(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil || os.Chmod(dir, 0700) != nil {
		t.Fatal(err)
	}
	return dir
}

func TestRuntimeDir(t *testing.T) {
	dir := folder(t)
	if !RuntimeDir(dir) {
		t.Fatal("refused a private folder")
	}
	// Anyone else may read it, or a link stands in for it.
	open := filepath.Join(dir, "open")
	link := filepath.Join(dir, "link")
	inner := filepath.Join(dir, "shared", "inner")
	if os.Mkdir(open, 0750) != nil || os.Chmod(open, 0750) != nil || os.Symlink(dir, link) != nil ||
		os.MkdirAll(inner, 0700) != nil || os.Chmod(filepath.Dir(inner), 0777) != nil {
		t.Fatal("fixture")
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Dir(inner), 0700) })
	for _, bad := range []string{open, link, filepath.Join(link, "open"), inner, "/", "relative", dir + "/", dir + "/../" + filepath.Base(dir), filepath.Join(dir, "absent")} {
		if RuntimeDir(bad) {
			t.Fatal("took", bad)
		}
	}
	f, err := os.Create(filepath.Join(dir, "plain"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if !Empty(f) {
		t.Fatal("a new file carries an access list")
	}
}

func TestOpenAndRename(t *testing.T) {
	dir := folder(t)
	if os.WriteFile(filepath.Join(dir, "a"), []byte("a"), 0600) != nil || os.WriteFile(filepath.Join(dir, "b"), []byte("b"), 0600) != nil ||
		os.Symlink(dir, filepath.Join(dir, "link")) != nil || os.Symlink("a", filepath.Join(dir, "alias")) != nil {
		t.Fatal("fixture")
	}
	root, err := OpenDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(root)
	// A link is refused wherever it sits in the path.
	if fd, err := OpenDir(filepath.Join(dir, "link")); err == nil {
		unix.Close(fd)
		t.Fatal("opened a folder through a link")
	}
	for _, bad := range []string{"alias", "link/a"} {
		if f, err := OpenFile(filepath.Join(dir, bad)); err == nil {
			f.Close()
			t.Fatal("opened a file through a link:", bad)
		}
	}
	f, err := OpenFile(filepath.Join(dir, "a"))
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	// A taken name is never replaced.
	if err := RenameNew(root, "a", "b"); !errors.Is(err, unix.EEXIST) {
		t.Fatal("replaced a file", err)
	}
	if err := RenameNew(root, "a", "c"); err != nil {
		t.Fatal(err)
	}
	if err := RenameSwap(root, "b", "c"); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "b"))
	c, _ := os.ReadFile(filepath.Join(dir, "c"))
	if string(b) != "a" || string(c) != "b" {
		t.Fatalf("after the swap: %q %q", b, c)
	}
	if err := RenameSwap(root, "b", "absent"); err == nil {
		t.Fatal("swapped with nothing")
	}
}
