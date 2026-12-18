package build

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func bootSlotRoot(t *testing.T) string {
	t.Helper()
	parent, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(parent, "builder")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	return root
}

func refuseBootSlot(t *testing.T, path string) {
	t.Helper()
	slot, err := claimBootSlot(path)
	if slot != nil {
		_ = slot.Close()
		t.Fatal("unexpected builder admission")
	}
	if err != ErrEnvironment {
		t.Fatal("unexpected refusal", err)
	}
}

func TestBootSlotExclusive(t *testing.T) {
	root := bootSlotRoot(t)
	if !bootACLAvailable {
		refuseBootSlot(t, root)
		return
	}
	slot, err := claimBootSlot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer slot.Close()
	flags, err := unix.FcntlInt(slot.Fd(), unix.F_GETFD, 0)
	if err != nil || flags&unix.FD_CLOEXEC == 0 {
		t.Fatal("inheritable workspace lock", err)
	}
	held, err := slot.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if current, err := os.Lstat(root); err != nil || !os.SameFile(held, current) {
		t.Fatal("lock does not cover the directory", err)
	}
	other, err := claimBootSlot(bootSlotRoot(t))
	if err != nil {
		t.Fatal("independent workspace refused", err)
	}
	defer other.Close()
	start := time.Now()
	refuseBootSlot(t, root)
	if time.Since(start) > time.Second {
		t.Fatal("contender blocked")
	}
	if entries, err := os.ReadDir(root); err != nil || len(entries) != 0 {
		t.Fatal("admission created a filesystem entry", err)
	}
	if err := slot.Close(); err != nil {
		t.Fatal(err)
	}
	next, err := claimBootSlot(root)
	if err != nil {
		t.Fatal("slot not released on close", err)
	}
	defer next.Close()
}

func TestBootSlotSimultaneousClaims(t *testing.T) {
	if !bootACLAvailable {
		t.Skip("verified private directories require cgo")
	}
	root := bootSlotRoot(t)
	const contenders = 12
	ready := make(chan struct{})
	results := make(chan *os.File, contenders)
	for range contenders {
		go func() {
			<-ready
			slot, err := claimBootSlot(root)
			if (slot == nil && err != ErrEnvironment) || (slot != nil && err != nil) {
				t.Error("inconsistent claim", err)
			}
			results <- slot
		}()
	}
	close(ready)
	holders := 0
	for range contenders {
		if slot := <-results; slot != nil {
			defer slot.Close()
			holders++
		}
	}
	if holders != 1 {
		t.Fatalf("got %d simultaneous holders", holders)
	}
}

func TestBootSlotInvalidPaths(t *testing.T) {
	root := bootSlotRoot(t)
	parent := filepath.Dir(root)
	alias := filepath.Join(parent, "alias")
	if err := os.Symlink(parent, alias); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(parent, "file")
	if err := os.WriteFile(file, nil, 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"", "/", "relative", root + "/", root + "\x00", parent + "/./builder", file, alias,
		filepath.Join(alias, "builder"), filepath.Join(parent, "absent")} {
		refuseBootSlot(t, path)
	}
	for _, mode := range []os.FileMode{0710, 0701, 0755, 0500, os.ModeSticky | 0700} {
		if err := os.Chmod(root, mode); err != nil {
			t.Fatal(err)
		}
		refuseBootSlot(t, root)
	}
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(parent, 0770); err != nil {
		t.Fatal(err)
	}
	refuseBootSlot(t, root)
}
