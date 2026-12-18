//go:build darwin || linux

package peer

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"bunker.local/node/internal/profile"
	"golang.org/x/sys/unix"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func privateProfile(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	must(t, os.Chmod(dir, 0o700))
	return dir
}

func load(t *testing.T, dir string) *Identity {
	t.Helper()
	id, err := LoadOrCreate(dir)
	must(t, err)
	t.Cleanup(func() { must(t, id.Close()) })
	return id
}

func TestProfileRestartAndClose(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "provider")
	profile1, err := profile.Open(dir)
	must(t, err)
	id := load(t, profile1.Dir())
	pub := id.Public()
	if len(pub) != ed25519.PublicKeySize {
		t.Fatal("missing peer key")
	}
	for path, want := range map[string]os.FileMode{directory: 0o700, directory + "/" + seedFile: 0o600, directory + "/" + pinFile: 0o600} {
		info, err := os.Lstat(filepath.Join(dir, path))
		must(t, err)
		if info.Mode().Perm() != want {
			t.Fatal("unexpected permissions")
		}
	}
	message := []byte("synthetic transport challenge")
	signature := ed25519.Sign(id.state.private, message)
	changed := id.Public()
	changed[0] ^= 0x80
	if !bytes.Equal(id.Public(), pub) {
		t.Fatal("public key alias")
	}
	if got := fmt.Sprintf("%v %+v %#v %x", id, *id, id, *id); got != "[peer identity] [peer identity] [peer identity] [peer identity]" {
		t.Fatal("unredacted key formatting")
	}
	raw, err := json.Marshal(id)
	must(t, err)
	if string(raw) != "{}" {
		t.Fatal("identity serialized")
	}
	shared := *id
	old := id.state.private
	must(t, id.Close())
	must(t, id.Close())
	if shared.Public() != nil || !bytes.Equal(old, make([]byte, ed25519.PrivateKeySize)) {
		t.Fatal("retained closed key")
	}
	must(t, profile1.Close())
	profile2, err := profile.Open(dir)
	must(t, err)
	defer profile2.Close()
	next := load(t, profile2.Dir())
	if !bytes.Equal(pub, next.Public()) || !ed25519.Verify(next.Public(), message, signature) {
		t.Fatal("unexpected key rotation")
	}
}

func TestConcurrentCreationAndClose(t *testing.T) {
	dir := privateProfile(t)
	const n = 20
	identities := make([]*Identity, n)
	var group sync.WaitGroup
	for i := range n {
		group.Go(func() {
			id, err := LoadOrCreate(dir)
			if err != nil {
				t.Error(err)
				return
			}
			identities[i] = id
		})
	}
	group.Wait()
	if t.Failed() {
		return
	}
	pub := identities[0].Public()
	for _, id := range identities {
		if !bytes.Equal(id.Public(), pub) {
			t.Fatal("concurrent rotation")
		}
		must(t, id.Close())
	}
	entries, err := os.ReadDir(dir)
	must(t, err)
	if len(entries) != 1 || entries[0].Name() != directory {
		t.Fatal("unexpected staging residue")
	}
	id := load(t, dir)
	for range n {
		group.Go(func() {
			if got := id.Public(); got != nil && !bytes.Equal(got, pub) {
				t.Error("torn key")
			}
			if err := id.Close(); err != nil {
				t.Error(err)
			}
		})
	}
	group.Wait()
}

func TestRejectExistingUnsafeOrCorruptMaterial(t *testing.T) {
	for _, member := range []string{seedFile, pinFile} {
		for _, name := range []string{"missing", "empty", "short", "oversized", "substituted", "mode", "hardlink", "symlink", "fifo"} {
			t.Run(member+"/"+name, func(t *testing.T) {
				dir := privateProfile(t)
				id := load(t, dir)
				must(t, id.Close())
				path := filepath.Join(dir, directory, member)
				backup := filepath.Join(dir, "preserved")
				expected := ErrCorrupt
				switch name {
				case "missing":
					must(t, os.Rename(path, backup))
				case "empty":
					must(t, os.Truncate(path, 0))
				case "short":
					must(t, os.Truncate(path, 31))
				case "oversized":
					must(t, os.Truncate(path, 33))
				case "substituted":
					must(t, os.WriteFile(path, bytes.Repeat([]byte{7}, 32), 0o600))
				case "mode":
					must(t, os.Chmod(path, 0o640))
					expected = ErrUnsafe
				case "hardlink":
					must(t, os.Link(path, backup))
					expected = ErrUnsafe
				case "symlink":
					must(t, os.Rename(path, backup))
					must(t, os.Symlink(backup, path))
					expected = ErrUnsafe
				case "fifo":
					must(t, os.Rename(path, backup))
					must(t, unix.Mkfifo(path, 0o600))
					expected = ErrUnsafe
				}
				before, _ := os.Lstat(path)
				item, err := LoadOrCreate(dir)
				if item != nil || !errors.Is(err, expected) {
					t.Fatalf("unexpected result %v", err)
				}
				after, _ := os.Lstat(path)
				if (before == nil) != (after == nil) || (before != nil && !os.SameFile(before, after)) {
					t.Fatal("existing profile changed")
				}
			})
		}
	}
}

func TestUnsafeDirectoryAndInterruptedStage(t *testing.T) {
	dir := privateProfile(t)
	staged := filepath.Join(dir, ".peer-partial")
	must(t, os.Mkdir(staged, 0o700))
	id := load(t, dir)
	must(t, id.Close())
	if _, err := os.Stat(staged); err != nil {
		t.Fatal("removed unrelated stage")
	}
	link := filepath.Join(t.TempDir(), "link")
	must(t, os.Symlink(dir, link))
	for _, path := range []string{link, filepath.Join(link, directory), "relative", "/", dir + "/../other"} {
		if _, err := LoadOrCreate(path); err == nil {
			t.Fatal("unsafe profile accepted")
		}
	}
	for _, path := range []string{dir, filepath.Join(dir, directory)} {
		must(t, os.Chmod(path, 0o750))
		if _, err := LoadOrCreate(dir); !errors.Is(err, ErrUnsafe) {
			t.Fatal("unsafe directory accepted")
		}
		must(t, os.Chmod(path, 0o700))
	}
	empty := privateProfile(t)
	must(t, os.Symlink(filepath.Join(dir, directory), filepath.Join(empty, directory)))
	if _, err := LoadOrCreate(empty); !errors.Is(err, ErrUnsafe) {
		t.Fatal("symlinked identity accepted")
	}
}

func TestExclusiveInstallKeepsExistingDirectory(t *testing.T) {
	dir := privateProfile(t)
	fd, err := openProfile(dir)
	must(t, err)
	defer unix.Close(fd)
	must(t, unix.Mkdirat(fd, directory, 0o700))
	before, err := os.Lstat(filepath.Join(dir, directory))
	must(t, err)
	if err := initialize(fd); !errors.Is(err, unix.EEXIST) {
		t.Fatalf("no-replace install: %v", err)
	}
	after, err := os.Lstat(filepath.Join(dir, directory))
	must(t, err)
	if !os.SameFile(before, after) {
		t.Fatal("replaced existing identity directory")
	}
	if _, err := LoadOrCreate(dir); !errors.Is(err, ErrCorrupt) {
		t.Fatal("initialized incomplete identity")
	}
}

func TestWrongOwnerRejected(t *testing.T) {
	st := unix.Stat_t{Mode: unix.S_IFREG | 0o600, Uid: uint32(os.Geteuid()) + 1, Nlink: 1}
	if private(&st) {
		t.Fatal("wrong owner accepted")
	}
}
