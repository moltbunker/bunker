//go:build darwin || linux

package vmimage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func measureOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func measureFixture(t *testing.T) (string, []byte, [32]byte) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	measureOK(t, err)
	dir := filepath.Join(root, "store", "cache")
	measureOK(t, os.MkdirAll(dir, 0o700))
	data := bytes.Repeat([]byte("public-test-input"), 9000)
	path := filepath.Join(dir, "kernel")
	measureOK(t, os.WriteFile(path, data, 0o600))
	return path, data, sha256.Sum256(data)
}

func TestReadPinnedSnapshot(t *testing.T) {
	path, data, pin := measureFixture(t)
	for _, mode := range []os.FileMode{0o400, 0o444, 0o644, 0o600} {
		measureOK(t, os.Chmod(path, mode))
		got, err := ReadPinned(t.Context(), path, pin, int64(len(data)))
		measureOK(t, err)
		if !bytes.Equal(got, data) {
			t.Fatalf("incorrect snapshot at %o", mode)
		}
	}
	got, err := ReadPinned(t.Context(), path, pin, 96<<20)
	measureOK(t, err)
	measureOK(t, os.WriteFile(path, []byte("replaced"), 0o600))
	if !bytes.Equal(got, data) {
		t.Fatal("snapshot changed after measurement")
	}
}

func TestReadPinnedRefusal(t *testing.T) {
	path, data, pin := measureFixture(t)
	dir := filepath.Dir(path)
	limit := int64(len(data))
	check := func(candidate string, expected [32]byte, size int64) {
		t.Helper()
		if got, err := ReadPinned(t.Context(), candidate, expected, size); got != nil || err != ErrMeasurement {
			t.Fatalf("wanted opaque rejection, got %d bytes, %v", len(got), err)
		}
	}
	for _, bad := range []string{"", "/", "kernel", dir, dir + "/./kernel", dir + "/../cache/kernel",
		dir + "//kernel", path + "/", path + "\x00", path + ".missing", "/" + strings.Repeat("x", unix.PathMax)} {
		check(bad, pin, limit)
	}
	for _, size := range []int64{-1, 0, limit - 1, (96 << 20) + 1} {
		check(path, pin, size)
	}
	check(path, [32]byte{}, limit)
	check(path, sha256.Sum256(data[1:]), limit)
	measureOK(t, os.WriteFile(path+".empty", nil, 0o600))
	check(path+".empty", sha256.Sum256(nil), limit)
	measureOK(t, unix.Mkfifo(path+".pipe", 0o600))
	check(path+".pipe", pin, limit)
	measureOK(t, os.Symlink(path, path+".link"))
	check(path+".link", pin, limit)
	measureOK(t, os.Symlink(dir, dir+".link"))
	check(dir+".link/kernel", pin, limit)
	for _, mode := range []os.FileMode{0o666, 0o640 | 0o020, 0o700, 0} {
		measureOK(t, os.Chmod(path, mode))
		check(path, pin, limit)
	}
	measureOK(t, os.Chmod(path, 0o600))
	for _, d := range []string{dir, filepath.Dir(dir)} {
		measureOK(t, os.Chmod(d, 0o770))
		check(path, pin, limit)
		measureOK(t, os.Chmod(d, 0o700))
	}
	measureOK(t, os.Link(path, path+".second"))
	check(path, pin, limit)
	check(path+".second", pin, limit)
}

func TestReadPinnedContext(t *testing.T) {
	path, _, pin := measureFixture(t)
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	expired, stop := context.WithDeadline(t.Context(), time.Unix(1, 0))
	defer stop()
	for _, ctx := range []context.Context{canceled, expired} {
		if got, err := ReadPinned(ctx, path, pin, 96<<20); got != nil || err != ctx.Err() {
			t.Fatalf("expected %v, got %d bytes, %v", ctx.Err(), len(got), err)
		}
	}
}

// Trigger real filesystem changes at a cancellation checkpoint between reads,
// without relying on scheduling races or test hooks in the production reader.
type measureStep struct {
	context.Context
	remaining int
	mutate    func()
}

func (s *measureStep) Err() error {
	s.remaining--
	if s.remaining == 0 {
		s.mutate()
	}
	return s.Context.Err()
}

func TestReadPinnedDuringRead(t *testing.T) {
	for _, name := range []string{"cancel", "shorten", "grow", "edit-read-prefix", "replace", "link", "displace", "rebind-ancestor"} {
		t.Run(name, func(t *testing.T) {
			path, data, pin := measureFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			want := ErrMeasurement
			// One initial check, each directory including /, pre-allocation,
			// first chunk and the start of the second chunk.
			step := &measureStep{Context: ctx, remaining: strings.Count(path, "/") + 4}
			step.mutate = func() {
				dir := filepath.Dir(path)
				switch name {
				case "cancel":
					cancel()
					want = context.Canceled
				case "shorten":
					measureOK(t, os.Truncate(path, 8))
				case "grow":
					measureOK(t, os.Truncate(path, int64(len(data)+1)))
				case "edit-read-prefix":
					file, err := os.OpenFile(path, os.O_WRONLY, 0)
					measureOK(t, err)
					_, err = file.WriteAt([]byte("x"), 0)
					measureOK(t, file.Close())
					measureOK(t, err)
					measureOK(t, os.Chtimes(path, time.Unix(1, 0), time.Unix(1, 0)))
				case "replace":
					measureOK(t, os.Rename(path, path+".old"))
					measureOK(t, os.WriteFile(path, data, 0o600))
				case "link":
					measureOK(t, os.Link(path, path+".link"))
				case "displace":
					measureOK(t, os.Rename(dir, dir+".old"))
					measureOK(t, os.Mkdir(dir, 0o700))
					measureOK(t, os.WriteFile(path, data, 0o600))
				case "rebind-ancestor":
					// Keep the same immediate parent and file inodes, replacing
					// only the enclosing store directory.
					store := filepath.Dir(dir)
					measureOK(t, os.Rename(store, store+".old"))
					measureOK(t, os.Mkdir(store, 0o700))
					measureOK(t, os.Rename(store+".old/cache", dir))
				}
			}
			got, err := ReadPinned(step, path, pin, 96<<20)
			if step.remaining > 0 || got != nil || err != want {
				t.Fatalf("remaining %d, got %d bytes, %v, want %v", step.remaining, len(got), err, want)
			}
		})
	}
}
