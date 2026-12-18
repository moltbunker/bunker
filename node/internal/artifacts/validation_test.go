package artifacts

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestDescriptorBoundsAndIntegrity(t *testing.T) {
	ctx := t.Context()
	p := fixture(7)
	dir := privateDir(t)
	s := openStore(t, dir, MaxSize)
	_, err := Open(ctx, dir, 0)
	requireError(t, err, ErrQuota)
	unexpected := func(context.Context, uint32) ([]byte, error) { t.Fatal("unexpected fetch"); return nil, nil }
	denied := func(context.Context, []byte) error { t.Fatal("unexpected validation"); return nil }
	for _, tc := range []struct {
		digest [32]byte
		size   uint32
		pins   [][32]byte
	}{
		{[32]byte{}, p.size, p.pins},
		{p.digest, 0, nil},
		{p.digest, MaxSize + 1, make([][32]byte, MaxSize/ChunkSize+1)},
		{p.digest, ^uint32(0), nil},
		{p.digest, p.size, nil},
		{p.digest, p.size, [][32]byte{{}}},
		{p.digest, p.size, append(p.pins, p.digest)},
	} {
		_, err = s.Fetch(ctx, tc.digest, tc.size, tc.pins, unexpected, denied)
		requireError(t, err, ErrInvalid)
		if tc.size == 0 || tc.size > MaxSize || tc.digest == ([32]byte{}) {
			noObject(t, s, sample{digest: tc.digest, size: tc.size}, ErrInvalid)
		}
	}
	_, err = s.Fetch(ctx, p.digest, p.size, p.pins, nil, denied)
	requireError(t, err, ErrInvalid)
	_, err = s.Fetch(ctx, p.digest, p.size, p.pins, unexpected, nil)
	requireError(t, err, ErrInvalid)
	for _, malformed := range [][]byte{nil, p.data[:len(p.data)-1], append(p.data, 1), make([]byte, p.size)} {
		_, err = s.Fetch(ctx, p.digest, p.size, p.pins, func(context.Context, uint32) ([]byte, error) { return malformed, nil }, denied)
		requireError(t, err, ErrCorrupt)
		noObject(t, s, p, ErrNotFound)
	}
	names, err := os.ReadDir(dir)
	must(t, err)
	if len(names) != 0 {
		t.Fatal("invalid chunk consumed quota")
	}
	p.digest[0] ^= 1
	_, err = s.Fetch(ctx, p.digest, p.size, p.pins, p.chunk, denied)
	requireError(t, err, ErrCorrupt)
	noObject(t, s, p, ErrNotFound)
}

// The largest object of one-transfer pieces and the largest object of all
// both need exactly MaxPieces pins and as many callbacks.
func TestMaximumSizeChunkedFetch(t *testing.T) {
	for size, piece := range map[int]int{2 << 20: ChunkSize, MaxSize: 512 << 10} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			p := fixture(size)
			dir := privateDir(t)
			s := openStore(t, dir, uint64(size))
			calls := 0
			data, err := s.Fetch(t.Context(), p.digest, p.size, p.pins, func(ctx context.Context, n uint32) ([]byte, error) {
				if int(n) != calls {
					t.Fatalf("expected chunk %d, received %d", calls, n)
				}
				calls++
				// Metadata previously accepted by Fetch must remain immutable.
				if n == 0 {
					p.pins[1][0] ^= 1
				}
				b, err := p.chunk(ctx, n)
				if len(b) != piece {
					t.Fatalf("piece %d has %d bytes", n, len(b))
				}
				return b, err
			}, p.check)
			expectBytes(t, data, err, p)
			if calls != MaxPieces || len(p.pins) != MaxPieces {
				t.Fatalf("got %d chunks", calls)
			}
			must(t, s.Close())
			s = openStore(t, dir, uint64(size))
			data, err = s.Read(t.Context(), p.digest, p.size)
			expectBytes(t, data, err, p)
		})
	}
}

func TestRejectUnsafePathsAndDuplicateWriters(t *testing.T) {
	ctx := t.Context()
	dir := privateDir(t)
	link := filepath.Join(t.TempDir(), "link")
	must(t, os.Symlink(dir, link))
	for _, path := range []string{"", "relative", "/", dir + "/.", dir + "/..", dir + "\x00", dir + "/missing", link} {
		_, err := Open(ctx, path, MaxSize)
		requireError(t, err, ErrUnsafe)
	}
	child := filepath.Join(dir, "child")
	must(t, os.Mkdir(child, 0o700))
	_, err := Open(ctx, filepath.Join(link, "child"), MaxSize)
	requireError(t, err, ErrUnsafe)
	must(t, os.Chmod(dir, 0o755))
	_, err = Open(ctx, dir, MaxSize)
	requireError(t, err, ErrUnsafe)
	must(t, os.Chmod(dir, 0o777))
	_, err = Open(ctx, child, MaxSize)
	requireError(t, err, ErrUnsafe)
	must(t, os.Chmod(dir, 0o700))
	s := openStore(t, child, MaxSize)
	_, err = Open(ctx, child, MaxSize)
	requireError(t, err, ErrBusy)
	must(t, os.Chmod(child, 0o750))
	_, err = fixture(4).get(ctx, s)
	requireError(t, err, ErrUnsafe)
}

func TestRejectUnsafeExistingFiles(t *testing.T) {
	p := fixture(3)
	sentinel := filepath.Join(t.TempDir(), "sentinel")
	must(t, os.WriteFile(sentinel, p.data, 0o600))
	for _, action := range []string{"uppercase", "unrelated", "duplicate", "symlink", "hardlink", "directory", "unsafe-mode", "oversize", "fifo"} {
		t.Run(action, func(t *testing.T) {
			dir := privateDir(t)
			path := filepath.Join(dir, filename(p.digest, false))
			write := func(name string) { must(t, os.WriteFile(name, p.data, 0o600)) }
			switch action {
			case "uppercase":
				write(filepath.Join(dir, strings.ToUpper(filepath.Base(path))))
			case "unrelated":
				write(path + ".bak")
			case "duplicate":
				write(path)
				write(path + ".part")
			case "symlink":
				must(t, os.Symlink(sentinel, path))
			case "hardlink":
				must(t, os.Link(sentinel, path+".part"))
			case "directory":
				must(t, os.Mkdir(path, 0o700))
			case "unsafe-mode":
				write(path)
				must(t, os.Chmod(path, 0o644))
			case "oversize":
				write(path)
				must(t, os.Truncate(path, MaxSize+1))
			case "fifo":
				must(t, unix.Mkfifo(path, 0o600))
			}
			_, err := Open(t.Context(), dir, MaxSize)
			requireError(t, err, ErrUnsafe)
		})
	}
}

func TestRejectSwapsDuringValidation(t *testing.T) {
	p := fixture(ChunkSize + 2)
	for _, action := range []string{"symlink", "hardlink", "replace", "competing-final"} {
		t.Run(action, func(t *testing.T) {
			dir := privateDir(t)
			s := openStore(t, dir, MaxSize)
			stage := filepath.Join(dir, filename(p.digest, true))
			final := filepath.Join(dir, filename(p.digest, false))
			other := filepath.Join(t.TempDir(), "other")
			must(t, os.WriteFile(other, p.data, 0o600))
			sentinel := []byte("existing")
			_, err := s.Fetch(t.Context(), p.digest, p.size, p.pins, p.chunk, func(context.Context, []byte) error {
				switch action {
				case "symlink":
					must(t, os.Rename(stage, stage+".saved"))
					must(t, os.Symlink(other, stage))
				case "hardlink":
					must(t, os.Link(stage, other+".link"))
				case "replace":
					must(t, os.Rename(stage, stage+".saved"))
					must(t, os.WriteFile(stage, p.data, 0o600))
				case "competing-final":
					must(t, os.WriteFile(final, sentinel, 0o600))
				}
				return nil
			})
			requireError(t, err, ErrUnsafe)
			noObject(t, s, p, ErrNotFound)
			data, err := os.ReadFile(other)
			expectBytes(t, data, err, p)
			if action == "competing-final" {
				got, err := os.ReadFile(final)
				must(t, err)
				if !bytes.Equal(got, sentinel) {
					t.Fatal("existing file overwritten")
				}
			}
		})
	}
}
