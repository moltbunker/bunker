//go:build darwin || linux

package vmimage

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

const maxToolFile = 256 << 20

// ErrMeasurement deliberately omits host paths and measurement details.
var ErrMeasurement = errors.New("builder input measurement failed")

// ReadPinned measures a local public builder input against an independent pin.
// Callers must consume the returned snapshot, since the path can change later.
func ReadPinned(ctx context.Context, path string, expected [32]byte, maxBytes int64) ([]byte, error) {
	if maxBytes > 96<<20 {
		return nil, ErrMeasurement
	}
	return readPinned(ctx, path, expected, maxBytes)
}

func readPinned(ctx context.Context, path string, expected [32]byte, maxBytes int64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if maxBytes <= 0 || maxBytes > maxToolFile || expected == [32]byte{} ||
		!filepath.IsAbs(path) || path == "/" || len(path) >= unix.PathMax ||
		strings.IndexByte(path, 0) >= 0 || filepath.Clean(path) != path {
		return nil, ErrMeasurement
	}
	parts := strings.Split(path[1:], "/")
	dirs, name := parts[:len(parts)-1], parts[len(parts)-1]
	dir, chain, err := measureParent(ctx, dirs)
	if err != nil {
		return nil, err
	}
	defer unix.Close(dir)

	var before, opened, after unix.Stat_t
	if unix.Fstatat(dir, name, &before, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		before.Mode&unix.S_IFMT != unix.S_IFREG || before.Nlink != 1 ||
		(before.Uid != 0 && before.Uid != uint32(os.Geteuid())) ||
		before.Mode&0o7777&^0o644 != 0 || before.Mode&0o400 == 0 ||
		before.Size <= 0 || before.Size > maxBytes {
		return nil, ErrMeasurement
	}
	const flags = unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK | unix.O_NOCTTY
	fd, err := unix.Openat(dir, name, flags, 0)
	if err != nil {
		return nil, ErrMeasurement
	}
	file := os.NewFile(uintptr(fd), "builder input")
	defer file.Close()
	same := func(st unix.Stat_t) bool {
		return st.Dev == before.Dev && st.Ino == before.Ino && st.Mode == before.Mode &&
			st.Uid == before.Uid && st.Gid == before.Gid && st.Nlink == 1 &&
			st.Size == before.Size && st.Mtim == before.Mtim && st.Ctim == before.Ctim
	}
	if unix.Fstat(fd, &opened) != nil || !same(opened) {
		return nil, ErrMeasurement
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	data := make([]byte, opened.Size)
	hash := sha256.New()
	for chunk := range slices.Chunk(data, 64<<10) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if _, err := io.ReadFull(file, chunk); err != nil {
			return nil, ErrMeasurement
		}
		hash.Write(chunk)
	}
	var extra [1]byte
	if n, err := file.Read(extra[:]); n != 0 || err != io.EOF || [32]byte(hash.Sum(nil)) != expected {
		return nil, ErrMeasurement
	}

	// A check relative to the original descriptor alone misses a displaced
	// directory. Walk again from / and verify both the entry and open file.
	current, now, err := measureParent(ctx, dirs)
	if err != nil {
		return nil, err
	}
	defer unix.Close(current)
	if !slices.Equal(chain, now) ||
		unix.Fstatat(current, name, &after, unix.AT_SYMLINK_NOFOLLOW) != nil || !same(after) ||
		unix.Fstat(fd, &after) != nil || !same(after) {
		return nil, ErrMeasurement
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return data, nil
}

type measuredDirectory struct {
	dev, ino       uint64
	uid, gid, mode uint32
}

func measureParent(ctx context.Context, dirs []string) (int, []measuredDirectory, error) {
	const flags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK
	fd, err := unix.Open("/", flags, 0)
	if err != nil {
		return -1, nil, ErrMeasurement
	}
	chain := make([]measuredDirectory, 0, len(dirs)+1)
	for i := 0; ; i++ {
		if err := ctx.Err(); err != nil {
			unix.Close(fd)
			return -1, nil, err
		}
		// Shared sticky ancestors are permitted for temporary paths. Require
		// the immediate parent to prohibit group and other writes.
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil || st.Nlink == 0 ||
			(st.Uid != 0 && st.Uid != uint32(os.Geteuid())) ||
			(st.Mode&0o022 != 0 && (i == len(dirs) || st.Mode&unix.S_ISVTX == 0)) {
			unix.Close(fd)
			return -1, nil, ErrMeasurement
		}
		chain = append(chain, measuredDirectory{uint64(st.Dev), st.Ino, st.Uid, st.Gid, uint32(st.Mode)})
		if i == len(dirs) {
			return fd, chain, nil
		}
		next, err := unix.Openat(fd, dirs[i], flags, 0)
		unix.Close(fd)
		if err != nil {
			return -1, nil, ErrMeasurement
		}
		fd = next
	}
}
