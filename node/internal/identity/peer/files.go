//go:build darwin || linux

package peer

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"golang.org/x/sys/unix"
)

const dirFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK

// The caller checked the ancestor policy when acquiring the profile lock.
// Reopen each component without following links and recheck the profile mode.
func openProfile(dir string) (int, error) {
	if !filepath.IsAbs(dir) || dir != filepath.Clean(dir) || dir == "/" || len(dir) >= unix.PathMax {
		return -1, ErrUnsafe
	}
	if runtime.GOOS == "darwin" && (strings.HasPrefix(dir, "/var/") || strings.HasPrefix(dir, "/tmp/")) {
		dir = "/private" + dir
	}
	fd, err := unix.Open("/", dirFlags, 0)
	if err != nil {
		return -1, err
	}
	parts := strings.Split(dir[1:], "/")
	for _, part := range parts[:len(parts)-1] {
		next, err := unix.Openat(fd, part, dirFlags, 0)
		unix.Close(fd)
		if err != nil {
			return -1, ErrUnsafe
		}
		fd = next
	}
	defer unix.Close(fd)
	return openDirectory(fd, parts[len(parts)-1])
}

func openDirectory(parent int, name string) (int, error) {
	fd, err := unix.Openat(parent, name, dirFlags, 0)
	if errors.Is(err, unix.ENOENT) {
		return -1, err
	}
	if err != nil {
		return -1, ErrUnsafe
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&0o7777 != 0o700 {
		unix.Close(fd)
		return -1, ErrUnsafe
	}
	return fd, nil
}

func private(st *unix.Stat_t) bool {
	return st.Mode&unix.S_IFMT == unix.S_IFREG && st.Mode&0o7777 == 0o600 &&
		st.Uid == uint32(os.Geteuid()) && st.Nlink == 1
}

func readExact(dir int, name string, dst []byte) error {
	var before, opened unix.Stat_t
	if err := unix.Fstatat(dir, name, &before, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return ErrCorrupt
		}
		return err
	}
	if !private(&before) {
		return ErrUnsafe
	}
	if before.Size != int64(len(dst)) {
		return ErrCorrupt
	}
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return ErrUnsafe
	}
	file := os.NewFile(uintptr(fd), name)
	defer file.Close()
	if unix.Fstat(fd, &opened) != nil || !private(&opened) || opened.Dev != before.Dev ||
		opened.Ino != before.Ino || opened.Size != before.Size {
		return ErrUnsafe
	}
	if _, err := io.ReadFull(file, dst); err != nil {
		return ErrCorrupt
	}
	return nil
}

func writeAndClose(fd int, data []byte) error {
	file := os.NewFile(uintptr(fd), "peer material")
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || !private(&st) {
		file.Close()
		return ErrUnsafe
	}
	_, err := file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	return errors.Join(err, file.Close())
}
