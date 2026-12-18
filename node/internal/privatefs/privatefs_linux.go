// Package privatefs checks and opens the folders and files that only this
// account may change: agent folders, provider settings and pinned tools.
package privatefs

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// A POSIX access list is bounded by its mask, which the group bits of the
// mode show. The mode checks below therefore cover every ancestor. The
// folder or file itself must carry no list at all.
func noACL(fd int) bool {
	for _, name := range []string{"system.posix_acl_access", "system.posix_acl_default"} {
		if _, err := unix.Fgetxattr(fd, name, nil); !errors.Is(err, unix.ENODATA) && !errors.Is(err, unix.ENOTSUP) {
			return false
		}
	}
	return true
}

// RuntimeDir reports whether path is a folder of this account alone, mode
// 0700 with no access list, below ancestors nobody else may rearrange. It
// walks from the root one descriptor at a time and follows no link.
func RuntimeDir(path string) bool {
	if !filepath.IsAbs(path) || path == "/" || path != filepath.Clean(path) ||
		len(path) >= unix.PathMax || strings.IndexByte(path, 0) >= 0 {
		return false
	}
	const walk = unix.O_PATH | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_DIRECTORY
	fd, err := unix.Open("/", walk, 0)
	if err != nil {
		return false
	}
	defer func() { unix.Close(fd) }()
	uid := uint32(os.Geteuid())
	parts := strings.Split(path[1:], "/")
	for i, part := range parts {
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR ||
			(st.Uid != 0 && st.Uid != uid) || (st.Mode&0022 != 0 && st.Mode&unix.S_ISVTX == 0) {
			return false
		}
		flags := walk
		if i == len(parts)-1 {
			// The folder itself is read, so that its access list can be.
			flags = unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_DIRECTORY | unix.O_NONBLOCK
		}
		next, err := unix.Openat(fd, part, flags, 0)
		if err != nil {
			return false
		}
		unix.Close(fd)
		fd = next
	}
	var st unix.Stat_t
	return unix.Fstat(fd, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFDIR && st.Nlink != 0 &&
		st.Uid == uid && st.Mode&07777 == 0700 && noACL(fd)
}

// Empty reports whether the open file grants nothing beyond its mode.
func Empty(f *os.File) bool {
	if f == nil {
		return false
	}
	conn, err := f.SyscallConn()
	if err != nil {
		return false
	}
	ok := false
	return conn.Control(func(fd uintptr) { ok = noACL(int(fd)) }) == nil && ok
}

func open(path string, flags uint64) (int, error) {
	how := unix.OpenHow{Flags: flags | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS}
	for {
		fd, err := unix.Openat2(unix.AT_FDCWD, path, &how)
		if !errors.Is(err, unix.EINTR) && !errors.Is(err, unix.EAGAIN) {
			return fd, err
		}
	}
}

// OpenDir opens a folder for use as a parent. No part of the path may be a
// symbolic link.
func OpenDir(path string) (int, error) {
	return open(path, unix.O_RDONLY|unix.O_DIRECTORY)
}

// OpenFile opens a file for reading. No part of the path may be a symbolic
// link, and a pipe or terminal there cannot hold the caller.
func OpenFile(path string) (*os.File, error) {
	fd, err := open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOCTTY)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}

// RenameNew renames inside one folder and fails with EEXIST if the new name
// is taken.
func RenameNew(dir int, from, to string) error {
	return unix.Renameat2(dir, from, dir, to, unix.RENAME_NOREPLACE)
}

// RenameSwap exchanges two existing names inside one folder in one step.
func RenameSwap(dir int, a, b string) error {
	return unix.Renameat2(dir, a, dir, b, unix.RENAME_EXCHANGE)
}
