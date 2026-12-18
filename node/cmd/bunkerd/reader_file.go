package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"golang.org/x/sys/unix"
)

// readerFile reads a small public snapshot only. Do not follow symlinks, open
// devices, accept stdin or let a pipe or a concurrently growing file stall boot.
func readerFile(ctx context.Context, path string, limit int) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if path == "" || path == "-" || len(path) >= unix.PathMax || limit <= 0 {
		return nil, errReader
	}
	// Normalize the standard macOS temporary directory aliases explicitly.
	if runtime.GOOS == "darwin" && (strings.HasPrefix(path, "/var/") || strings.HasPrefix(path, "/tmp/")) {
		path = "/private" + path
	}
	parent, name := filepath.Split(path)
	start := "."
	if filepath.IsAbs(path) {
		start = "/"
	}
	const dirFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK
	dir, err := unix.Open(start, dirFlags, 0)
	if err != nil {
		return nil, errReader
	}
	for part := range strings.SplitSeq(parent, "/") {
		if part == "" || part == "." {
			continue
		}
		if err := ctx.Err(); err != nil {
			unix.Close(dir)
			return nil, err
		}
		next, err := unix.Openat(dir, part, dirFlags, 0)
		unix.Close(dir)
		if err != nil {
			return nil, errReader
		}
		dir = next
	}
	defer unix.Close(dir)

	var before, after unix.Stat_t
	if unix.Fstatat(dir, name, &before, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		before.Mode&unix.S_IFMT != unix.S_IFREG || before.Nlink != 1 ||
		before.Size <= 0 || before.Size > int64(limit) {
		return nil, errReader
	}
	const fileFlags = unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK | unix.O_NOCTTY | unix.O_NOFOLLOW
	fd, err := unix.Openat(dir, name, fileFlags, 0)
	if err != nil {
		return nil, errReader
	}
	file := os.NewFile(uintptr(fd), "reader input")
	defer file.Close()
	same := func() bool {
		return before.Dev == after.Dev && before.Ino == after.Ino && before.Mode == after.Mode &&
			before.Size == after.Size && after.Nlink == 1 && before.Mtim == after.Mtim && before.Ctim == after.Ctim
	}
	if unix.Fstat(fd, &after) != nil || !same() {
		return nil, errReader
	}
	data, err := io.ReadAll(io.LimitReader(file, before.Size+1))
	if err != nil || int64(len(data)) != before.Size ||
		unix.Fstatat(dir, name, &after, unix.AT_SYMLINK_NOFOLLOW) != nil || !same() {
		return nil, errReader
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return data, nil
}
