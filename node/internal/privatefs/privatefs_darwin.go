//go:build darwin && cgo

// Package privatefs checks and opens the folders and files that only this
// account may change: agent folders, provider settings and pinned tools.
package privatefs

import (
	"os"

	"bunker.local/node/internal/darwinacl"
	"golang.org/x/sys/unix"
)

// RuntimeDir reports whether path is a folder of this account alone, mode
// 0700 with no extended access entries, below ancestors nobody else may
// rearrange.
func RuntimeDir(path string) bool { return darwinacl.RuntimeDir(path) }

// Empty reports whether the open file grants nothing beyond its mode.
func Empty(f *os.File) bool { return darwinacl.Empty(f) }

// OpenDir opens a folder for use as a parent. No part of the path may be a
// symbolic link.
func OpenDir(path string) (int, error) {
	return unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW_ANY|unix.O_CLOEXEC, 0)
}

// OpenFile opens a file for reading. No part of the path may be a symbolic
// link, and a pipe or terminal there cannot hold the caller.
func OpenFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW_ANY|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
}

// RenameNew renames inside one folder and fails with EEXIST if the new name
// is taken.
func RenameNew(dir int, from, to string) error {
	return unix.RenameatxNp(dir, from, dir, to, unix.RENAME_EXCL)
}

// RenameSwap exchanges two existing names inside one folder in one step.
func RenameSwap(dir int, a, b string) error {
	return unix.RenameatxNp(dir, a, dir, b, unix.RENAME_SWAP)
}
