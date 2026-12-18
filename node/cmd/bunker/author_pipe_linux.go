package main

import "golang.org/x/sys/unix"

func anonymousApprovalPipe(fd int, _ *unix.Stat_t) bool {
	var fs unix.Statfs_t
	return unix.Fstatfs(fd, &fs) == nil && fs.Type == unix.PIPEFS_MAGIC
}
