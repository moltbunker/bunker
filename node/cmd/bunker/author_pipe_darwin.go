package main

import "golang.org/x/sys/unix"

func anonymousApprovalPipe(_ int, stat *unix.Stat_t) bool {
	// Unlinking a filesystem FIFO removes its last link but leaves the
	// device ID. A Darwin anonymous pipe has neither.
	return stat.Nlink == 0 && stat.Dev == 0
}
