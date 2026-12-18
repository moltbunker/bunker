//go:build darwin && cgo

package workflow

import (
	"os"

	"bunker.local/node/internal/darwinacl"
	"golang.org/x/sys/unix"
)

func privateFile(f *os.File) bool       { return darwinacl.Empty(f) }
func privateDirectory(path string) bool { return darwinacl.RuntimeDir(path) }
func peerOwned(fd int) bool {
	cred, err := unix.GetsockoptXucred(fd, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	return err == nil && cred != nil && cred.Uid == uint32(os.Geteuid())
}
