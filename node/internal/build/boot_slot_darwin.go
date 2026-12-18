package build

import (
	"os"

	"golang.org/x/sys/unix"
)

func openBootSlotDir(root string) (int, unix.Stat_t, error) {
	var st unix.Stat_t
	if checkPrivateBootDir(root) != nil {
		return -1, st, ErrEnvironment
	}
	// Refuse symlinks in any component, including a change during the
	// interval between ACL verification and this open.
	const flags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW_ANY | unix.O_CLOEXEC | unix.O_NONBLOCK
	fd, err := unix.Open(root, flags, 0)
	if err != nil {
		return -1, st, ErrEnvironment
	}
	mode, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if err != nil || mode&unix.FD_CLOEXEC == 0 || unix.Fstat(fd, &st) != nil ||
		st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != uint32(os.Geteuid()) ||
		st.Mode&07777 != 0700 || st.Nlink == 0 {
		_ = unix.Close(fd)
		return -1, st, ErrEnvironment
	}
	return fd, st, nil
}

func sameBootSlot(fd int, root string) bool {
	var locked unix.Stat_t
	if unix.Fstat(fd, &locked) != nil {
		return false
	}
	check, current, err := openBootSlotDir(root)
	return err == nil && unix.Close(check) == nil && current.Dev == locked.Dev && current.Ino == locked.Ino
}

// claimBootSlot coordinates cooperating guardians sharing one dedicated,
// pre-provisioned staging parent. The operator must keep this directory
// stable. Hold the returned descriptor through VM reap and staging cleanup.
func claimBootSlot(root string) (*os.File, error) {
	fd, _, err := openBootSlotDir(root)
	if err != nil {
		return nil, err
	}
	if unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		_ = unix.Close(fd)
		return nil, ErrEnvironment
	}
	// A lock follows the inode if its path moves. Confirm the full private
	// path still identifies the locked directory before admitting a boot.
	if !sameBootSlot(fd, root) || !recoverBootFlight(fd, bootSessionStamp()) {
		_ = unix.Close(fd)
		return nil, ErrEnvironment
	}
	return os.NewFile(uintptr(fd), "builder workspace"), nil
}
