package peer

import "golang.org/x/sys/unix"

func install(root int, stage string) error {
	return unix.Renameat2(root, stage, root, directory, unix.RENAME_NOREPLACE)
}
