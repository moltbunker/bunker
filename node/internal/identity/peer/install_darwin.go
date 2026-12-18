package peer

import "golang.org/x/sys/unix"

func install(root int, stage string) error {
	return unix.RenameatxNp(root, stage, root, directory, unix.RENAME_EXCL)
}
