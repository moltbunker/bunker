package build

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"path/filepath"

	"bunker.local/node/internal/records"
	"bunker.local/node/internal/scheduler"
	"golang.org/x/sys/unix"
)

const (
	maxExportComponent = 2 << 20
	maxExportRecord    = 4 << 10
)

func openExportParent(parent string) (int, error) {
	// Reserve room for the digest directory, longest leaf and terminating NUL.
	if len(parent)+len("/paper-")+2*sha256.Size+len("/validation.cbor") >= unix.PathMax {
		return -1, ErrEnvironment
	}
	fd, _, err := openBootSlotDir(parent)
	if err != nil {
		return -1, err
	}
	var fs unix.Statfs_t
	const required = scheduler.ControlDiskBytes + maxExportComponent + maxExportRecord
	if unix.Fstatfs(fd, &fs) != nil || fs.Flags&unix.MNT_LOCAL == 0 || fs.Flags&unix.MNT_RDONLY != 0 ||
		fs.Bsize == 0 || fs.Bavail <= required/uint64(fs.Bsize) {
		unix.Close(fd)
		return -1, ErrEnvironment
	}
	return fd, nil
}

// Check the destination before consuming attempts. Reopen and check it again
// at export because the operator may have moved it during the two boots.
func checkExportParent(parent string) error {
	fd, err := openExportParent(parent)
	if err != nil || unix.Close(fd) != nil {
		return ErrEnvironment
	}
	return nil
}

// Export the local unsigned record and component as a single directory. The
// record digest identifies this particular pair of attempts, even if another
// pair produced identical component bytes. Nothing here authorizes a release.
func (c *checkedPaper) export(ctx context.Context, parent string, authorize func(context.Context) error) (string, error) {
	if ctx == nil || authorize == nil || c == nil || len(c.component) == 0 || len(c.component) > maxExportComponent ||
		len(c.record) == 0 || len(c.record) > maxExportRecord {
		return "", ErrInput
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	record, err := records.DecodeUnsigned[validationRecord](c.record)
	if err != nil || record.Domain != "bunker/local-paper-validation" || record.Version != 1 ||
		record.Component != sha256.Sum256(c.component) {
		return "", ErrInput
	}
	root, err := openExportParent(parent)
	if err != nil {
		return "", err
	}
	defer unix.Close(root)
	stage := ".paper-" + rand.Text()
	if unix.Mkdirat(root, stage, 0700) != nil {
		return "", ErrEnvironment
	}
	dir, err := unix.Openat(root, stage, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		_ = unix.Unlinkat(root, stage, unix.AT_REMOVEDIR)
		return "", ErrEnvironment
	}
	defer unix.Close(dir)
	var created []string
	published := false
	defer func() {
		if !published {
			// Remove only our own leaves through the pinned directory.
			for _, name := range created {
				_ = unix.Unlinkat(dir, name, 0)
			}
			_ = unix.Unlinkat(root, stage, unix.AT_REMOVEDIR)
		}
	}()
	path := filepath.Join(parent, stage)
	if !sameBootSlot(dir, path) {
		return "", ErrEnvironment
	}
	for _, file := range []struct {
		name string
		data []byte
	}{{"component.wasm", c.component}, {"validation.cbor", c.record}} {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		fd, err := unix.Openat(dir, file.name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
		if err != nil {
			return "", ErrEnvironment
		}
		created = append(created, file.name)
		n, writeErr := unix.Write(fd, file.data)
		ok := writeErr == nil && n == len(file.data) && unix.Fchmod(fd, 0600) == nil && unix.Fsync(fd) == nil
		if unix.Close(fd) != nil || !ok {
			return "", ErrEnvironment
		}
	}
	if unix.Fsync(dir) != nil || !sameBootSlot(root, parent) || !sameBootSlot(dir, path) {
		return "", ErrEnvironment
	}
	name := fmt.Sprintf("paper-%x", sha256.Sum256(c.record))
	if err := ctx.Err(); err != nil {
		return "", err
	}
	// File sync can cross the expiry deadline. Revalidate at publication.
	if err := authorize(ctx); err != nil {
		return "", err
	}
	if unix.RenameatxNp(root, stage, root, name, unix.RENAME_EXCL) != nil {
		return "", ErrEnvironment
	}
	// The rename is the commit point. Never roll back an already visible pair.
	published = true
	out := filepath.Join(parent, name)
	if unix.Fsync(root) != nil || !sameBootSlot(dir, out) {
		return "", ErrEnvironment
	}
	return out, nil
}
