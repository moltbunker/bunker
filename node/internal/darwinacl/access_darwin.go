//go:build darwin && cgo

// Package darwinacl checks the private directory hierarchy and file
// descriptors used to stage pinned native executables on macOS.
package darwinacl

/*
#include <errno.h>
#include <sys/acl.h>

// Check the opened descriptor itself. A permission mask alone cannot rule
// out additional access or entries inherited by the staged executable.
static int private_acl(int fd, int allow_denies) {
    errno = 0;
    acl_t acl = acl_get_fd_np(fd, ACL_TYPE_EXTENDED);
    if (acl == NULL) return errno == ENOENT;
    // Darwin's external ACL has a fixed header and one fixed-size record
    // per entry. Builder paths and private leaves require no entries.
    acl_t empty = acl_init(0);
    if (empty == NULL) {
        acl_free(acl);
        return 0;
    }
    ssize_t expected = acl_size(empty);
    ssize_t actual = acl_size(acl);
    acl_free(empty);
    // A home directory can have a delete denial. Accept only explicit
    // denial entries on runtime ancestors. Remove them from the in-memory
    // copy until its size proves nothing is left, failing on any API error.
    while (allow_denies && expected > 0 && actual > expected) {
        acl_entry_t entry;
        acl_tag_t tag;
        if (acl_get_entry(acl, ACL_FIRST_ENTRY, &entry) != 0 ||
            acl_get_tag_type(entry, &tag) != 0 || tag != ACL_EXTENDED_DENY ||
            acl_delete_entry(acl, entry) != 0) break;
        ssize_t next = acl_size(acl);
        if (next >= actual) break;
        actual = next;
    }
    acl_free(acl);
    return expected > 0 && actual == expected;
}
*/
import "C"

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// Empty reports whether the opened file has no extended access entries.
func Empty(f *os.File) bool {
	raw, err := f.SyscallConn()
	if err != nil {
		return false
	}
	var ok bool
	err = raw.Control(func(fd uintptr) { ok = C.private_acl(C.int(fd), 0) == 1 })
	return err == nil && ok
}

// StrictDir requires an empty ACL on every component of the canonical
// builder workspace path, even when an ancestor only denies access.
func StrictDir(path string) bool { return privateDir(path, false) }

// RuntimeDir permits deny-only ACLs on ancestors. The worker's own
// scratch directory must always be private and free of any extended ACL.
func RuntimeDir(path string) bool { return privateDir(path, true) }

// A right to replace a child need not be inherited. Walk from root and
// check each descriptor before using it as the parent of the next.
func privateDir(path string, allowDenyAncestors bool) bool {
	if !filepath.IsAbs(path) || path == "/" || path != filepath.Clean(path) ||
		len(path) >= unix.PathMax || strings.IndexByte(path, 0) >= 0 {
		return false
	}
	const flags = unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_DIRECTORY | unix.O_NONBLOCK
	fd, err := unix.Open("/", flags, 0)
	if err != nil {
		return false
	}
	defer func() { unix.Close(fd) }()
	uid := uint32(os.Geteuid())
	parts := strings.Split(path[1:], "/")
	for i := 0; ; i++ {
		var allowDenies C.int
		if allowDenyAncestors && i < len(parts) {
			allowDenies = 1
		}
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Nlink == 0 ||
			C.private_acl(C.int(fd), allowDenies) != 1 {
			return false
		}
		if i == len(parts) {
			if st.Uid != uid || st.Mode&07777 != 0700 {
				return false
			}
			return true
		}
		if (st.Uid != 0 && st.Uid != uid) || (st.Mode&0022 != 0 && st.Mode&unix.S_ISVTX == 0) {
			return false
		}
		next, err := unix.Openat(fd, parts[i], flags, 0)
		if err != nil {
			return false
		}
		unix.Close(fd)
		fd = next
	}
}
