//go:build linux || (darwin && cgo)

package projects

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"bunker.local/node/internal/privatefs"
	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"golang.org/x/sys/unix"
)

// Each starter is the reviewed example from the corresponding SDK.
//
//go:embed all:_templates
var starters embed.FS

const dirFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK

// Walk from root so no symlink or profile alias can redirect a write.
// A new --dir may have missing components. A retry must never recreate them.
func openParent(ctx context.Context, parent, profile string, create bool) (int, error) {
	var blocked unix.Stat_t
	if unix.Stat(profile, &blocked) != nil {
		return -1, ErrDestination
	}
	fd, err := unix.Open("/", dirFlags, 0)
	if err != nil {
		return -1, ErrDestination
	}
	for _, part := range strings.Split(parent[1:], "/") {
		if err := ctx.Err(); err != nil {
			unix.Close(fd)
			return -1, err
		}
		next, err := unix.Openat(fd, part, dirFlags, 0)
		if errors.Is(err, unix.ENOENT) && create && unix.Mkdirat(fd, part, 0700) == nil {
			next, err = unix.Openat(fd, part, dirFlags, 0)
		}
		unix.Close(fd)
		if err != nil {
			return -1, ErrDestination
		}
		fd = next
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil || st.Dev == blocked.Dev && st.Ino == blocked.Ino ||
			(st.Uid != 0 && st.Uid != uint32(os.Geteuid())) ||
			(st.Mode&0022 != 0 && st.Mode&unix.S_ISVTX == 0) {
			unix.Close(fd)
			return -1, ErrDestination
		}
	}
	return fd, nil
}

func identity(st unix.Stat_t) [32]byte {
	return sha256.Sum256([]byte(fmt.Sprintf("%d:%d", st.Dev, st.Ino)))
}

func stillThere(parent int, name string, want [32]byte) bool {
	var st unix.Stat_t
	return unix.Fstatat(parent, name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil &&
		st.Mode&unix.S_IFMT == unix.S_IFDIR && identity(st) == want
}

func writeFile(dir int, name string, data []byte) error {
	fd, err := unix.Openat(dir, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return ErrDestination
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	if !privatefs.Empty(f) {
		return ErrDestination
	}
	if _, err := f.Write(data); err != nil || f.Sync() != nil {
		return ErrDestination
	}
	return nil
}

// Create prepares both files in a private sibling, records the identity
// before publication and atomically installs the folder without replacement.
// A lost response can be replayed, even after edits. An uncertain outcome
// (including a crash between recording and publishing) fails closed.
func Create(ctx context.Context, profile string, q *v1.CreateProjectRequest, prior [32]byte, remember func([32]byte) error) error {
	if rpc.CheckProjectRequest(q) != nil {
		return ErrDestination
	}
	parent, err := openParent(ctx, q.Parent, profile, remember != nil)
	if err != nil {
		return err
	}
	defer unix.Close(parent)
	dest := filepath.Join(q.Parent, q.Name)
	if remember == nil {
		if !stillThere(parent, q.Name, prior) || !privatefs.RuntimeDir(dest) {
			return ErrChanged
		}
		return nil
	}
	var st unix.Stat_t
	if err := unix.Fstatat(parent, q.Name, &st, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		return ErrExists
	} else if !errors.Is(err, unix.ENOENT) {
		return ErrDestination
	}
	source := rpc.ProjectSource(q.Language)
	code, err := starters.ReadFile("_templates/" + source)
	if err != nil {
		return err
	}
	manifest, err := json.MarshalIndent(Manifest{Name: q.Name, Language: q.Language, Source: source,
		Test: Test{Route: "upper", Input: "hello bunker", Reply: "HELLO BUNKER"}}, "", "  ")
	if err != nil {
		return err
	}
	stage := ".starter-" + rand.Text()
	if unix.Mkdirat(parent, stage, 0700) != nil {
		return ErrDestination
	}
	dir, err := unix.Openat(parent, stage, dirFlags, 0)
	if err != nil {
		unix.Unlinkat(parent, stage, unix.AT_REMOVEDIR)
		return ErrDestination
	}
	defer unix.Close(dir)
	if unix.Fstat(dir, &st) != nil {
		unix.Unlinkat(parent, stage, unix.AT_REMOVEDIR)
		return ErrDestination
	}
	id := identity(st)
	published := false
	defer func() {
		if !published && stillThere(parent, stage, id) {
			unix.Unlinkat(dir, source, 0)
			unix.Unlinkat(dir, ManifestFile, 0)
			unix.Unlinkat(parent, stage, unix.AT_REMOVEDIR)
		}
	}()
	if !privatefs.RuntimeDir(filepath.Join(q.Parent, stage)) ||
		writeFile(dir, source, code) != nil || writeFile(dir, ManifestFile, append(manifest, '\n')) != nil || unix.Fsync(dir) != nil {
		return ErrDestination
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := remember(id); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !stillThere(parent, stage, id) {
		return ErrChanged
	}
	if err := privatefs.RenameNew(parent, stage, q.Name); errors.Is(err, unix.EEXIST) {
		return ErrExists
	} else if err != nil {
		return ErrDestination
	}
	published = true
	if unix.Fsync(parent) != nil || !stillThere(parent, q.Name, id) || !privatefs.RuntimeDir(dest) {
		return ErrChanged
	}
	return nil
}
