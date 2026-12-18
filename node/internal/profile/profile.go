//go:build darwin || linux

// Package profile owns a private local node directory for one daemon lifetime.
// Advisory locking coordinates cooperative daemons on a local filesystem. It
// cannot protect against the same user or an administrator replacing state.
package profile

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"bunker.local/node/internal/settings"
	"golang.org/x/sys/unix"
)

var (
	ErrLocked = errors.New("profile already in use")
	ErrUnsafe = errors.New("unsafe profile path or permissions")
)

// Profile holds the directory descriptor open while the daemon uses its state.
// Close only after the control endpoint, database and other users have stopped.
type Profile struct {
	dir            string
	config         settings.Node
	locked         *os.File
	configRevision string
	close          func() error
}

func (p *Profile) Dir() string { return p.dir }

func (p *Profile) Settings() settings.Node { return p.config }

// Close releases the lock, including on concurrent or repeated calls.
func (p *Profile) Close() error { return p.close() }

// Open creates a missing private profile and acquires its lock without waiting.
// A missing node.toml grants no provider capacity.
func Open(path string) (*Profile, error) {
	return acquire(path, true)
}

// OpenExisting takes the same exclusive lock without creating a directory.
func OpenExisting(path string) (*Profile, error) {
	return acquire(path, false)
}

func acquire(path string, create bool) (*Profile, error) {
	dir, fd, err := openDirectory(path, create)
	if err != nil {
		return nil, err
	}
	// Lock the directory itself. A separate lockfile could be replaced or
	// unlinked, allowing a second writer to lock a different inode.
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		unix.Close(fd)
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, ErrLocked
		}
		return nil, fmt.Errorf("lock profile: %w", err)
	}
	digest := sha256.New()
	cfg, err := readSettings(fd, digest)
	if err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("load node settings: %w", err)
	}
	locked := os.NewFile(uintptr(fd), dir)
	return &Profile{
		dir:            dir,
		config:         cfg,
		locked:         locked,
		configRevision: fmt.Sprintf("%x", digest.Sum(nil)),
		close:          sync.OnceValue(locked.Close),
	}, nil
}

const directoryFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK

func trustedDirectory(st *unix.Stat_t, uid uint32, profile bool) bool {
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return false
	}
	if profile {
		return st.Uid == uid && st.Mode&0o7777 == 0o700
	}
	// A sticky parent allows use of system temporary storage. The next
	// component must independently pass the ownership and mode checks.
	return (st.Uid == uid || st.Uid == 0) && (st.Mode&0o022 == 0 || st.Mode&unix.S_ISVTX != 0)
}

func openDirectory(path string, create bool) (string, int, error) {
	path = strings.TrimRight(path, "/")
	if !filepath.IsAbs(path) || path != filepath.Clean(path) || len(path) >= unix.PathMax || strings.IndexByte(path, 0) >= 0 {
		return "", -1, ErrUnsafe
	}
	// Expand OS aliases such as macOS /tmp -> /private/tmp and /var ->
	// /private/var only when they are parents. Never resolve a profile leaf.
	first, rest, nested := strings.Cut(path[1:], "/")
	if nested {
		base, err := filepath.EvalSymlinks("/" + first)
		if err != nil || len(base)+1+len(rest) >= unix.PathMax {
			return "", -1, ErrUnsafe
		}
		path = filepath.Join(base, rest)
	}
	fd, err := unix.Open("/", directoryFlags, 0)
	if err != nil {
		return "", -1, fmt.Errorf("open filesystem root: %w", err)
	}
	uid := uint32(os.Geteuid())
	parts := strings.Split(path[1:], "/")
	for i, part := range parts {
		// Descend from a checked descriptor. Never follow a symlink during
		// lookup, even if a component changed since a previous check.
		child, err := unix.Openat(fd, part, directoryFlags, 0)
		if create && errors.Is(err, unix.ENOENT) {
			err = unix.Mkdirat(fd, part, 0o700)
			if err == nil || errors.Is(err, unix.EEXIST) {
				child, err = unix.Openat(fd, part, directoryFlags, 0)
			}
		}
		unix.Close(fd)
		if err != nil {
			if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.EACCES) {
				return "", -1, ErrUnsafe
			}
			return "", -1, fmt.Errorf("open profile directory: %w", err)
		}
		fd = child
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil || !trustedDirectory(&st, uid, i == len(parts)-1) {
			unix.Close(fd)
			return "", -1, ErrUnsafe
		}
	}
	return path, fd, nil
}

func privateFile(st *unix.Stat_t, uid uint32) bool {
	mode := st.Mode & 0o7777
	return st.Mode&unix.S_IFMT == unix.S_IFREG && st.Nlink == 1 && st.Uid == uid &&
		(mode == 0o600 || mode == 0o400)
}

func readSettings(dir int, digest io.Writer) (settings.Node, error) {
	const name = "node.toml"
	uid := uint32(os.Geteuid())
	// Reject links and special files before opening them. Recheck the opened
	// inode before reading, even if the filename changed between the calls.
	var before, after unix.Stat_t
	if err := unix.Fstatat(dir, name, &before, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return settings.Defaults(), nil
		}
		return settings.Node{}, err
	}
	if !privateFile(&before, uid) {
		return settings.Node{}, ErrUnsafe
	}
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return settings.Node{}, err
	}
	file := os.NewFile(uintptr(fd), name)
	defer file.Close()
	if err := unix.Fstat(fd, &after); err != nil || !privateFile(&after, uid) ||
		before.Dev != after.Dev || before.Ino != after.Ino {
		return settings.Node{}, ErrUnsafe
	}
	return settings.Read(io.TeeReader(file, digest))
}
