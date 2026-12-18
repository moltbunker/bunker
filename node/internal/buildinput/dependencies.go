// Package buildinput freezes approved public build inputs before VM launch.
package buildinput

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/pelletier/go-toml/v2"
	"golang.org/x/sys/unix"
)

const (
	// Review the entire reduced paper-index lock before changing this pin.
	lockSHA256 = "5f5d93beda776ef19f6fb2de00ea35e20a6a9decceed1f47e74b18617dc2e04b"
	cratesIO   = "registry+https://github.com/rust-lang/crates.io-index"
	maxArchive = 512 << 10
	maxBundle  = 4 << 20
)

var (
	errLock     = errors.New("unapproved Cargo lock")
	errCache    = errors.New("unsafe or unavailable local registry cache")
	errArchive  = errors.New("unsafe or unavailable crate archive")
	errChecksum = errors.New("crate checksum mismatch")
	crateName   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]*-[0-9]+\.[0-9]+\.[0-9]+\.crate$`)
)

// Archive is a detached snapshot. The recipient owns Data and must keep it
// unchanged until the builder consumes it. No path or live cache handle escapes.
type Archive struct {
	Name string
	Data []byte
}

type pin struct {
	name string
	sum  [sha256.Size]byte
}

// Dependencies accepts only the reviewed reduced lock. cacheDir is the exact
// local registry directory configured by the operator. There is no discovery,
// network fallback, Cargo invocation or extraction on the host.
func Dependencies(ctx context.Context, lock []byte, cacheDir string) ([]Archive, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	pins, err := lockedPackages(lock)
	if err != nil {
		return nil, err
	}
	return prefetch(ctx, pins, cacheDir)
}

func lockedPackages(lock []byte) ([]pin, error) {
	if len(lock) > 16<<10 {
		return nil, errLock
	}
	// Authenticate the same private copy that is parsed.
	lock = bytes.Clone(lock)
	sum := sha256.Sum256(lock)
	if hex.EncodeToString(sum[:]) != lockSHA256 {
		return nil, errLock
	}
	var doc struct {
		Version int
		Package []struct {
			Name, Version, Source, Checksum string
			Dependencies                    []string
		}
	}
	if toml.NewDecoder(bytes.NewReader(lock)).DisallowUnknownFields().Decode(&doc) != nil || doc.Version != 4 {
		return nil, errLock
	}
	var pins []pin
	for _, pkg := range doc.Package {
		if pkg.Source == "" && pkg.Checksum == "" && (pkg.Name == "bunker-agent" || pkg.Name == "paper-index") {
			continue
		}
		name := pkg.Name + "-" + pkg.Version + ".crate"
		checksum, err := hex.DecodeString(pkg.Checksum)
		if pkg.Source != cratesIO || !crateName.MatchString(name) || err != nil || len(checksum) != sha256.Size {
			return nil, errLock
		}
		pins = append(pins, pin{name: name, sum: [sha256.Size]byte(checksum)})
	}
	slices.SortFunc(pins, func(a, b pin) int { return strings.Compare(a.name, b.name) })
	if len(pins) != 34 {
		return nil, errLock
	}
	for i := 1; i < len(pins); i++ {
		if pins[i-1].name == pins[i].name {
			return nil, errLock
		}
	}
	return pins, nil
}

func prefetch(ctx context.Context, pins []pin, cacheDir string) ([]Archive, error) {
	dir, err := openCache(ctx, cacheDir)
	if err != nil {
		return nil, err
	}
	defer unix.Close(dir)
	remaining := int64(maxBundle)
	result := make([]Archive, 0, len(pins))
	for _, p := range pins {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		data, err := readArchive(dir, p, min(remaining, maxArchive))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p.name, err)
		}
		remaining -= int64(len(data))
		result = append(result, Archive{Name: p.name, Data: data})
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

func openCache(ctx context.Context, path string) (int, error) {
	if !filepath.IsAbs(path) || path == "/" || len(path) >= unix.PathMax || filepath.Clean(path) != path {
		return -1, errCache
	}
	// Map the standard macOS temporary directory aliases without traversing
	// any symlink, including at the cache root.
	if runtime.GOOS == "darwin" && (strings.HasPrefix(path, "/var/") || strings.HasPrefix(path, "/tmp/")) {
		path = "/private" + path
	}
	const flags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK
	fd, err := unix.Open("/", flags, 0)
	if err != nil {
		return -1, errCache
	}
	parts := strings.Split(path[1:], "/")
	for i, part := range parts {
		if err := ctx.Err(); err != nil {
			unix.Close(fd)
			return -1, err
		}
		next, err := unix.Openat(fd, part, flags, 0)
		unix.Close(fd)
		if err != nil {
			return -1, errCache
		}
		fd = next
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil || (st.Uid != 0 && st.Uid != uint32(os.Geteuid())) ||
			(st.Mode&0o022 != 0 && (i == len(parts)-1 || st.Mode&unix.S_ISVTX == 0)) {
			unix.Close(fd)
			return -1, errCache
		}
	}
	return fd, nil
}

func readArchive(dir int, p pin, limit int64) ([]byte, error) {
	valid := func(st unix.Stat_t) bool {
		// Allow ordinary read permissions and writes by the owner only.
		return st.Mode&unix.S_IFMT == unix.S_IFREG && st.Nlink == 1 &&
			(st.Uid == 0 || st.Uid == uint32(os.Geteuid())) && st.Mode&0o7777&^0o644 == 0 &&
			st.Size > 0 && st.Size <= limit
	}
	var before, opened, after unix.Stat_t
	if unix.Fstatat(dir, p.name, &before, unix.AT_SYMLINK_NOFOLLOW) != nil || !valid(before) {
		return nil, errArchive
	}
	const flags = unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK | unix.O_NOCTTY
	fd, err := unix.Openat(dir, p.name, flags, 0)
	if err != nil {
		return nil, errArchive
	}
	file := os.NewFile(uintptr(fd), p.name)
	defer file.Close()
	same := func(st unix.Stat_t) bool {
		return valid(st) && st.Dev == before.Dev && st.Ino == before.Ino && st.Size == before.Size
	}
	if unix.Fstat(fd, &opened) != nil || !same(opened) {
		return nil, errArchive
	}
	data := make([]byte, opened.Size)
	if _, err := io.ReadFull(file, data); err != nil ||
		unix.Fstatat(dir, p.name, &after, unix.AT_SYMLINK_NOFOLLOW) != nil || !same(after) {
		return nil, errArchive
	}
	if sha256.Sum256(data) != p.sum {
		return nil, errChecksum
	}
	return data, nil
}
