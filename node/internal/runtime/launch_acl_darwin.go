//go:build darwin && cgo

package runtime

import (
	"io"
	"os"
	"path/filepath"
	"strings"

	"bunker.local/node/internal/darwinacl"
	"golang.org/x/sys/unix"
)

func privateFile(f *os.File) bool { return darwinacl.Empty(f) }

func privateDir(path string) bool {
	// Match the profile's temporary directory aliases. Never resolve a
	// symbolic link supplied inside an operator's own path.
	if !filepath.IsAbs(path) || path != filepath.Clean(path) {
		return false
	}
	if first, rest, nested := strings.Cut(path[1:], "/"); nested && (first == "tmp" || first == "var") {
		base, err := filepath.EvalSymlinks("/" + first)
		if err != nil || base != "/private/"+first {
			return false
		}
		path = filepath.Join(base, rest)
	}
	return darwinacl.RuntimeDir(path)
}

// Check the same image again immediately before process creation. Signing
// checks and host health checks can take time after the copy was closed.
// The local account and administrator remain trusted during launch.
func (w workerImage) stageMatches(dir string, expected os.FileInfo, rehash bool) bool {
	if !privateDir(dir) || !privateDir(w.scratch) {
		return false
	}
	if w.installed != nil && !w.installationMatches() {
		return false
	}
	f, err := os.OpenFile(filepath.Join(dir, "worker"), os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !validInstalledFile(info, 0500, maxBinaryBytes) || !os.SameFile(expected, info) ||
		info.Size() != expected.Size() || !privateFile(f) {
		return false
	}
	// The initial copy already hashed the input. After signing checks,
	// rehash the staged bytes themselves to catch same-length changes.
	return !rehash || w.copyPinned(io.Discard, f, info.Size(), 0500) == nil
}
