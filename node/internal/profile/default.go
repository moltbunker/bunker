package profile

import (
	"path/filepath"
	"runtime"
)

// DefaultDir names the one profile that the CLI and the Mac app share on this
// machine. Pass the operating system account's home, not an environment value,
// when the caller must not trust its environment.
func DefaultDir(home string) string {
	if runtime.GOOS == "darwin" {
		return filepath.Join(home, "Library", "Application Support", "Bunker", "local-node")
	}
	return filepath.Join(home, ".local", "share", "bunker", "node")
}
