//go:build darwin || linux

package wasmapp

import (
	"io"
	"os"
	"path/filepath"

	"bunker.local/node/internal/identity"
	"golang.org/x/sys/unix"
)

// ReadApproval reads one public lowercase hex envelope. Authentication and
// comparison against an independent pin are mandatory at the call site.
func ReadApproval(path string, limit int) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || (limit != MaxReleaseBytes && limit != MaxActivationBytes) {
		return nil, ErrRecord
	}
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, ErrRecord
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 2 || info.Size() > int64(limit*2+1) {
		return nil, ErrRecord
	}
	data, err := io.ReadAll(io.LimitReader(f, info.Size()+1))
	if err != nil || int64(len(data)) != info.Size() {
		return nil, ErrRecord
	}
	return identity.DecodeApproval(data)
}
