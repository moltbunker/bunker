//go:build darwin || linux

package build

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"

	"bunker.local/node/internal/build/vmimage"
	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/policy"
	"golang.org/x/sys/unix"
)

// FreezePaper combines two public Rust files with the reviewed paper-index
// template. The caller must obtain explicit public release consent for both
// byte strings and supply operator-configured local roots. The author cannot
// select paths or supply other project files.
func FreezePaper(ctx context.Context, plan manifest.Plan, env Environment, templateRoot, cacheDir string, indexSource, libSource []byte) (*Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(templateRoot) >= unix.PathMax || !filepath.IsAbs(templateRoot) ||
		templateRoot == "/" || filepath.Clean(templateRoot) != templateRoot ||
		len(indexSource) == 0 || len(libSource) == 0 || len(indexSource) > maxSource-len(libSource) {
		return nil, ErrInput
	}
	remaining := maxSource - len(indexSource) - len(libSource)
	files := make([]Source, 0, len(inputs))
	for _, in := range inputs {
		var data []byte
		switch in.path {
		case "sdk/rust/paper-index/src/index.rs":
			data = indexSource
		case "sdk/rust/paper-index/src/lib.rs":
			data = libSource
		default:
			pin, err := hex.DecodeString(in.pin)
			if err != nil || len(pin) != sha256.Size {
				return nil, ErrInput
			}
			path := in.path
			if path == "Cargo.lock" || path == "Cargo.toml" {
				path = "tests/fixtures/build/paper-index/" + path
			}
			data, err = vmimage.ReadPinned(ctx, filepath.Join(templateRoot, path), [sha256.Size]byte(pin), int64(remaining))
			if err != nil {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				return nil, ErrInput
			}
			remaining -= len(data)
		}
		files = append(files, Source{Path: in.path, Class: policy.Public, Data: data})
	}
	return Freeze(ctx, plan, env, files, cacheDir)
}
