package build

import (
	"context"
	"errors"
	"path/filepath"
	"slices"

	"bunker.local/node/internal/build/vmimage"
)

// CompilerMedia describes the operator's pinned, offline v4 builder cache.
// The signed build environment supplies the image and toolchain commitments
// independently of these local paths and file pins.
type CompilerMedia struct {
	Root               string
	Kernel, Base, Host [32]byte
	Files              []vmimage.ToolFile
}

// Reject missing or mismatched media before spending an attempt. This check
// does not qualify a compiler or authorize a launch. Each runHVF call measures
// the files again under its own reservation and stages only those snapshots.
func (m CompilerMedia) verify(ctx context.Context, env Environment) (bootMedia, error) {
	if err := ctx.Err(); err != nil {
		return bootMedia{}, err
	}
	if env.Toolchain == ([32]byte{}) || len(m.Files) == 0 || len(m.Files) > 2048 {
		return bootMedia{}, ErrEnvironment
	}
	media := bootMedia{
		kernel: m.Kernel, base: m.Base, host: m.Host, toolDigest: env.Toolchain,
		kernelPath: filepath.Join(m.Root, "kernel"),
		basePath:   filepath.Join(m.Root, "base.cpio"),
		hostPath:   filepath.Join(m.Root, hvfExecutable),
		toolRoot:   m.Root, tools: slices.Clone(m.Files),
	}
	if expected, err := media.commitment(); err != nil || expected != env.Image {
		return bootMedia{}, ErrEnvironment
	}
	image, tools, err := ReviewCompilerMedia(ctx, m.Root, m.Kernel, m.Base, m.Host, media.tools)
	if cause := ctx.Err(); cause != nil {
		return bootMedia{}, cause
	}
	if err != nil || image != env.Image || tools != env.Toolchain {
		return bootMedia{}, errors.Join(ErrEnvironment, err)
	}
	return media, nil
}
