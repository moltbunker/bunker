package build

import (
	"context"
	"path/filepath"

	"bunker.local/node/internal/build/vmimage"
	"bunker.local/node/internal/policy"
)

// ReviewCompilerMedia measures public input bytes without claiming a ticket,
// executing a compiler, opening the owner profile or starting a VM.
func ReviewCompilerMedia(ctx context.Context, root string, kernel, base, host [32]byte, files []vmimage.ToolFile) (image, tools policy.Digest, err error) {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || root == "/" {
		return image, tools, ErrEnvironment
	}
	m := bootMedia{kernel: kernel, base: base, host: host}
	if _, err = m.commitment(); err != nil {
		return image, tools, err
	}
	if _, err = vmimage.ReadPinned(ctx, filepath.Join(root, "kernel"), m.kernel, maxHVFKernel); err != nil {
		return image, tools, err
	}
	launcher, err := vmimage.ReadPinned(ctx, filepath.Join(root, hvfExecutable), m.host, maxHVFHost)
	if err != nil || !arm64Host(launcher) {
		return image, tools, ErrEnvironment
	}
	initrd, err := vmimage.ReadPinned(ctx, filepath.Join(root, "base.cpio"), m.base, maxHVFBase)
	if err != nil {
		return image, tools, err
	}
	if err = checkBaseLayout(ctx, initrd, false); err != nil {
		return image, tools, err
	}
	_, m.toolDigest, err = vmimage.ToolArchive(ctx, root, files)
	if err != nil {
		return image, tools, err
	}
	image, err = m.commitment()
	if err != nil {
		return image, tools, err
	}
	return image, m.toolDigest, ctx.Err()
}
