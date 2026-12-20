//go:build linux || (darwin && cgo)

package sitebuild

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"

	"bunker.local/node/internal/artifacts"
	"bunker.local/node/internal/build/vmimage"
	"bunker.local/node/internal/privatefs"
	"bunker.local/node/internal/site"
	"bunker.local/node/internal/wasmapp"
	"golang.org/x/sys/unix"
)

var ErrOutput = errors.New("choose a new package folder in a directory you control, outside the website")

// Save publishes the two private build files in a single no-replace rename.
// An existing destination (including a link) must never be replaced.
func (p Package) Save(ctx context.Context, dir string) error {
	if !filepath.IsAbs(dir) || dir != filepath.Clean(dir) || dir == "/" {
		return ErrOutput
	}
	parent, err := privatefs.OpenDir(filepath.Dir(dir))
	if err != nil {
		return ErrOutput
	}
	defer unix.Close(parent)
	temp := ".site-" + rand.Text()
	if unix.Mkdirat(parent, temp, 0700) != nil {
		return ErrOutput
	}
	defer unix.Unlinkat(parent, temp, unix.AT_REMOVEDIR)
	fd, err := unix.Openat(parent, temp, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return ErrOutput
	}
	defer unix.Close(fd)
	stage := filepath.Join(filepath.Dir(dir), temp)
	if !privatefs.RuntimeDir(stage) {
		return ErrOutput
	}
	var installed bool
	defer func() {
		if !installed {
			_ = unix.Unlinkat(fd, "receipt.json", 0)
			_ = unix.Unlinkat(fd, "agent.wasm", 0)
		}
	}()
	for name, data := range map[string][]byte{"agent.wasm": p.Component, "receipt.json": p.Record()} {
		if err := ctx.Err(); err != nil {
			return err
		}
		handle, err := unix.Openat(fd, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
		if err != nil {
			return ErrOutput
		}
		f := os.NewFile(uintptr(handle), name)
		_, err = f.Write(data)
		if err == nil {
			err = f.Sync()
		}
		if cerr := f.Close(); err != nil || cerr != nil {
			return ErrOutput
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if privatefs.RenameNew(parent, temp, filepath.Base(dir)) != nil {
		return ErrOutput
	}
	installed = true
	return nil
}

// Open takes one checked snapshot. For a build that has not been signed yet
// a separately recorded component pin additionally detects whole-build swaps.
func Open(ctx context.Context, dir, pin string) (Package, error) {
	if !privatefs.RuntimeDir(dir) {
		return Package{}, site.ErrIntegrity
	}
	file := filepath.Join(dir, "receipt.json")
	f, err := privatefs.OpenFile(file)
	if err != nil {
		return Package{}, site.ErrIntegrity
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > wasmapp.MaxReceiptBytes {
		return Package{}, site.ErrIntegrity
	}
	raw, err := io.ReadAll(io.LimitReader(f, wasmapp.MaxReceiptBytes+1))
	if err != nil {
		return Package{}, site.ErrIntegrity
	}
	raw, err = vmimage.ReadPinned(ctx, file, sha256.Sum256(raw), wasmapp.MaxReceiptBytes)
	if err != nil {
		return Package{}, site.ErrIntegrity
	}
	rec, err := wasmapp.ParseReceipt(raw)
	if err != nil || !Pins(rec) || pin != "" && rec.Component != pin {
		return Package{}, site.ErrIntegrity
	}
	component, _ := wasmapp.Digest(rec.Component)
	data, err := vmimage.ReadPinned(ctx, filepath.Join(dir, "agent.wasm"), component, artifacts.MaxSize)
	if err != nil {
		return Package{}, site.ErrIntegrity
	}
	return Inspect(ctx, rec, data)
}
