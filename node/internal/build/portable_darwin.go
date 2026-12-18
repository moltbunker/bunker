//go:build darwin && arm64 && cgo && builder_vm

package build

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"bunker.local/node/internal/build/vmimage"
	"bunker.local/node/internal/scheduler"
)

// LocalCompiler is provisioned by the trusted local CLI, never by an agent.
// This one-shot profile has no provider, release, or paper build authority.
type LocalCompiler struct {
	Directory, Language string
	Kernel, Host, Image [32]byte
}

const localCoreLimit = 2 << 20

// CompileLocal consumes exactly one explicitly approved source snapshot.
// The owner command durably claims the request before calling this method.
// Each attempt has its own supervisor, VM, scratch, console and deadline.
func (m LocalCompiler) CompileLocal(ctx context.Context, capacity *scheduler.Scheduler, source []byte, expected [32]byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	language := m.Language
	if language == "" {
		language = "c"
	}
	payload, err := vmimage.PortableRecipeSource(source, language)
	if err != nil || expected == [32]byte{} || sha256.Sum256(source) != expected {
		return nil, ErrInput
	}
	// The builder requires empty ACLs, including its ancestors. Use the
	// same per-user staging lock across CLI processes and interrupted jobs.
	parent := fmt.Sprintf("/private/tmp/bunker-mac-%d", os.Geteuid())
	root := filepath.Join(parent, bootWorkspace)
	for _, dir := range []string{parent, root} {
		if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, ErrEnvironment
		}
		if checkPrivateBootDir(dir) != nil {
			return nil, ErrEnvironment
		}
	}
	host := bootHost{root: root, capacity: capacity, cpus: 2, compiler: true,
		compact: vmimage.CompactRecipe(language)}
	var frames [2]*vmimage.Result
	for i := range frames {
		frames[i], err = m.compileOnce(ctx, host, payload, expected)
		if err != nil {
			return nil, fmt.Errorf("offline build %d: %w", i+1, err)
		}
	}
	return vmimage.Match(ctx, frames[0], frames[1], localCoreLimit)
}

func (m LocalCompiler) compileOnce(parent context.Context, host bootHost, payload []byte, revision [32]byte) (frame *vmimage.Result, err error) {
	budget := Budget{CPUs: 2, MemoryBytes: 1536 << 20, ScratchBytes: 1536 << 20, OutputBytes: localCoreLimit, WallSeconds: 70}
	if host.compact {
		budget.MemoryBytes, budget.ScratchBytes = 1024<<20, 128<<20
	}
	ctx, release, err := host.reserve(parent, budget, "wasm-"+rand.Text())
	if err != nil {
		return nil, fmt.Errorf("capacity: %w", err)
	}
	var guard *bootGuard
	defer func() {
		if cause := release(guard); cause != nil {
			frame, err = nil, cause
		}
	}()
	dir, err := hvfTempDir(host.root)
	if err != nil {
		return nil, err
	}
	console := vmimage.NewConsole()
	defer console.Discard()
	guard, err = startProfileGuard(ctx, dir, console, localCoreLimit, revision, host.profile())
	if err != nil {
		return nil, fmt.Errorf("guardian: %w", err)
	}
	defer guard.abort()

	// A measured base fixes the compiler, adapter and configuration.
	// Only the separately measured single-source archive varies.
	read := func(name string, pin [32]byte, max int64) (bootPart, error) {
		data, e := vmimage.ReadPinned(ctx, filepath.Join(m.Directory, name), pin, max)
		return bootPart{data, pin}, e
	}
	qemu, err := read("host", m.Host, maxHVFHost)
	if err != nil || !arm64Host(qemu.data) {
		return nil, vmimage.ErrMeasurement
	}
	kernel, err := read("kernel", m.Kernel, maxHVFKernel)
	if err != nil {
		return nil, err
	}
	var image bootPart
	switch m.Language {
	case "", "c":
		image, err = read("base.cpio.gz", m.Image, maxHVFBase)
	case "rust", "typescript", "javascript", "python", "go":
		image.pin = m.Image
		image.data, err = vmimage.ReadRecipeImage(ctx, m.Directory, m.Language, m.Image)
	default:
		return nil, ErrInput
	}
	if err != nil || len(image.data)%4 != 0 {
		return nil, vmimage.ErrMeasurement
	}
	if err := stageFile(ctx, guard.root, "kernel", 0400, kernel); err != nil {
		return nil, err
	}
	if err := stageFile(ctx, guard.root, "boot.cpio", 0400, image, bootPart{payload, sha256.Sum256(payload)}); err != nil {
		return nil, err
	}
	if err := stageFile(ctx, guard.root, hvfExecutable, 0500, qemu); err != nil {
		return nil, err
	}
	frame, err = guard.run(ctx)
	if errors.Is(err, vmimage.ErrGuest) {
		// The console parser admits only fixed stage names and numeric exits.
		return nil, fmt.Errorf("%w (%s)", err, console.Refusal())
	}
	return frame, err
}
