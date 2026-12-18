package build

import (
	"context"
	"crypto/sha256"
	"debug/macho"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"time"

	"bunker.local/node/internal/build/vmimage"
	"bunker.local/node/internal/policy"
)

const (
	maxHVFHost    = 64 << 20
	maxHVFKernel  = 48 << 20
	maxHVFBase    = 96 << 20
	maxHVFPayload = 5 << 20
	hvfExecutable = "qemu-system-aarch64"
)

// Only a reviewed thin Apple Silicon executable can be staged. In
// particular, a script must never transfer control to a host interpreter.
// Format checks do not replace the independently reviewed digest.
func arm64Host(blob []byte) bool {
	return len(blob) >= 32 && binary.LittleEndian.Uint32(blob) == macho.Magic64 &&
		binary.LittleEndian.Uint32(blob[4:]) == uint32(macho.CpuArm64) &&
		binary.LittleEndian.Uint32(blob[12:]) == uint32(macho.TypeExec)
}

type bootProfile string

const (
	baseProfile    bootProfile = ""
	toolProfile    bootProfile = "toolchain-v4"
	compactProfile bootProfile = "portable-1g-v1"
)

func hvfDeadline(b Budget) (time.Duration, error) {
	return profileDeadline(b, baseProfile)
}

func profileDeadline(b Budget, profile bootProfile) (time.Duration, error) {
	memory, scratch := uint64(1536<<20), uint64(1536<<20)
	switch profile {
	case baseProfile, toolProfile:
	case compactProfile:
		memory, scratch = 1024<<20, 128<<20
		if b.WallSeconds != 70 || b.OutputBytes != 2<<20 {
			return 0, ErrEnvironment
		}
	default:
		return 0, ErrEnvironment
	}
	if b.CPUs != 2 || b.MemoryBytes != memory || b.ScratchBytes != scratch ||
		b.OutputBytes == 0 || b.OutputBytes > 2<<20 || b.WallSeconds == 0 || b.WallSeconds > 600 {
		return 0, ErrEnvironment
	}
	return min(maxBootTime, time.Duration(b.WallSeconds)*time.Second), nil
}

// A private copy avoids an unchecked second open of a previously measured
// operator path. No inherited variables, inherited FDs, interactive console,
// NICs, host mounts, attached disks or background launch are supported.
func hvfProcess(dir, challenge string, revision [32]byte, profile bootProfile) *exec.Cmd {
	memory := "1536M"
	if profile == compactProfile {
		memory = "1024M"
	}
	cmd := exec.Command(filepath.Join(dir, hvfExecutable), "-no-user-config", "-nodefaults", "-no-reboot",
		"-accel", "hvf", "-machine", "virt", "-cpu", "host", "-smp", "2", "-m", memory,
		"-nic", "none", "-display", "none", "-monitor", "none", "-serial", "stdio",
		"-kernel", "kernel", "-initrd", "boot.cpio", "-append",
		"console=ttyAMA0,115200 rootfstype=ramfs rdinit=/init quiet loglevel=0 panic=1 oops=panic -- bunker-build-v2 "+challenge+" "+hex.EncodeToString(revision[:]))
	cmd.Dir = dir
	cmd.Env = []string{"HOME=" + dir, "TMPDIR=" + dir, "LC_ALL=C"}
	return cmd
}

type bootPart struct {
	data []byte
	pin  [32]byte
}

// The operator provisions one canonical workspace for cooperating profiles.
// Never lock a generic temporary directory or a guest-selected path.
func hvfTempDir(root string) (string, error) {
	if filepath.Base(root) != bootWorkspace || checkPrivateBootDir(root) != nil {
		return "", ErrEnvironment
	}
	dir, err := os.MkdirTemp(root, "bunker-hvf-")
	if err != nil {
		return "", ErrEnvironment
	}
	if err := checkPrivateBootDir(dir); err != nil {
		// No files were staged. Never recurse into an unverified directory.
		_ = os.Remove(dir)
		return "", ErrEnvironment
	}
	return dir, nil
}

// Check the bytes actually staged, including each member of the concatenated
// initramfs. Make no executable until all three files have passed their pins.
func stageFile(ctx context.Context, root *os.Root, name string, mode os.FileMode, parts ...bootPart) (err error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0400)
	if err != nil {
		return ErrEnvironment
	}
	defer func() {
		if f.Close() != nil && err == nil {
			err = ErrEnvironment
		}
	}()
	for _, part := range parts {
		for chunk := range slices.Chunk(part.data, 64<<10) {
			if err := ctx.Err(); err != nil {
				return err
			}
			if _, err := f.Write(chunk); err != nil {
				return ErrEnvironment
			}
		}
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return ErrEnvironment
	}
	buf := make([]byte, 64<<10)
	for _, part := range parts {
		h := sha256.New()
		for remaining := len(part.data); remaining > 0; {
			if err := ctx.Err(); err != nil {
				return err
			}
			block := buf[:min(remaining, len(buf))]
			if _, err := io.ReadFull(f, block); err != nil {
				return ErrEnvironment
			}
			h.Write(block)
			remaining -= len(block)
		}
		if [32]byte(h.Sum(nil)) != part.pin {
			return ErrEnvironment
		}
	}
	if n, err := f.Read(buf[:1]); n != 0 || err != io.EOF {
		return ErrEnvironment
	}
	if f.Chmod(mode) != nil {
		return ErrEnvironment
	}
	return ctx.Err()
}

func (m measuredBoot) stage(ctx context.Context, p *bootPermit, dir *os.Root) error {
	if len(m.kernel) == 0 || len(m.kernel) > maxHVFKernel || len(m.base) == 0 || len(m.base) > maxHVFBase || len(m.base)%4 != 0 ||
		len(m.payload) == 0 || len(m.payload) > maxHVFPayload || len(m.payload)%4 != 0 || len(m.host) > maxHVFHost || !arm64Host(m.host) {
		return ErrEnvironment
	}
	if err := stageFile(ctx, dir, "kernel", 0400, bootPart{m.kernel, p.kernel}); err != nil {
		return err
	}
	parts := []bootPart{{m.base, p.base}}
	if p.toolDigest != ([32]byte{}) {
		if len(m.tools) == 0 || len(m.tools)%4 != 0 || len(m.tools) > vmimage.MaxToolArchive || p.preview.Environment.Toolchain != p.toolDigest {
			return ErrEnvironment
		}
		parts = append(parts, bootPart{m.tools, p.toolDigest})
	} else if len(m.tools) != 0 {
		return ErrEnvironment
	}
	parts = append(parts, bootPart{m.payload, p.payload})
	if err := stageFile(ctx, dir, "boot.cpio", 0400, parts...); err != nil {
		return err
	}
	return stageFile(ctx, dir, hvfExecutable, 0500, bootPart{m.host, p.host})
}

// Consume the ticket even when capacity is unavailable. Neither a request
// nor its caller supplies a command or a console. Read media only after
// both the local reservation and the guardian's exclusive lock are held.
func (t Ticket) runHVF(parent context.Context, current *policy.Evaluator, env Environment, media bootMedia, host bootHost) (*completedBoot, string, error) {
	s, err := t.consume(parent, current, env)
	if err != nil {
		return nil, "", err
	}
	host.compiler = media.toolDigest != ([32]byte{})
	return s.runReserved(parent, host, func(ctx context.Context) (measuredBoot, *bootPermit, error) {
		m, err := s.measureBoot(ctx, media)
		if err != nil {
			return measuredBoot{}, nil, err
		}
		p, err := m.claim(ctx)
		return m, p, err
	})
}

func (s *admission) runReserved(parent context.Context, host bootHost, measure func(context.Context) (measuredBoot, *bootPermit, error)) (result *completedBoot, refusal string, err error) {
	id := "build-" + hex.EncodeToString(s.attempt.Intent.ID[:])
	lifetime, release, err := host.reserve(parent, s.snapshot.preview.Budget, id)
	if err != nil {
		return nil, "", err
	}
	var guard *bootGuard
	defer func() {
		if cause := release(guard); cause != nil {
			result, refusal, err = nil, "", cause
		}
	}()
	ctx, finish, err := s.watchBootAuthority(lifetime)
	if err != nil {
		return nil, "", err
	}
	// This runs after command teardown and removal of the private directory,
	// covering both a completed result and a challenge-bound refusal.
	defer func() {
		if authErr := finish(); authErr != nil {
			result, refusal, err = nil, "", authErr
		}
	}()
	dir, err := hvfTempDir(host.root)
	if err != nil {
		return nil, "", ErrEnvironment
	}
	console := vmimage.NewConsole()
	defer console.Discard()
	guard, err = startProfileGuard(ctx, dir, console, s.snapshot.preview.Budget.OutputBytes, s.snapshot.preview.Revision, host.profile())
	if err != nil {
		return nil, "", err
	}
	defer guard.abort()
	m, p, err := measure(ctx)
	if err != nil {
		return nil, "", err
	}
	if p == nil || p.admission != s || p.preview != s.snapshot.preview || host.compiler != (p.toolDigest != ([32]byte{})) {
		return nil, "", ErrEnvironment
	}
	if err := m.stage(ctx, p, guard.root); err != nil {
		return nil, "", err
	}
	if err := s.checkBootAuthority(ctx); err != nil {
		return nil, "", err
	}
	frame, err := guard.run(ctx)
	if errors.Is(err, vmimage.ErrGuest) {
		return nil, console.Refusal(), err
	}
	if err != nil {
		return nil, "", err
	}
	return &completedBoot{admission: s, frame: frame, toolDigest: p.toolDigest}, "", nil
}
