package runtime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"bunker.local/node/internal/release"
	"bunker.local/node/internal/runtime/paper"
	"bunker.local/node/internal/scheduler"
	"golang.org/x/sys/unix"
)

type paperFiles struct {
	worker, validator workerImage
	data              []byte
	digest            [32]byte
	approved          *release.Verified
}

// OpenPaperInstallation loads the fixed provider files from a locked private
// profile. The caller must pass the returned snapshot to CheckInstallation
// before offering capacity. Loading alone grants no execution authority.
func OpenPaperInstallation(ctx context.Context, dir, workerPin, validatorPin string, capacity *scheduler.Scheduler) (*PaperReplica, *PaperValidator, []byte, error) {
	return openPaperInstallation(ctx, dir, workerPin, validatorPin, capacity, nil)
}

// OpenPaperReleaseInstallation binds this supervisor to a single approved
// release. The caller checks the release chain and placement separately.
// Neither the release nor a remote request can change the installed path.
func OpenPaperReleaseInstallation(ctx context.Context, dir, workerPin, validatorPin string, capacity *scheduler.Scheduler, v release.Verified) (*PaperReplica, *PaperValidator, []byte, error) {
	return openPaperInstallation(ctx, dir, workerPin, validatorPin, capacity, &v)
}

func openPaperInstallation(ctx context.Context, dir, workerPin, validatorPin string, capacity *scheduler.Scheduler, approved *release.Verified) (*PaperReplica, *PaperValidator, []byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, nil, err
	}
	if capacity == nil {
		return nil, nil, nil, ErrInvocation
	}
	if approved != nil && (!approved.CanStart() || approved.Pin().Network != "research" ||
		approved.Valid(approved.Pin(), time.Now()) != nil || approved.Limits() != referencePaperLimits() ||
		!paper.QualifiedComponent(approved.Component(), approved.Size())) {
		return nil, nil, nil, release.ErrInvalid
	}
	f, err := loadPaperProfile(ctx, dir, workerPin, &validatorPin, approved)
	if err != nil {
		return nil, nil, nil, err
	}
	replica := &PaperReplica{runner: newPaperRunner(f.worker, capacity)}
	replica.runner.approved = approved
	validator := &PaperValidator{image: f.validator, capacity: capacity}
	return replica, validator, f.data, nil
}

func parsePaperPin(text string) ([32]byte, error) {
	var pin [32]byte
	if len(text) != 2*len(pin) {
		return pin, ErrInvocation
	}
	if _, err := hex.Decode(pin[:], []byte(text)); err != nil || pin == [32]byte{} || hex.EncodeToString(pin[:]) != text {
		return [32]byte{}, ErrInvocation
	}
	return pin, nil
}

func validInstalledFile(info os.FileInfo, mode os.FileMode, maximum int64) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Geteuid()) && stat.Nlink == 1 &&
		info.Mode() == mode && info.Size() > 0 && info.Size() <= maximum
}

func installedFile(root *os.Root, name string, mode os.FileMode, maximum int64) (*os.File, error) {
	before, err := root.Lstat(name)
	if err != nil || !validInstalledFile(before, mode, maximum) {
		return nil, ErrExecutable
	}
	f, err := root.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, ErrExecutable
	}
	after, err := f.Stat()
	if err != nil || !validInstalledFile(after, mode, maximum) || !os.SameFile(before, after) ||
		after.Size() != before.Size() || !privateFile(f) {
		f.Close()
		return nil, ErrExecutable
	}
	return f, nil
}

// Only the existing local service omits the validator. A provider must
// supply two distinct, independently trusted executable fingerprints.
func loadPaperFiles(ctx context.Context, dir, fingerprint string, validatorPin *string) (*paperFiles, error) {
	return loadPaperProfile(ctx, dir, fingerprint, validatorPin, nil)
}

func loadPaperProfile(ctx context.Context, dir, fingerprint string, validatorPin *string, approved *release.Verified) (*paperFiles, error) {
	worker, err := parsePaperPin(fingerprint)
	if err != nil || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return nil, ErrInvocation
	}
	path := filepath.Join(dir, "paper")
	files := &paperFiles{worker: workerImage{binary: filepath.Join(path, "bunker-worker"), pin: worker, scratch: path}, approved: approved}
	if validatorPin != nil {
		pin, err := parsePaperPin(*validatorPin)
		if err != nil || pin == worker {
			return nil, ErrInvocation
		}
		files.validator = workerImage{binary: filepath.Join(path, "bunker-validator"), pin: pin, scratch: path}
	}
	if profile, err := os.Lstat(dir); err != nil || !trusted(profile, true) || !privateDir(dir) {
		return nil, ErrIsolation
	}
	info, err := os.Lstat(path)
	if err != nil || !trusted(info, true) || !privateDir(path) {
		return nil, ErrIsolation
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, ErrIsolation
	}
	defer root.Close()
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(info, opened) || !trusted(opened, true) {
		return nil, ErrIsolation
	}
	if err := files.readComponent(root, 0400); err != nil {
		return nil, err
	}
	files.worker.installed = opened
	if err := checkPaperImage(ctx, files.worker); err != nil {
		return nil, err
	}
	if validatorPin != nil {
		files.validator.installed = opened
		if err := checkPaperImage(ctx, files.validator); err != nil {
			return nil, err
		}
	}
	return files, nil
}

// Retain the checked public bytes for this boot. Never reopen the component
// in response to an invocation, even after an application update.
func (files *paperFiles) readComponent(root *os.Root, mode os.FileMode) error {
	const name = "paper-index.component.wasm"
	size := int64(paper.ComponentBytes)
	if v := files.approved; v != nil {
		if !paper.QualifiedComponent(v.Component(), v.Size()) {
			return ErrExecutable
		}
		size = int64(v.Size())
	}
	component, err := installedFile(root, name, mode, size)
	if err != nil {
		return err
	}
	data, readErr := io.ReadAll(io.LimitReader(component, size+1))
	opened, statErr := component.Stat()
	current, pathErr := root.Lstat(name)
	safe := statErr == nil && pathErr == nil && os.SameFile(opened, current) &&
		validInstalledFile(opened, mode, size) && opened.Size() == size && privateFile(component)
	if component.Close() != nil || readErr != nil || !safe || int64(len(data)) != size {
		return ErrExecutable
	}
	digest := sha256.Sum256(data)
	if v := files.approved; v != nil {
		if v.CheckContent(data) != nil || v.Valid(v.Pin(), time.Now()) != nil {
			return ErrExecutable
		}
	} else if hex.EncodeToString(digest[:]) != paper.ComponentSHA256 {
		return ErrExecutable
	}
	files.data, files.digest = data, digest
	return nil
}

// prepare hashes a bounded executable snapshot and checks the platform's
// launch protections without starting it. Each later launch repeats both.
func checkPaperImage(ctx context.Context, img workerImage) error {
	if img.installed == nil {
		return ErrExecutable
	}
	p, err := img.prepare(ctx)
	if err != nil {
		return err
	}
	if p.cleanup() != nil {
		return ErrIsolation
	}
	return ctx.Err()
}
