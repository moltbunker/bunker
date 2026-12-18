package runtime

import (
	"context"
	"os"
	"path/filepath"
	"runtime"

	"bunker.local/node/internal/scheduler"
)

// OpenBundledPaperInstallation uses only the worker, validator and public
// component beside the packaged Mac daemon. The diagnostic owns scratch.
// As with a profile installation, the caller must run CheckInstallation.
func OpenBundledPaperInstallation(ctx context.Context, scratch, workerPin, validatorPin string, capacity *scheduler.Scheduler) (*PaperReplica, *PaperValidator, []byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, nil, err
	}
	pin, err := parsePaperPin(validatorPin)
	if err != nil || validatorPin == workerPin || capacity == nil {
		return nil, nil, nil, ErrInvocation
	}
	files, err := loadBundledPaper(ctx, scratch, workerPin)
	if err != nil {
		return nil, nil, nil, err
	}
	// Bind the second executable to the same already-checked directory
	// identities. Each launch still checks its own digest and hardening.
	validator := files.worker
	validator.binary = filepath.Join(filepath.Dir(validator.binary), "bunker-validator")
	validator.pin = pin
	if err := checkPaperImage(ctx, validator); err != nil {
		return nil, nil, nil, err
	}
	replica := &PaperReplica{runner: newPaperRunner(files.worker, capacity)}
	return replica, &PaperValidator{image: validator, capacity: capacity}, files.data, nil
}

func loadBundledPaper(ctx context.Context, dir, fingerprint string) (*paperFiles, error) {
	pin, err := parsePaperPin(fingerprint)
	if err != nil || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return nil, ErrInvocation
	}
	bin, err := bundleBin()
	if err != nil {
		return nil, err
	}
	files, err := bundledFiles(dir, bin, pin)
	if err != nil {
		return nil, err
	}
	if err := checkPaperImage(ctx, files.worker); err != nil {
		return nil, err
	}
	return files, nil
}

func bundleBin() (string, error) {
	if runtime.GOOS != "darwin" || runtime.GOARCH != "arm64" {
		return "", ErrIsolation
	}
	exe, err := os.Executable()
	if err != nil || filepath.Base(exe) != "bunkerd" {
		return "", ErrExecutable
	}
	resolved, err := filepath.EvalSymlinks(exe)
	if err != nil || resolved != exe {
		return "", ErrExecutable
	}
	return filepath.Dir(exe), nil
}

// Bind both directory identities. The caller owns root, and the supervisor
// checks the directories, worker digest and code signature at every launch.
func openBundledWorker(dir, bin string, pin [32]byte) (workerImage, *os.Root, error) {
	if pin == [32]byte{} || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return workerImage{}, nil, ErrInvocation
	}
	profile, err := os.Lstat(dir)
	if err != nil || !trusted(profile, true) || !privateDir(dir) || !privateDir(bin) {
		return workerImage{}, nil, ErrIsolation
	}
	root, err := os.OpenRoot(bin)
	if err != nil {
		return workerImage{}, nil, ErrIsolation
	}
	opened, err := root.Stat(".")
	if err != nil || !trusted(opened, true) || os.SameFile(opened, profile) {
		_ = root.Close()
		return workerImage{}, nil, ErrIsolation
	}
	img := workerImage{
		binary: filepath.Join(bin, "bunker-worker"), pin: pin, scratch: dir,
		installed: opened, bundledProfile: profile,
	}
	return img, root, nil
}

func bundledFiles(dir, bin string, pin [32]byte) (*paperFiles, error) {
	img, root, err := openBundledWorker(dir, bin, pin)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	// Forge copies the public, non-executable Wasm using the local umask.
	component, err := root.Lstat("paper-index.component.wasm")
	if err != nil || (component.Mode() != 0600 && component.Mode() != 0640 && component.Mode() != 0644) {
		return nil, ErrExecutable
	}
	files := &paperFiles{worker: img}
	if err := files.readComponent(root, component.Mode()); err != nil {
		return nil, err
	}
	if !img.installationMatches() {
		return nil, ErrIsolation
	}
	return files, nil
}
