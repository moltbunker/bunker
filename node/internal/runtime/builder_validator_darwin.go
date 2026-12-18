package runtime

import (
	"context"
	"os"
	"path/filepath"

	"bunker.local/node/internal/scheduler"
)

// OpenBuildValidator checks the same private validator installation used by
// the provider, without requiring an existing reference component or worker.
// The caller holds the profile lock and reserves space for the launch check.
func OpenBuildValidator(ctx context.Context, dir string, pin [32]byte, capacity *scheduler.Scheduler) (*PaperValidator, error) {
	if capacity == nil || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || !privateDir(dir) {
		return nil, ErrInvocation
	}
	path := filepath.Join(dir, "paper")
	info, err := os.Lstat(path)
	if err != nil || !trusted(info, true) || !privateDir(path) {
		return nil, ErrIsolation
	}
	img := workerImage{binary: filepath.Join(path, "bunker-validator"), pin: pin, scratch: path, installed: info}
	if err := checkPaperImage(ctx, img); err != nil {
		return nil, err
	}
	return &PaperValidator{image: img, capacity: capacity}, nil
}
