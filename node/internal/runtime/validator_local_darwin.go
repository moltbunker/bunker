//go:build darwin && arm64 && cgo

package runtime

import (
	"bytes"
	"context"
	"os"
	"path/filepath"

	"bunker.local/node/internal/scheduler"
)

// PackLocalAgent wraps a pinned, stripped core in the embedded agent.wit
// interface inside the isolated validator. It grants no release or deployment
// authority and does not run the component or claim application conformance.
func PackLocalAgent(ctx context.Context, capacity *scheduler.Scheduler, validator string, validatorPin [32]byte, scratch string, core []byte, expected [32]byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if capacity == nil || len(core) < 8 || len(core) > maxPortable || expected == [32]byte{} {
		return nil, ErrInvocation
	}
	if validatorPin == [32]byte{} || filepath.Clean(validator) != validator || !privateDir(filepath.Dir(validator)) {
		return nil, ErrExecutable
	}
	info, err := os.Lstat(validator)
	if err != nil || !validInstalledFile(info, 0500, maxBinaryBytes) {
		return nil, ErrExecutable
	}
	v := NewPaperValidator(validator, validatorPin, scratch, capacity)
	return v.validate(ctx, packLocalCore, bytes.Clone(core), expected)
}
