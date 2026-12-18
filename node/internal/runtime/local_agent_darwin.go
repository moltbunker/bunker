//go:build darwin && arm64 && cgo

package runtime

import (
	"context"
	"os"

	"bunker.local/node/internal/scheduler"
)

// RunLocalAgent executes one public, stateless agent.wit request. The local
// operator supplies both pins independently of the untrusted guest. This
// grants no lease, storage, network access, bindings or release authority.
// A nil reply denotes None. A present empty reply remains non-nil.
func RunLocalAgent(ctx context.Context, capacity *scheduler.Scheduler, worker string, workerPin [32]byte, scratch string, component []byte, expected [32]byte, route string, input []byte) ([]byte, error) {
	// One request gains nothing from a stored compiled form. A larger
	// program still goes through one, because only that compile gets enough
	// time and memory. The form is removed with the request.
	once := &LocalRunner{s: supervisor{image: workerImage{binary: worker, pin: workerPin, scratch: scratch}}}
	if len(component) > maxInlineProgram {
		once.s.compiled = compiledIn(scratch, workerPin)
		defer os.RemoveAll(once.s.compiled.dir)
	}
	return once.RunWithin(ctx, capacity, localMemory, 64<<10, component, expected, route, input)
}

// A local test run gets the memory of the smallest tier.
const localMemory = 512 << 20

func NewLocalRunner(worker string, workerPin [32]byte, scratch string) *LocalRunner {
	return &LocalRunner{s: supervisor{image: workerImage{binary: worker, pin: workerPin, scratch: scratch, shared: new(stagedWorker)}, compiled: compiledIn(scratch, workerPin)}}
}

// NewBundledLocalRunner uses only the worker beside the packaged daemon.
// The daemon pins the signed worker at build time. Run checks that pin
// before executing the independently approved component.
func NewBundledLocalRunner(scratch string, workerPin [32]byte) (*LocalRunner, error) {
	bin, err := bundleBin()
	if err != nil {
		return nil, err
	}
	img, root, err := openBundledWorker(scratch, bin, workerPin)
	if err != nil {
		return nil, err
	}
	if root.Close() != nil || !img.installationMatches() {
		return nil, ErrIsolation
	}
	img.shared = new(stagedWorker)
	return &LocalRunner{s: supervisor{image: img, compiled: compiledIn(scratch, workerPin)}}, nil
}
