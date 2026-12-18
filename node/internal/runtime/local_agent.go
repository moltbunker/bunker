//go:build (darwin && arm64 && cgo) || linux

package runtime

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"unicode/utf8"

	"bunker.local/node/internal/policy"
	wire "bunker.local/node/internal/rpc/workerv1"
	"bunker.local/node/internal/scheduler"
)

// A program up to this size compiles within one request's deadline.
const maxInlineProgram = 1 << 20

// Each profile keeps its own compiled programs beside its launch folders.
func compiledIn(scratch string, workerPin [32]byte) *compiledStore {
	return &compiledStore{dir: filepath.Join(scratch, "compiled"), pin: workerPin}
}

// LocalRunner preserves one digest-scoped quarantine across replica requests.
type LocalRunner struct{ s supervisor }

// Run uses the first profile: 64 MiB of guest memory and a 64 KiB reply.
func (r *LocalRunner) Run(ctx context.Context, capacity *scheduler.Scheduler, component []byte, expected [32]byte, route string, input []byte) ([]byte, error) {
	return r.RunWithin(ctx, capacity, 64<<20, 64<<10, component, expected, route, input)
}

// RunWithin runs one request under the memory and reply limits that the
// caller took from a verified release.
func (r *LocalRunner) RunWithin(ctx context.Context, capacity *scheduler.Scheduler, memory uint64, reply uint32, component []byte, expected [32]byte, route string, input []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if memory == 0 || memory > maxGuestMemory || reply == 0 || reply > maxReplyBytes {
		return nil, ErrInvocation
	}
	worker, workerPin := r.s.image.binary, r.s.image.pin
	limits := policy.Limits{
		InputBytes: 256 << 10, ReplyBytes: reply,
		WasmMemoryBytes: memory, Fuel: 10_000_000, WallMS: 1000,
	}
	// Without a stored compiled form the program is compiled inside the
	// request, and only a small one finishes in time.
	if r.s.compiled == nil && len(component) > maxInlineProgram {
		return nil, ErrInvocation
	}
	if capacity == nil || len(component) > maxPortable || !bytes.HasPrefix(component, []byte("\x00asm\x0d\x00\x01\x00")) ||
		expected == [32]byte{} || len(input) > int(limits.InputBytes) || route == "" || len(route) > 256 || !utf8.ValidString(route) {
		return nil, ErrInvocation
	}
	data := bytes.Clone(component)
	if sha256.Sum256(data) != expected {
		return nil, ErrInvocation
	}
	if workerPin == [32]byte{} || filepath.Clean(worker) != worker || !privateDir(filepath.Dir(worker)) {
		return nil, ErrExecutable
	}
	info, err := os.Lstat(worker)
	if err != nil || !validInstalledFile(info, r.s.image.sourceMode(), maxBinaryBytes) {
		return nil, ErrExecutable
	}
	// The supervisor snapshots and rehashes the executable, verifies its
	// hardened signature and checks the guest against the grant on both
	// sides of the sandbox exchange.
	grant := invocationGrant{
		Workload: sha256.Sum256([]byte("bunker/local-agent/v1")), Component: expected,
		Event: wire.Event_KIND_REQUEST, Limits: limits,
	}
	id := rand.Text()
	result, err := r.s.supervise(ctx, capacity, grant, &wire.Invoke{
		RequestId: id, Component: data, ComponentSha256: expected[:],
		Event: &wire.Event{Kind: grant.Event, Id: id, Route: route, Payload: bytes.Clone(input)},
		Limits: &wire.Limits{WasmMemoryBytes: limits.WasmMemoryBytes, Fuel: limits.Fuel,
			WallMs: limits.WallMS, ReplyBytes: limits.ReplyBytes},
	})
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	decision := result.GetDecision()
	if decision == nil {
		return nil, fmt.Errorf("%w (%s)", ErrWorker, result.GetFailure())
	}
	return decision.Reply, nil
}
