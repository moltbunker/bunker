//go:build (darwin && arm64 && cgo) || linux

package runtime

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"os"
	"path/filepath"

	"bunker.local/node/internal/policy"
	wire "bunker.local/node/internal/rpc/workerv1"
	"bunker.local/node/internal/scheduler"
)

const maxPrivateState = 1 << 20

// RunPrivate executes one owner-approved local storage operation. An empty
// binding proposes a replacement snapshot. Otherwise the only accepted
// outcome is one request for that tool with no arguments. The daemon must
// independently authorize and commit the proposal. The worker receives
// neither credential bytes nor a destination, and cannot return a reply.
func (r *LocalRunner) RunPrivate(ctx context.Context, capacity *scheduler.Scheduler, component []byte, expected [32]byte, state []byte, binding string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if capacity == nil || len(state) > maxPrivateState || binding != "" && (len(state) != 0 || !policy.ValidBinding(binding)) ||
		len(component) > maxPortable || r.s.compiled == nil && len(component) > maxInlineProgram ||
		!bytes.HasPrefix(component, []byte("\x00asm\x0d\x00\x01\x00")) || expected == [32]byte{} {
		return nil, ErrInvocation
	}
	data := bytes.Clone(component)
	if sha256.Sum256(data) != expected {
		return nil, ErrInvocation
	}
	worker := r.s.image.binary
	if r.s.image.pin == [32]byte{} || filepath.Clean(worker) != worker || !privateDir(filepath.Dir(worker)) {
		return nil, ErrExecutable
	}
	info, err := os.Lstat(worker)
	if err != nil || !validInstalledFile(info, r.s.image.sourceMode(), maxBinaryBytes) {
		return nil, ErrExecutable
	}
	grant := invocationGrant{
		Workload: sha256.Sum256([]byte("bunker/local-storage/v1")), Component: expected,
		Event: wire.Event_KIND_REQUEST, Limits: policy.Limits{WasmMemoryBytes: 64 << 20, Fuel: 10_000_000, WallMS: 1000},
	}
	if binding == "" {
		grant.StateBytes = maxPrivateState
	} else {
		grant.EffectsPerEvent = 1
		grant.Bindings = []effectBinding{{Kind: wire.Effect_KIND_TOOL, Name: binding}}
	}
	snapshot := bytes.Clone(state)
	defer clear(snapshot)
	id := rand.Text()
	result, err := r.s.supervise(ctx, capacity, grant, &wire.Invoke{
		RequestId: id, Component: data, ComponentSha256: expected[:],
		Event:    &wire.Event{Kind: grant.Event, Id: id, Route: "storage"},
		Revision: 1, Snapshot: snapshot,
		Limits: &wire.Limits{WasmMemoryBytes: grant.Limits.WasmMemoryBytes, Fuel: grant.Limits.Fuel, WallMs: grant.Limits.WallMS,
			StateBytes: grant.StateBytes, EffectsPerEvent: grant.EffectsPerEvent},
	})
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return privateProposal(result.GetDecision(), binding)
}

// The supervisor validates upper limits. Here require the requested action
// to be present, preserving the distinction between absent and empty bytes.
func privateProposal(d *wire.Decision, binding string) ([]byte, error) {
	if d == nil {
		return nil, ErrWorker
	}
	if d.Reply != nil {
		return nil, ErrDenied
	}
	if binding == "" {
		if d.NextState == nil || len(d.NextState) > maxPrivateState || len(d.Effects) != 0 {
			return nil, ErrDenied
		}
		return d.NextState, nil
	}
	if d.NextState != nil || len(d.Effects) != 1 {
		return nil, ErrDenied
	}
	e := d.Effects[0]
	if e == nil || e.Kind != wire.Effect_KIND_TOOL || e.Binding != binding || len(e.Payload) != 0 {
		return nil, ErrDenied
	}
	return nil, nil
}
