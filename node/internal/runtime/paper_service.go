package runtime

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"

	"bunker.local/node/internal/policy"
	wire "bunker.local/node/internal/rpc/workerv1"
	"bunker.local/node/internal/runtime/paper"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/settings"
)

type paperService struct {
	worker    supervisor
	capacity  *scheduler.Scheduler
	component []byte
	grant     invocationGrant
	slots     chan struct{}
}

// OpenPaper takes the locked profile and an independently provided worker
// fingerprint. No caller path, install command or source fetch exists here.
func OpenPaper(ctx context.Context, dir, fingerprint string, limits settings.Limits, capacity *scheduler.Scheduler) (paper.Service, error) {
	return openPaper(ctx, dir, fingerprint, limits, capacity, false)
}

// OpenBundledPaper accepts only the native Mac package's fixed worker and
// public component. The caller holds the profile lock for the service lifetime.
func OpenBundledPaper(ctx context.Context, dir, fingerprint string, limits settings.Limits, capacity *scheduler.Scheduler) (paper.Service, error) {
	return openPaper(ctx, dir, fingerprint, limits, capacity, true)
}

func openPaper(ctx context.Context, dir, fingerprint string, limits settings.Limits, capacity *scheduler.Scheduler, bundled bool) (paper.Service, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if capacity == nil || limits.MaxJobs == 0 || limits.MemoryBytes < workerReservation || limits.StorageBytes < maxBinaryBytes {
		return nil, ErrInvocation
	}
	var files *paperFiles
	var err error
	if bundled {
		files, err = loadBundledPaper(ctx, dir, fingerprint)
	} else {
		files, err = loadPaperFiles(ctx, dir, fingerprint, nil)
	}
	if err != nil {
		return nil, err
	}
	g := invocationGrant{
		Workload: sha256.Sum256([]byte("bunker/local/paper-index/v1")), Component: files.digest, Event: wire.Event_KIND_REQUEST,
		Limits: policy.Limits{InputBytes: paper.MaxInput, ReplyBytes: paper.MaxReply, WasmMemoryBytes: 64 << 20, Fuel: 10_000_000, WallMS: 1000},
	}
	return &paperService{worker: supervisor{image: files.worker}, capacity: capacity, component: files.data, grant: g, slots: make(chan struct{}, 2)}, nil
}

// PaperHealth exposes only aggregate counts for the active installation.
func PaperHealth(local paper.Service, replica *PaperReplica) (enabled bool, strikes, quarantined uint32) {
	var history *quarantine
	if replica != nil && replica.runner != nil {
		history = &replica.runner.worker.history
	} else if s, ok := local.(*paperService); ok && s != nil {
		history = &s.worker.history
	}
	if history == nil {
		return false, 0, 0
	}
	strikes, quarantined = history.counts()
	return true, strikes, quarantined
}

func (s *paperService) Query(ctx context.Context, route string, input []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !paper.ValidInput(route, input) {
		return nil, paper.ErrInput
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		return nil, paper.ErrBusy
	}
	id := rand.Text()
	g := s.grant
	req := &wire.Invoke{
		RequestId: id, Component: s.component, ComponentSha256: g.Component[:],
		Event:  &wire.Event{Kind: g.Event, Id: id, Route: route, Payload: input},
		Limits: &wire.Limits{WasmMemoryBytes: g.Limits.WasmMemoryBytes, Fuel: g.Limits.Fuel, WallMs: g.Limits.WallMS, ReplyBytes: g.Limits.ReplyBytes},
	}
	result, err := s.worker.supervise(ctx, s.capacity, g, req)
	switch {
	case errors.Is(err, scheduler.ErrCapacity), errors.Is(err, scheduler.ErrSample), errors.Is(err, scheduler.ErrPaused),
		errors.Is(err, ErrMemory), errors.Is(err, ErrPressure), errors.Is(err, ErrTracking):
		return nil, paper.ErrBusy
	case err != nil:
		return nil, err
	}
	return paperReply(route, result)
}

func paperReply(route string, result *wire.Result) ([]byte, error) {
	switch result.GetFailure() {
	case wire.Failure_FAILURE_UNSUPPORTED:
		if route == "document" {
			return nil, paper.ErrMissing
		}
		return nil, ErrProtocol
	case wire.Failure_FAILURE_MALFORMED:
		return nil, paper.ErrInput
	case wire.Failure_FAILURE_LIMIT, wire.Failure_FAILURE_TEMPORARY:
		return nil, paper.ErrBusy
	case wire.Failure_FAILURE_INVALID_ARTIFACT, wire.Failure_FAILURE_TRAP:
		return nil, ErrWorker
	}
	d := result.GetDecision()
	if d == nil || d.NextState != nil || len(d.Effects) != 0 || !paper.ValidReply(route, d.Reply) {
		return nil, ErrProtocol
	}
	return d.Reply, nil
}
