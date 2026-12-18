package runtime

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"time"

	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/release"
	wire "bunker.local/node/internal/rpc/workerv1"
	"bunker.local/node/internal/runtime/paper"
	"bunker.local/node/internal/scheduler"
)

// PaperReplica can answer only the two read-only public paper-index routes.
// Keep one per local installation to preserve quarantine across requests.
type PaperReplica struct{ runner *paperRunner }

// Probe shares the exact trusted worker, scheduler and quarantine while
// exposing only the fixed readiness operation.
func (p *PaperReplica) Probe() *PaperProbe {
	if p == nil || p.runner == nil {
		return nil
	}
	return &PaperProbe{p.runner}
}

func (p *PaperReplica) ProbedBy(check *PaperProbe) bool {
	return p != nil && p.runner != nil && check != nil && check.paperRunner == p.runner
}

type paperRunner struct {
	worker       supervisor
	capacity     *scheduler.Scheduler
	slots        chan struct{}
	installation [32]byte
	approved     *release.Verified
}

const paperParallel = 2

func referencePaperLimits() manifest.Limits {
	return manifest.Limits{InputBytes: paper.MaxInput, ReplyBytes: paper.MaxReply, WasmMemoryBytes: 64 << 20,
		FuelPerEvent: 10_000_000, WallMS: 1000, ParallelEvents: paperParallel}
}

// PaperRequirements returns the fixed guest limits and the worker memory
// and scratch reservations for a single validator or invocation process.
func PaperRequirements() (limits manifest.Limits, workerBytes, scratchBytes uint64) {
	return referencePaperLimits(), workerReservation, maxBinaryBytes
}

// NewPaperReplica takes only trusted local worker configuration. Activation
// and admission are separate decisions made by the lease manager.
func NewPaperReplica(path string, pin [32]byte, scratch string, capacity *scheduler.Scheduler) *PaperReplica {
	return &PaperReplica{runner: newPaperRunner(workerImage{binary: path, pin: pin, scratch: scratch}, capacity)}
}

func newPaperRunner(image workerImage, capacity *scheduler.Scheduler) *paperRunner {
	return &paperRunner{
		worker:   supervisor{image: image},
		capacity: capacity, slots: make(chan struct{}, paperParallel),
		// Stable for this supervisor's quarantine lifetime. A remote agent
		// cannot deliberately choose the installation's workload identity.
		installation: sha256.Sum256([]byte("bunker/local/paper-installation/v1/" + rand.Text())),
	}
}

// CheckInstallation is a local preflight only. It confers no lease, release
// or readiness authority and accepts neither a route nor an application input.
func (p *PaperReplica) CheckInstallation(ctx context.Context, capacity *scheduler.Scheduler, validator *PaperValidator, limits manifest.Limits, workerBytes uint64, reference []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if p == nil || p.runner == nil || capacity == nil || p.runner.capacity != capacity ||
		limits != referencePaperLimits() || len(reference) < 8 || len(reference) > maxPortable {
		return ErrInvocation
	}
	if err := validator.CheckCapacity(capacity, workerBytes); err != nil {
		return err
	}
	r := p.runner
	select {
	case r.slots <- struct{}{}:
		defer func() { <-r.slots }()
	default:
		return paper.ErrBusy
	}
	// Both isolated processes receive the same private snapshot. The
	// unsigned installation is restricted to the original component.
	data := bytes.Clone(reference)
	component := sha256.Sum256(data)
	if !paper.QualifiedComponent(component, uint32(len(data))) ||
		r.approved == nil && len(data) != paper.ComponentBytes {
		return ErrInvocation
	}
	if v := r.approved; v != nil {
		if v.Valid(v.Pin(), time.Now()) != nil || v.CheckContent(data) != nil {
			return release.ErrInvalid
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, time.Unix(v.Expires(), 0))
		defer cancel()
	}
	if err := validator.Check(ctx, data, component); err != nil {
		return err
	}
	result, err := r.runReference(ctx, r.installation, data, "search", []byte("search"))
	if err != nil {
		return err
	}
	if _, err := probeReply(result); err != nil {
		return err
	}
	if v := r.approved; v != nil && v.Valid(v.Pin(), time.Now()) != nil {
		return release.ErrInvalid
	}
	return ctx.Err()
}

// Query takes a previously validated artifact and an approved public input.
// The caller must enforce the current activation, lease and release head,
// cap ctx by their deadlines and recheck all three before returning bytes.
func (p *PaperReplica) Query(ctx context.Context, capacity *scheduler.Scheduler, v release.Verified, data []byte, route string, input []byte) ([]byte, error) {
	if p == nil {
		return nil, ErrInvocation
	}
	result, err := p.runner.invoke(ctx, capacity, v, data, route, input)
	if err != nil {
		return nil, err
	}
	return paperReply(route, result)
}

// Each request gets fresh input, a new single-use worker and no state,
// bindings, effects, spending authority or caller-selected process options.
func (p *paperRunner) invoke(ctx context.Context, capacity *scheduler.Scheduler, v release.Verified, data []byte, route string, input []byte) (*wire.Result, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if p == nil || capacity == nil || p.capacity != capacity {
		return nil, ErrInvocation
	}
	if len(input) > paper.MaxInput {
		return nil, paper.ErrInput
	}
	pin := v.Pin()
	if err := v.Valid(pin, time.Now()); err != nil {
		return nil, err
	}
	component := v.Component()
	if !v.CanStart() || p.approved != nil && p.approved.Pin() != pin ||
		!paper.QualifiedComponent(component, v.Size()) || len(data) != int(v.Size()) || len(data) > maxPortable ||
		v.Limits() != referencePaperLimits() {
		return nil, release.ErrInvalid
	}
	select {
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
	default:
		return nil, paper.ErrBusy
	}
	run, cancel := context.WithDeadline(ctx, time.Unix(v.Expires(), 0))
	defer cancel()
	payload := bytes.Clone(input)
	if !paper.ValidInput(route, payload) {
		return nil, paper.ErrInput
	}
	componentBytes := bytes.Clone(data)
	if err := v.CheckContent(componentBytes); err != nil {
		return nil, err
	}

	result, err := p.runReference(run, pin.Agent, componentBytes, route, payload)
	if err != nil {
		return nil, err
	}
	if err := run.Err(); err != nil {
		return nil, err
	}
	if err := v.Valid(pin, time.Now()); err != nil {
		return nil, err
	}
	return result, nil
}

// Both callers hold a replica slot and own their component and input
// snapshots. The supervisor independently checks the bytes against the pin.
func (p *paperRunner) runReference(ctx context.Context, workload [32]byte, componentBytes []byte, route string, payload []byte) (*wire.Result, error) {
	if len(componentBytes) > maxPortable || !paper.ValidInput(route, payload) {
		return nil, ErrInvocation
	}
	component := sha256.Sum256(componentBytes)
	if !paper.QualifiedComponent(component, uint32(len(componentBytes))) {
		return nil, ErrInvocation
	}
	if v := p.approved; v != nil && (v.Component() != component || v.Valid(v.Pin(), time.Now()) != nil) {
		return nil, release.ErrInvalid
	}
	limits := referencePaperLimits()
	grant := invocationGrant{
		Workload: workload, Component: component, Event: wire.Event_KIND_REQUEST,
		Limits: policy.Limits{InputBytes: limits.InputBytes, ReplyBytes: limits.ReplyBytes,
			WasmMemoryBytes: limits.WasmMemoryBytes, Fuel: limits.FuelPerEvent, WallMS: limits.WallMS},
	}
	id := rand.Text()
	req := &wire.Invoke{
		RequestId: id, Component: componentBytes, ComponentSha256: component[:],
		Event: &wire.Event{Kind: grant.Event, Id: id, Route: route, Payload: payload},
		Limits: &wire.Limits{WasmMemoryBytes: limits.WasmMemoryBytes, Fuel: limits.FuelPerEvent,
			WallMs: limits.WallMS, ReplyBytes: limits.ReplyBytes},
	}
	// The retained lease batch has no checkout or scratch-lifetime protocol.
	// Hold a separate reservation through child exit and scratch cleanup.
	return p.worker.supervise(ctx, p.capacity, grant, req)
}
