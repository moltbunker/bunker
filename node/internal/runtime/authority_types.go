package runtime

import (
	"errors"

	"bunker.local/node/internal/policy"
	wire "bunker.local/node/internal/rpc/workerv1"
)

var (
	ErrDenied     = errors.New("worker decision exceeds authority")
	ErrOutput     = errors.New("worker output exceeds limits")
	ErrMemory     = errors.New("worker process exceeded memory reservation")
	ErrPressure   = errors.New("worker stopped under host memory pressure")
	ErrWatchdog   = errors.New("worker exceeded supervisor deadline")
	ErrQuarantine = errors.New("workload and component temporarily quarantined")
	ErrTracking   = errors.New("workload violation tracking unavailable")
)

// These fields come from the trusted local adapter after authorization.
// Neither the worker nor the incoming request may select them. A binding
// permits proposing an effect, never dispatch or a change to durable state.
type invocationGrant struct {
	Workload, Component policy.Digest
	Event               wire.Event_Kind
	Limits              policy.Limits
	StateBytes          uint32
	EffectsPerEvent     uint32
	Bindings            []effectBinding
}

type effectBinding struct {
	Kind         wire.Effect_Kind
	Name         string
	PayloadBytes uint32
}

type supervisor struct {
	image   workerImage
	history quarantine
	plans   planner
	// Optional. Without it the worker compiles the program on every request.
	compiled *compiledStore
}
