// Package build admits versioned public Rust builds. It never interprets
// project paths or executes build scripts or compilers on the host.
package build

import (
	"errors"

	"bunker.local/node/internal/identity/workload"
	"bunker.local/node/internal/policy"
)

var (
	ErrInput       = errors.New("unapproved build input")
	ErrEnvironment = errors.New("unapproved build environment")
	ErrConsumed    = errors.New("build admission already consumed")
)

// Class comes from trusted local provenance, never a guest declaration.
type Source struct {
	Path  string
	Class policy.DataClass
	Data  []byte
}

// The launcher must check the actual image, compiler with sysroot,
// packer and test runner against the operator's reviewed pins.
type Environment struct {
	Builder                           policy.Key
	Image, Toolchain, Packer, Harness policy.Digest
}

type Budget struct {
	CPUs         uint32 `cbor:"1,keyasint"`
	MemoryBytes  uint64 `cbor:"2,keyasint"`
	ScratchBytes uint64 `cbor:"3,keyasint"`
	OutputBytes  uint32 `cbor:"4,keyasint"`
	WallSeconds  uint32 `cbor:"5,keyasint"`
}

type filePin struct {
	Path   string        `cbor:"1,keyasint"`
	Size   uint32        `cbor:"2,keyasint"`
	Digest policy.Digest `cbor:"3,keyasint"`
}

type recipe struct {
	Domain    string        `cbor:"1,keyasint"`
	Version   uint64        `cbor:"2,keyasint"`
	Plan      policy.Digest `cbor:"3,keyasint"`
	Revision  policy.Digest `cbor:"4,keyasint"`
	Inputs    []filePin     `cbor:"5,keyasint"`
	Archives  []filePin     `cbor:"6,keyasint"`
	Image     policy.Digest `cbor:"7,keyasint"`
	Toolchain policy.Digest `cbor:"8,keyasint"`
	Packer    policy.Digest `cbor:"9,keyasint"`
	Harness   policy.Digest `cbor:"10,keyasint"`
	Compiler  string        `cbor:"11,keyasint"`
	Target    string        `cbor:"12,keyasint"`
	Profile   string        `cbor:"13,keyasint"`
	Output    string        `cbor:"14,keyasint"`
	Checks    []string      `cbor:"15,keyasint"`
	Budget    Budget        `cbor:"16,keyasint"`
	Limit     uint32        `cbor:"17,keyasint"`
}

// VM budgets belong to the resource digest. Policy InputBytes measures
// submitted files, excluding the separately pinned dependency cache.
type Preview struct {
	Network        string
	Plan, Revision policy.Digest
	Limit          uint32
	Budget         Budget
	Environment    Environment
	Binding        policy.Binding
}

// Author comes from an authenticated session independent of the proposal.
type Author struct {
	ID  workload.AgentID
	Key policy.Key
}

type Proposal struct {
	ID        policy.Digest
	Signature []byte
	Grant     policy.SignedGrant
}

// This association lives only on the controller. An untrusted builder cannot
// choose the operation, attempt number or grant that its output belongs to.
type attempt struct {
	Intent       workload.BuildIntent
	ProposalHash policy.Digest
	Ordinal      uint32
}

type launchInput struct {
	attempt attempt
	preview Preview
	payload []byte
}

func (launchInput) String() string     { return "[builder handoff withheld]" }
func (l launchInput) GoString() string { return l.String() }
