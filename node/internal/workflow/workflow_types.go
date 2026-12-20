// Package workflow executes signed agent requests on a private owner node.
// Only a pinned, named local connector receives an authorized request.
package workflow

import (
	"crypto/tls"
	"errors"

	"bunker.local/node/internal/identity/workload"
	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/storage"
)

var (
	ErrDenied      = errors.New("workflow authorization denied")
	ErrConflict    = errors.New("workflow operation conflict")
	ErrUnavailable = errors.New("workflow unavailable")
	ErrLimit       = errors.New("workflow capacity exhausted")
)

const (
	Model      = "model-complete"
	Email      = "email-send"
	Repository = "repository-read"
	Pending    = "pending_approval"
	Queued     = "queued"
	Uncertain  = "uncertain"
	Completed  = "completed"
	Cancelled  = "cancelled"
)

// Enrollment is trusted only after checking a separately installed pin,
// the node identity, the owner pin and the signed policy and direct grants.
type Enrollment struct {
	Domain     string        `cbor:"1,keyasint"`
	Version    uint64        `cbor:"2,keyasint"`
	Network    string        `cbor:"3,keyasint"`
	Owner      policy.Key    `cbor:"4,keyasint"`
	Audience   policy.Key    `cbor:"5,keyasint"`
	Subject    policy.Key    `cbor:"6,keyasint"`
	Generation uint64        `cbor:"7,keyasint"`
	Head       policy.Digest `cbor:"8,keyasint"`
	Policy     []byte        `cbor:"9,keyasint"`
	KeyHash    policy.Digest `cbor:"10,keyasint"`
	Bindings   []Binding     `cbor:"11,keyasint"`
}

// Target is a fixed alias resolved by the connector. It cannot be an
// address, repository path, URL, shell command or model parameter list.
type Binding struct {
	Name        string     `cbor:"1,keyasint"`
	Target      string     `cbor:"2,keyasint"`
	Certificate []byte     `cbor:"3,keyasint"`
	Recipient   policy.Key `cbor:"4,keyasint"`
	Grant       []byte     `cbor:"5,keyasint"`
}

type Call = workload.WorkflowCall

type Approval struct {
	Domain  string        `cbor:"1,keyasint"`
	Version uint64        `cbor:"2,keyasint"`
	Request policy.Digest `cbor:"3,keyasint"`
}

type Dispatch struct {
	Domain   string `cbor:"1,keyasint"`
	Version  uint64 `cbor:"2,keyasint"`
	Request  []byte `cbor:"3,keyasint"`
	Approval []byte `cbor:"4,keyasint"`
}

type Completion struct {
	Domain   string        `cbor:"1,keyasint"`
	Version  uint64        `cbor:"2,keyasint"`
	Dispatch policy.Digest `cbor:"3,keyasint"`
	Reply    []byte        `cbor:"4,keyasint"`
}

type Status struct {
	Binding, Phase string
	Reply          []byte
}

// Review is an opt-in summary for the current enrollment. No individual
// requests, destinations, credentials or stable operation IDs cross it.
type Review struct {
	Grants                                []GrantStatus
	Pending, Queued, Uncertain, Completed uint32
}

type GrantStatus struct {
	Binding, State string
	Expires        uint64
}

// Mirrors the signed policy envelope solely to extract the time interval.
// ValidateWorkflowEnrollment still verifies the full authorization.
type grantEnvelope struct {
	Domain string       `cbor:"1,keyasint"`
	Major  uint64       `cbor:"2,keyasint"`
	Body   policy.Grant `cbor:"3,keyasint"`
}

type connector struct {
	scope        policy.Scope
	grant        []byte
	target, path string
	recipient    policy.Key
	tls          *tls.Config
}

type Service struct {
	anchor     policy.Anchor
	subject    policy.Key
	policy     *policy.Evaluator
	journal    *storage.WorkflowJournal
	clock      policy.Clock
	bindings   map[string]*connector
	slots      chan struct{}
	review     chan struct{}
	scheduling chan struct{}
	wake       chan struct{}
}

func (Service) String() string        { return "[local workflow]" }
func (s Service) GoString() string    { return s.String() }
func (Status) String() string         { return "[workflow result]" }
func (s Status) GoString() string     { return s.String() }
func (Dispatch) String() string       { return "[workflow dispatch]" }
func (d Dispatch) GoString() string   { return d.String() }
func (Completion) String() string     { return "[workflow completion]" }
func (c Completion) GoString() string { return c.String() }
