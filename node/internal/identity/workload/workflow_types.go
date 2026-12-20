package workload

import (
	"log/slog"

	"bunker.local/node/internal/policy"
)

// WorkflowCall is the agent's complete operation-specific proposal. Grant
// identifies the exact owner-signed COSE envelope by SHA-256 digest.
type WorkflowCall struct {
	Domain           string        `cbor:"1,keyasint"`
	Version          uint64        `cbor:"2,keyasint"`
	Network          string        `cbor:"3,keyasint"`
	Audience         policy.Key    `cbor:"4,keyasint"`
	Head             policy.Digest `cbor:"5,keyasint"`
	Operation        policy.Digest `cbor:"6,keyasint"`
	Binding          string        `cbor:"7,keyasint"`
	Target           string        `cbor:"8,keyasint"`
	Destination      policy.Digest `cbor:"9,keyasint"`
	Expires          int64         `cbor:"10,keyasint"`
	Input            string        `cbor:"11,keyasint"`
	ReplyBytes       uint32        `cbor:"12,keyasint"`
	WallMS           uint32        `cbor:"13,keyasint"`
	AmountMicrounits uint64        `cbor:"14,keyasint"`
	Owner            policy.Key    `cbor:"15,keyasint"`
	Grant            policy.Digest `cbor:"16,keyasint"`
	// Only version 2 opts in to scheduled delivery. Omit the field from
	// version 1 so existing signatures and journal entries remain valid.
	NotBefore int64 `cbor:"17,keyasint,omitempty"`
}

func (WorkflowCall) String() string         { return "[workflow call redacted]" }
func (q WorkflowCall) GoString() string     { return q.String() }
func (q WorkflowCall) LogValue() slog.Value { return slog.StringValue(q.String()) }
