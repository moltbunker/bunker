package workload

import "bunker.local/node/internal/policy"

// BuildIntent contains no source bytes or credentials. Only the trusted
// control plane supplies these values from a reviewed build and current pin.
type BuildIntent struct {
	ID          policy.Digest `cbor:"1,keyasint"`
	Resource    policy.Digest `cbor:"2,keyasint"`
	Destination policy.Digest `cbor:"3,keyasint"`
	Head        policy.Digest `cbor:"4,keyasint"`
	Generation  uint64        `cbor:"5,keyasint"`
	Owner       policy.Key    `cbor:"6,keyasint"`
	Audience    policy.Key    `cbor:"7,keyasint"`
	Grant       policy.Digest `cbor:"8,keyasint"`
}

type buildProposal struct {
	Domain  string      `cbor:"1,keyasint"`
	Version uint64      `cbor:"2,keyasint"`
	Network string      `cbor:"3,keyasint"`
	Agent   AgentID     `cbor:"4,keyasint"`
	Author  policy.Key  `cbor:"5,keyasint"`
	Intent  BuildIntent `cbor:"6,keyasint"`
}
