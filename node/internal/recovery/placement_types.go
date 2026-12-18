package recovery

import (
	"errors"

	"bunker.local/node/internal/policy"
)

const (
	PlacementDomain = "bunker/backup-placement"
	MaxObject       = 4 + MaxSignature + MaxCiphertext
	MaxReceipt      = 1024
	MaxClaimAge     = 15
)

var ErrPlacement = errors.New("invalid or expired checkpoint placement")

// Placement authorizes only this encrypted object on two specified peers.
// No spending, restoration, execution or onward delegation is permitted.
type Placement struct {
	Domain     string        `cbor:"1,keyasint"`
	Version    uint64        `cbor:"2,keyasint"`
	Network    string        `cbor:"3,keyasint"`
	Owner      policy.Key    `cbor:"4,keyasint"`
	Requester  policy.Key    `cbor:"5,keyasint"`
	ProviderB  policy.Key    `cbor:"6,keyasint"`
	ProviderC  policy.Key    `cbor:"7,keyasint"`
	LeaseB     policy.Digest `cbor:"8,keyasint"`
	LeaseC     policy.Digest `cbor:"9,keyasint"`
	Stream     policy.Digest `cbor:"10,keyasint"`
	Revision   uint64        `cbor:"11,keyasint"`
	Checkpoint policy.Digest `cbor:"12,keyasint"`
	Digest     policy.Digest `cbor:"13,keyasint"`
	Size       uint64        `cbor:"14,keyasint"`
	Starts     int64         `cbor:"15,keyasint"`
	Ends       int64         `cbor:"16,keyasint"`
}

// Agreement can be constructed only from a reviewed owner signature.
// Recheck the time on every action. Holding an approval grants no local
// provider resources, which require a separate operator decision.
type Agreement struct {
	placement Placement
	digest    policy.Digest
}

type Hold struct {
	agreement Agreement
	slot      uint8
}

type receipt struct {
	Domain     string        `cbor:"1,keyasint"`
	Version    uint64        `cbor:"2,keyasint"`
	Network    string        `cbor:"3,keyasint"`
	Placement  policy.Digest `cbor:"4,keyasint"`
	Slot       uint8         `cbor:"5,keyasint"`
	Provider   policy.Key    `cbor:"6,keyasint"`
	Requester  policy.Key    `cbor:"7,keyasint"`
	Lease      policy.Digest `cbor:"8,keyasint"`
	Checkpoint policy.Digest `cbor:"9,keyasint"`
	Object     policy.Digest `cbor:"10,keyasint"`
	Size       uint64        `cbor:"11,keyasint"`
	Ends       int64         `cbor:"12,keyasint"`
	Challenge  policy.Digest `cbor:"13,keyasint"`
	Readback   policy.Digest `cbor:"14,keyasint"`
	Issued     int64         `cbor:"15,keyasint"`
}
