//go:build darwin || linux

package peer

import (
	"errors"
	"time"
)

const (
	MaxReadinessBytes = 1024
	readinessDomain   = "bunker/paper-readiness"
	readinessReply    = "p002\np003"
	probeSignAge      = 10 * time.Second
	probeTTL          = 15 * time.Second
)

var ErrReadiness = errors.New("invalid or expired paper readiness proof")

// Probe is pinned independently of the response. Receipt and Endpoint are
// SHA-256 commitments to the exact lease receipt and listener contact. The
// caller manages challenge generation, issuance time and single use.
type Probe struct {
	Slot      LeaseSlot `cbor:"1,keyasint"`
	Receipt   [32]byte  `cbor:"2,keyasint"`
	Endpoint  [32]byte  `cbor:"3,keyasint"`
	Challenge [32]byte  `cbor:"4,keyasint"`
	IssuedMS  int64     `cbor:"5,keyasint"`
}

type probeFields struct {
	Domain    string   `cbor:"1,keyasint"`
	Major     uint64   `cbor:"2,keyasint"`
	SlotHash  [32]byte `cbor:"3,keyasint"`
	Receipt   [32]byte `cbor:"4,keyasint"`
	Endpoint  [32]byte `cbor:"5,keyasint"`
	Challenge [32]byte `cbor:"6,keyasint"`
	Requester [32]byte `cbor:"7,keyasint"`
	Provider  [32]byte `cbor:"8,keyasint"`
	Release   [32]byte `cbor:"9,keyasint"`
	IssuedMS  int64    `cbor:"10,keyasint"`
	ExpiresMS int64    `cbor:"11,keyasint"`
}

type readinessRecord struct {
	probeFields
	Reply []byte `cbor:"12,keyasint"`
}

// ClaimTime describes a provider's signed assertion. The challenge here
// was read from the claim. It cannot replace a locally issued Probe.
type ClaimTime struct {
	Challenge           [32]byte
	IssuedMS, ExpiresMS int64
}
