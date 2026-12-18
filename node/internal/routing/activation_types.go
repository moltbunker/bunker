//go:build darwin || linux

// Package routing verifies a single owner-authorized schedule for the public
// paper service. It has no signer, discovery, network or execution authority.
package routing

import (
	"errors"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/release"
)

const (
	MaxEnvelope   = 4096
	memberCount   = 3
	handoverCount = 4
)

var ErrInvalid = errors.New("invalid or unauthorized paper route")

// Member commits to one complete slot, SHA-256 of its countersigned receipt
// envelope and the authenticated listener commitment from ReadinessEndpoint.
type Member struct {
	Slot     peer.LeaseSlot `cbor:"1,keyasint"`
	Receipt  [32]byte       `cbor:"2,keyasint"`
	Endpoint [32]byte       `cbor:"3,keyasint"`
}

// Schedule is a proposal. Members must be in slot order with the hybrid
// requester first. Only the explicit handover profile admits a fourth member.
type Schedule struct {
	Release             release.Pin
	Plan                [32]byte
	Deployment          string
	Members             []Member
	IssuedMS, ExpiresMS int64
}

type activation = activationWire[[memberCount]Member]
type handover = activationWire[[handoverCount]Member]

type activationWire[T [memberCount]Member | [handoverCount]Member] struct {
	Domain     string   `cbor:"1,keyasint"`
	Version    uint64   `cbor:"2,keyasint"`
	Network    string   `cbor:"3,keyasint"`
	Owner      [32]byte `cbor:"4,keyasint"`
	Agent      [32]byte `cbor:"5,keyasint"`
	Generation uint64   `cbor:"6,keyasint"`
	Release    [32]byte `cbor:"7,keyasint"`
	Plan       [32]byte `cbor:"8,keyasint"`
	Deployment string   `cbor:"9,keyasint"`
	Members    T        `cbor:"10,keyasint"`
	IssuedMS   int64    `cbor:"11,keyasint"`
	ExpiresMS  int64    `cbor:"12,keyasint"`
}

// Grant holds an immutable snapshot. The zero value authorizes nothing.
// Callers must also check current trusted heads, receipts, lease and operator
// authority, endpoint identity and liveness at the point of use.
type Grant struct {
	pin                 release.Pin
	digest              [32]byte
	evidence            [32]byte
	members             [memberCount]Member
	standby             Member
	skew                time.Duration
	issuedMS, expiresMS int64
}
