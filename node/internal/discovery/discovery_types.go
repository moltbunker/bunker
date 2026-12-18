//go:build darwin || linux

// Package discovery accepts only short-lived signed directions for a pinned
// network and local client. Discovery never changes transport pins at runtime.
package discovery

import (
	"context"
	"errors"
	"sync"
	"time"

	"bunker.local/node/internal/p2p"
)

const (
	invitationDomain = "bunker/peer-invitation"
	maxBytes         = 1024
	maxTargets       = 8 // target and optional relay consume at most 16 transport pins
	maxLifetime      = 5 * time.Minute
)

var (
	ErrInvitation  = errors.New("invalid or untrusted invitation")
	ErrStale       = errors.New("expired, conflicting or superseded invitation")
	ErrUnreachable = errors.New("no reachable invited peer route")
	ErrFull        = errors.New("trusted contact cache full")
)

type Relay struct {
	Public [32]byte   `cbor:"1,keyasint"`
	Addrs  []string   `cbor:"2,keyasint"`
	Ticket p2p.Ticket `cbor:"3,keyasint"`
}

// Invitation is the exact body signed by a separately pinned issuer. A
// relay-only invitation uses an empty array of direct addresses.
type Invitation struct {
	Network     string   `cbor:"1,keyasint"`
	Issuer      [32]byte `cbor:"2,keyasint"`
	Audience    [32]byte `cbor:"3,keyasint"`
	Target      [32]byte `cbor:"4,keyasint"`
	Generation  uint64   `cbor:"5,keyasint"`
	NotBeforeMS int64    `cbor:"6,keyasint"`
	ExpiresMS   int64    `cbor:"7,keyasint"`
	Direct      []string `cbor:"8,keyasint"`
	Via         *Relay   `cbor:"9,keyasint"`
}

type invitationRecord struct {
	Domain string     `cbor:"1,keyasint"`
	Major  uint64     `cbor:"2,keyasint"`
	Body   Invitation `cbor:"3,keyasint"`
}

type entry struct {
	invitation Invitation
	signed     []byte
	life       context.Context
	revoke     context.CancelFunc
}

type Book struct {
	mu               sync.Mutex
	network          string
	issuer, audience [32]byte
	now              func() time.Time
	observedMS       int64
	entries          map[[32]byte]*entry
}

// Cache is local retained state. Callers must preserve the latest complete
// snapshot against deletion or rollback and re-provision pins independently.
type Cache struct {
	ObservedMS  int64
	Invitations [][]byte
}
