//go:build darwin || linux

// Package provider advertises spare public workload resources to invited
// peers only. An offer is a hint and never conveys execution authority.
package provider

import (
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/scheduler"
)

type Mode uint8

const (
	Personal Mode = iota
	ProviderOnly
	Hybrid
)

func (m Mode) CanAuthor() bool  { return m == Personal || m == Hybrid }
func (m Mode) CanProvide() bool { return m == ProviderOnly || m == Hybrid }

var (
	ErrConfig      = errors.New("invalid provider offer configuration")
	ErrUnavailable = errors.New("provider offer unavailable")
)

type Offer = peer.ResourceOffer
type Terms = peer.OfferTerms
type SignedOffer struct {
	Offer    Offer
	Envelope []byte
}

// RuntimeStatus must be a nonblocking, locally observed snapshot from the
// trusted worker supervisor for the exact requested profile. The empty value
// withholds capacity. No field comes from an invitation or remote peer.
type RuntimeStatus struct {
	Qualified, Isolated, Ready bool
	ObservedAt                 time.Time
}
type Readiness func(Terms) RuntimeStatus

type Config struct {
	Network string
	Mode    Mode
	Terms   Terms
	Runtime Readiness
	// LocalOnly confines a hybrid pool to the colocated requester. Peer
	// invitations never grant the ability to query or consume this pool.
	LocalOnly bool
	// A preapproved provider can limit all offers to an exclusive wall
	// time. Zero leaves the measurement and telemetry limits in force.
	OfferUntil time.Time
}

type Advertiser struct {
	withheld     atomic.Bool
	installation *paperInstallation
	mu           sync.Mutex
	last         time.Time
	config       Config
	identity     *peer.Identity
	capacity     *scheduler.Scheduler
	now          func() time.Time
}
