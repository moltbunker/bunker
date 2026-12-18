//go:build darwin || linux

// Package leases holds public, zero-price fixture capacity. A reservation is
// independent of readiness, activation and the authority to execute an agent.
package leases

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/provider"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/storage"
)

var (
	ErrDenied   = errors.New("lease not preapproved")
	ErrClosed   = errors.New("provider lease manager unavailable")
	ErrRecovery = errors.New("invalid or unrecoverable reservation state")
)

type Slot = peer.LeaseSlot

// Approved is trusted local policy, never a set of grants supplied by peers.
// Each exact slot pins one requester peer and the permitted public release.
type Config struct {
	Network    string
	Identity   *peer.Identity
	Advertiser *provider.Advertiser
	Capacity   *scheduler.Scheduler
	Store      *storage.Store
	Approved   []Slot
	Now        func() time.Time
	// A scheduled handover pins the initial observation before validating
	// the installation. Fixed-schedule callers leave both fields zero.
	ClockBase  time.Time
	ClockError time.Duration
}

type held struct {
	record storage.LeaseRecord
	batch  *scheduler.Batch
}

type Manager struct {
	config    Config
	approved  map[string]Slot
	serial    chan struct{}
	life      context.Context
	end       context.CancelFunc
	once      sync.Once
	held      map[string]held
	last      int64
	clockLost atomic.Bool
	observed  time.Time
	timer     *time.Timer
}
