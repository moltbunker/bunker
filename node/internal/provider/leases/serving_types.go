//go:build darwin || linux

package leases

import (
	"sync"
	"sync/atomic"
	"time"

	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/runtime"
)

// Serving binds a locally approved worker to a single provider slot.
// Installing the stream handler leaves it inactive until Enable succeeds.
type Serving struct {
	manager *Manager
	slot    Slot
	runner  *runtime.PaperReplica
	current atomic.Pointer[activePaper]
	waiting atomic.Bool
}

type requesterCheckpoint struct {
	selection [32]byte
	approval  []byte
}

type activePaper struct {
	requester *requesterCheckpoint
	transfer  *Transfer
	grant     routing.Grant
	anchor    time.Time
	member    routing.Member
	directory atomic.Pointer[p2p.PaperListing]
	limits    sync.Mutex
	window    time.Time
	lookups   int
}
