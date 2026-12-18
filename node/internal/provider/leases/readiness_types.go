//go:build darwin || linux

package leases

import (
	"sync"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/runtime"
)

// Readiness is an explicit operator approval for one fixed private test.
// Its one-at-a-time gate is independent of the lease manager. No network
// caller can install the grant, change the query or activate a candidate.
type Readiness struct {
	manager *Manager
	slot    Slot
	runner  *runtime.PaperProbe
	proofGate
	probe     peer.Probe
	candidate []byte
}

// Independent challenge histories and rate limits for the two protocols.
type proofGate struct {
	gate      sync.Mutex
	transfer  *Transfer
	attempted int64 // Includes failed preflights, independent of successful starts.
	last      int64
	seen      map[[32]byte]int64
}

// Retention authorizes acknowledgements for a single preapproved remote slot.
type Retention struct{ proofGate }
