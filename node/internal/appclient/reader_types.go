//go:build darwin || linux

package appclient

import (
	"sync"
	"sync/atomic"
	"time"

	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/storage"
)

// Every enrolled reader remembers the last sample and latches rollback
// across concurrent requests. Only handover readers project from an anchor.
type readerGuard struct {
	// Each bit excludes a signed member of this activation only.
	excluded     atomic.Uint32
	mu           sync.Mutex
	anchor, last time.Time
	lost         bool
}

type clockReading struct {
	wall, estimate time.Time
}

// ReaderConfig is supplied by the local operator. History contains signed
// release envelopes in ascending order, excluding the current release.
type ReaderConfig struct {
	Plan                                manifest.Plan
	Pin                                 release.Pin
	Activation                          [32]byte
	ReleaseApproval, ActivationApproval []byte
	Seeds                               []p2p.Contact
	Genesis                             [32]byte
	History                             [][]byte
	Rejoin                              *storage.RejoinPin
}
