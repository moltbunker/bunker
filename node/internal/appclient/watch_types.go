//go:build darwin || linux

package appclient

import (
	"time"

	"bunker.local/node/internal/routing"
)

// This outer envelope is a hint from a transport-authenticated watcher.
// Only the two countersigned claims can justify a local exclusion.
type watchReport struct {
	Domain     string            `cbor:"1,keyasint"`
	Version    uint64            `cbor:"2,keyasint"`
	Activation [32]byte          `cbor:"3,keyasint"`
	Member     uint32            `cbor:"4,keyasint"`
	Provider   [32]byte          `cbor:"5,keyasint"`
	Evidence   *routing.Conflict `cbor:"6,keyasint"`
}

type probeWindow struct {
	next, retryAfter time.Time
}
