//go:build darwin || linux

package leases

import (
	"sync"
	"sync/atomic"

	"bunker.local/node/internal/artifacts"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/runtime"
)

// Transfer binds one previously verified public release to one preapproved
// slot on this provider. The object can be staged before activation only.
type Transfer struct {
	manager   *Manager
	slot      Slot
	release   release.Verified
	store     *artifacts.Store
	validator *runtime.PaperValidator
	checked   atomic.Bool
	standby   sync.Mutex
	source    atomic.Pointer[Source]
}

// Source is a hybrid requester's bounded public handoff to exact providers.
// It never accepts a path or a caller-declared identity from the network.
type Source struct {
	local      *Transfer
	caller     string
	recipients map[[32]byte]Slot
}
