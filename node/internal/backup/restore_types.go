//go:build darwin || linux

package backup

import (
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/recovery"
)

// RemoteRevision is the owner's reviewed record for one checkpoint.
// Contacts are in placement order B, C. Neither contact supplies the pins.
type RemoteRevision struct {
	Pin       recovery.Pin
	Approval  []byte
	Agreement recovery.Agreement
	Contacts  [2]p2p.Contact
}
