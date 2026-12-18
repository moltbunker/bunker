//go:build darwin || linux

package storage

import (
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/routing"
)

// An intact local commitment. Its approval, release and deadlines still
// need checking for the specific operation inside the same transaction.
type lockedPlacement struct {
	pin      release.Pin
	digest   [32]byte
	members  []routing.SelectionMember
	approval []byte
}
