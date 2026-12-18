package storage

import (
	"errors"

	"bunker.local/node/internal/policy"
)

var (
	ErrBuildQuota    = errors.New("build attempts exhausted for revision")
	ErrBuildConflict = errors.New("incompatible build reservation")
)

// BuildReservation is supplied by the trusted build adapter. It verifies
// the author's signature over the operation ID and derives the revision
// and attempt limit from the immutable inputs committed by Resource.
type BuildReservation struct {
	ID, Revision, Resource, Destination policy.Digest
	Limit                               uint32
	// Paired proposals can only consume their assigned position. Zero keeps
	// the original next-available semantics for unpaired operations.
	ExpectedOrdinal uint32
}

// A replay recovers the original receipt. It never authorizes a second launch.
type BuildReceipt struct {
	Ordinal uint32
	Replay  bool
}
