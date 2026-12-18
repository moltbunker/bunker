//go:build darwin || linux

package p2p

import (
	"context"

	"bunker.local/node/internal/identity/peer"
)

// DirectoryService serves only public records after checking caller policy,
// current activation, lease and budget. A listing never enrolls a peer.
type DirectoryService interface {
	MatchesDirectory(network string, id *peer.Identity) bool
	LookupPaper(ctx context.Context, requester []byte, key PaperKey) (PaperListing, error)
}

// PaperKey is an exact independently supplied pin. There is no wildcard,
// latest-generation selector, route name or arbitrary lookup string.
type PaperKey struct {
	Agent, Release, Activation [32]byte
	Generation                 uint64
}

// PaperListing carries untrusted COSE envelopes and three address hints,
// plus the future slot-one provider in a version 2 schedule.
// The caller authenticates the owner, signed scope, time and each endpoint.
type PaperListing struct {
	Release, Activation []byte
	Contacts            []Contact
}
