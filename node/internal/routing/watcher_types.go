//go:build darwin || linux

package routing

// LeaseClaim carries both signed envelopes, including the original offer
// inside the requester proposal. A receipt hash alone is insufficient.
type LeaseClaim struct {
	Proposal []byte `cbor:"1,keyasint"`
	Receipt  []byte `cbor:"2,keyasint"`
}

// Conflict is an untrusted allegation of two acceptances for one lease ID.
type Conflict [2]LeaseClaim
