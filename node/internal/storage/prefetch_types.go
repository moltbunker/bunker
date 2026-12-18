package storage

import "os"

// PrefetchPin identifies one provider's previously accepted reservation.
// Inspection requires an empty receipt. Release requires its exact digest.
type PrefetchPin struct {
	Provider, Requester, Receipt [32]byte
	Deployment, Lease            string
	Slot                         uint32
}

// PrefetchStatus is a local observation of a staged reservation. It
// discloses only the digest of the signed receipt, never the receipt itself.
type PrefetchStatus struct {
	Receipt  [32]byte
	Released bool
	StartsMS int64
}

// A non-nil record always requires a valid owner decision, including for
// inspection or replay. It cannot fall back to voluntary withdrawal.
type retirementRecord struct{ envelope []byte }

type prefetchProfile struct {
	path    string
	before  os.FileInfo
	binding enrollment
}
