//go:build darwin || linux

package peer

import (
	"errors"

	"bunker.local/node/internal/manifest"
)

const (
	MaxProposalBytes   = 4096
	MaxReceiptBytes    = 1024
	requestLeaseDomain = "bunker/lease-request"
	receiptDomain      = "bunker/lease-acceptance"
	ReleaseRule        = "provider-release-no-charge"
)

var ErrLease = errors.New("invalid or unauthorized lease")

// LeaseSlot is preapproved independently at both peers before discovery.
// This fixture reserves a public stateless service and its retained bytes.
// Activation and author authority are never inferred from a peer signature.
type LeaseSlot struct {
	Network               string          `cbor:"1,keyasint"`
	Provider              [32]byte        `cbor:"2,keyasint"`
	Requester             [32]byte        `cbor:"3,keyasint"`
	Agent                 [32]byte        `cbor:"4,keyasint"`
	Release               [32]byte        `cbor:"5,keyasint"`
	Deployment            string          `cbor:"6,keyasint"`
	Job                   string          `cbor:"7,keyasint"`
	ID                    string          `cbor:"8,keyasint"`
	Slot                  uint32          `cbor:"9,keyasint"`
	Generation            uint64          `cbor:"10,keyasint"`
	StartsMS              int64           `cbor:"11,keyasint"`
	EndsMS                int64           `cbor:"12,keyasint"`
	Limits                manifest.Limits `cbor:"13,keyasint"`
	WorkerMemoryBytes     uint64          `cbor:"14,keyasint"`
	StorageBytes          uint64          `cbor:"15,keyasint"`
	TrafficBytesPerSecond uint64          `cbor:"16,keyasint"`
	Privacy               string          `cbor:"17,keyasint"`
	MaxSpendMicrounits    uint64          `cbor:"18,keyasint"`
	Cancellation          string          `cbor:"19,keyasint"`
}

type LeaseRequest struct {
	Domain    string    `cbor:"1,keyasint"`
	Major     uint64    `cbor:"2,keyasint"`
	Slot      LeaseSlot `cbor:"3,keyasint"`
	OfferHash [32]byte  `cbor:"4,keyasint"`
	Offer     []byte    `cbor:"5,keyasint"`
	Nonce     [32]byte  `cbor:"6,keyasint"`
}

type LeaseReceipt struct {
	Domain       string   `cbor:"1,keyasint"`
	Major        uint64   `cbor:"2,keyasint"`
	Network      string   `cbor:"3,keyasint"`
	Provider     [32]byte `cbor:"4,keyasint"`
	Requester    [32]byte `cbor:"5,keyasint"`
	ID           string   `cbor:"6,keyasint"`
	ProposalHash [32]byte `cbor:"7,keyasint"`
	AcceptedMS   int64    `cbor:"8,keyasint"`
}
