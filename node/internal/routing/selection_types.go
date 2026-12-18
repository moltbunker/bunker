//go:build darwin || linux

package routing

import "bunker.local/node/internal/identity/peer"

// SelectionMember fixes the full slot and the independently computed
// ReadinessEndpoint commitment before a lease proposal or receipt exists.
type SelectionMember struct {
	Slot     peer.LeaseSlot `cbor:"1,keyasint"`
	Endpoint [32]byte       `cbor:"2,keyasint"`
}

type selection = selectionWire[[memberCount]SelectionMember]
type handoverSelection = selectionWire[[handoverCount]SelectionMember]

type selectionWire[T [memberCount]SelectionMember | [handoverCount]SelectionMember] struct {
	Domain     string   `cbor:"1,keyasint"`
	Version    uint64   `cbor:"2,keyasint"`
	Network    string   `cbor:"3,keyasint"`
	Owner      [32]byte `cbor:"4,keyasint"`
	Agent      [32]byte `cbor:"5,keyasint"`
	Generation uint64   `cbor:"6,keyasint"`
	Release    [32]byte `cbor:"7,keyasint"`
	Plan       [32]byte `cbor:"8,keyasint"`
	Deployment string   `cbor:"9,keyasint"`
	Members    T        `cbor:"10,keyasint"`
}
