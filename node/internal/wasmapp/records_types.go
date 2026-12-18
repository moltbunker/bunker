//go:build darwin || linux

// Package wasmapp defines the signed, public, stateless WASM deployment
// profile. An owner release authorizes review. Serving requires activation
// and a separate local decision by the named provider.
package wasmapp

import "errors"

const (
	MaxReleaseBytes    = 8192
	MaxActivationBytes = 1024
	MaxEvidenceBytes   = 12288

	// The first profile, used by versions 1 and 2.
	firstSize   = 2 << 20
	firstMemory = 64 << 20
	firstReply  = 64 << 10
	// Version 3 names its memory and may reply with more.
	MaxMemory  = 4 << 30
	MaxReply   = 256 << 10
	memoryPage = 64 << 10
)

var ErrRecord = errors.New("invalid or expired WASM deployment record")

// Spare names the only alternate peer allowed for one signed slot. Slots
// are numbered from one, in the same order as the primary providers.
type Spare struct {
	_        struct{} `cbor:",toarray"`
	Slot     uint64
	Key      [32]byte
	Endpoint string
}

// Release commits to the complete artifact, its build receipt, the canary
// for Routes[0] and three ordered provider slots. Versions 2 and 3 name
// cold spares. Empty placements retain the exact v1 encoding. Version 3
// also names the guest memory and allows a program of up to 64 MiB. Chunks
// holds one hash for each piece of artifacts.PieceSize bytes.
type Release struct {
	Domain     string      `cbor:"1,keyasint"`
	Version    uint64      `cbor:"2,keyasint"`
	Network    string      `cbor:"3,keyasint"`
	Owner      [32]byte    `cbor:"4,keyasint"`
	Agent      [32]byte    `cbor:"5,keyasint"`
	Generation uint64      `cbor:"6,keyasint"`
	Previous   [32]byte    `cbor:"7,keyasint"`
	Component  [32]byte    `cbor:"8,keyasint"`
	Size       uint32      `cbor:"9,keyasint"`
	Chunks     [][32]byte  `cbor:"10,keyasint"`
	Receipt    [32]byte    `cbor:"11,keyasint"`
	Routes     []string    `cbor:"12,keyasint"`
	Probe      []byte      `cbor:"13,keyasint"`
	Expected   [32]byte    `cbor:"14,keyasint"`
	Providers  [3][32]byte `cbor:"15,keyasint"`
	Endpoints  [3]string   `cbor:"16,keyasint"`
	Issued     int64       `cbor:"17,keyasint"`
	Expires    int64       `cbor:"18,keyasint"`
	Spares     []Spare     `cbor:"19,keyasint,omitempty"`
	Memory     uint64      `cbor:"20,keyasint,omitempty"`
}

type activationRecord struct {
	Domain     string   `cbor:"1,keyasint"`
	Version    uint64   `cbor:"2,keyasint"`
	Network    string   `cbor:"3,keyasint"`
	Owner      [32]byte `cbor:"4,keyasint"`
	Agent      [32]byte `cbor:"5,keyasint"`
	Generation uint64   `cbor:"6,keyasint"`
	Release    [32]byte `cbor:"7,keyasint"`
	Issued     int64    `cbor:"8,keyasint"`
	Expires    int64    `cbor:"9,keyasint"`
}

type launchEvidence struct {
	_       struct{} `cbor:",toarray"`
	Release []byte
	Ready   [3][]byte
}
