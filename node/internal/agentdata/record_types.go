//go:build darwin || linux

// Package agentdata reads the owner's signed record of one agent's data
// key. The private half is made by the owner's signer from the recovery
// kit. A node holds it only when the record names that node's box.
package agentdata

import "errors"

const (
	Domain     = "bunker/agent-data"
	MaxHolders = 4
	// MaxSigned bounds the signed record, MaxReply the signer's whole answer.
	MaxSigned = 512
	MaxReply  = 1024
	WrapBytes = 80
)

var ErrRecord = errors.New("invalid agent data key record")

// Record names the key that an agent's private data is sealed to in one
// epoch, and the node boxes that were given its private half. No holders
// means only the owner's devices can open the data. A record with a higher
// epoch, or the same epoch and a later time, replaces this one.
type Record struct {
	Domain  string     `cbor:"1,keyasint"`
	Version uint64     `cbor:"2,keyasint"`
	Network string     `cbor:"3,keyasint"`
	Owner   [32]byte   `cbor:"4,keyasint"`
	Agent   [32]byte   `cbor:"5,keyasint"`
	Epoch   uint64     `cbor:"6,keyasint"`
	Key     [32]byte   `cbor:"7,keyasint"`
	Holders [][32]byte `cbor:"8,keyasint"`
	Issued  int64      `cbor:"9,keyasint"`
}

type reply struct {
	_      struct{} `cbor:",toarray"`
	Signed []byte
	Wraps  [][]byte
}
