package recovery

import (
	"crypto/sha256"
	"errors"

	"bunker.local/node/internal/policy"
)

var ErrCheckpoint = errors.New("checkpoint integrity or continuity check failed")

const (
	MaxCiphertext = 3565158
	MaxProposal   = 4096
	MaxSignature  = 4352
)

// Pin is local input. Event comes from the independently retained original
// commit receipt. Previous is a hash of the preceding COSE envelope, or the
// explicit Genesis value. Authority is the hash of the reviewed owner request.
type Pin struct {
	Revision                   uint64
	Event, Previous, Authority policy.Digest
}

func Genesis(stream policy.Digest) policy.Digest {
	return sha256.Sum256(append([]byte("bunker/checkpoint/genesis/v1\x00"), stream[:]...))
}

type header struct {
	Domain   string        `cbor:"1,keyasint"`
	Version  uint64        `cbor:"2,keyasint"`
	Scope    policy.Digest `cbor:"3,keyasint"`
	Stream   policy.Digest `cbor:"4,keyasint"`
	Revision uint64        `cbor:"5,keyasint"`
	Previous policy.Digest `cbor:"6,keyasint"`
	Event    policy.Digest `cbor:"7,keyasint"`
	Release  policy.Digest `cbor:"8,keyasint"`
	Schema   policy.Digest `cbor:"9,keyasint"`
	Signer   policy.Key    `cbor:"10,keyasint"`
}

type manifest struct {
	Header header        `cbor:"1,keyasint"`
	Digest policy.Digest `cbor:"2,keyasint"`
	Size   uint64        `cbor:"3,keyasint"`
	Wraps  [][80]byte    `cbor:"4,keyasint"`
}

type Object struct {
	Signature, Ciphertext []byte
}
