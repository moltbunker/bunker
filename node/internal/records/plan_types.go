package records

import (
	"crypto/ed25519"
	"crypto/sha256"
)

type planAuthorization struct {
	Domain  string                      `cbor:"1,keyasint"`
	Major   uint64                      `cbor:"2,keyasint"`
	Network string                      `cbor:"3,keyasint"`
	Issuer  [ed25519.PublicKeySize]byte `cbor:"4,keyasint"`
	Digest  [sha256.Size]byte           `cbor:"5,keyasint"`
	Expires int64                       `cbor:"6,keyasint"`
}

// RFC 9052 COSE_Sign1, untagged with an empty unprotected map.
type sign1 struct {
	_           struct{} `cbor:",toarray"`
	Protected   []byte
	Unprotected struct{}
	Payload     []byte
	Signature   []byte
}
