// Package storageauth verifies storage-only writers under a previously
// trusted owner pin. The certificate is public. The access keys are private
// to the owner's command and must never be copied into a provider request.
package storageauth

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"

	"bunker.local/node/internal/records"
)

const (
	domain     = "bunker/storage-writer"
	frameMagic = "BSA1"
	keyEnd     = len(frameMagic) + 3*32
	MaxReply   = 512
)

var ErrAccess = errors.New("owner storage authorization was not verified")

// Access belongs to one command. Clear it on return, including error paths.
type Access struct {
	Owner, Agent      [32]byte
	Seed, Data, Local [32]byte `json:"-" cbor:"-"`
	Certificate       []byte
}

func (a *Access) String() string   { return "private storage access" }
func (a *Access) GoString() string { return a.String() }

func (a *Access) Clear() {
	if a != nil {
		*a = Access{}
	}
}

// Field numbers match the Rust authority's canonical storage certificate.
type certificate struct {
	Domain  string   `cbor:"1,keyasint"`
	Version uint64   `cbor:"2,keyasint"`
	Network string   `cbor:"3,keyasint"`
	Owner   [32]byte `cbor:"4,keyasint"`
	Agent   [32]byte `cbor:"5,keyasint"`
	Writer  [32]byte `cbor:"6,keyasint"`
	Keys    [32]byte `cbor:"7,keyasint"`
}

func verify(raw []byte, owner, agent [32]byte) (certificate, error) {
	if len(raw) == 0 || len(raw) > MaxReply-keyEnd || agent == [32]byte{} {
		return certificate{}, ErrAccess
	}
	c, err := records.OpenTyped[certificate](raw, owner[:])
	if err != nil || c.Domain != domain || c.Version != 1 || c.Network != "wasm" ||
		c.Owner != owner || c.Agent != agent || c.Writer == owner || !records.ValidIssuer(c.Writer[:]) ||
		c.Keys == [32]byte{} {
		return certificate{}, ErrAccess
	}
	return c, nil
}

// Verify returns the public key for storage signatures in the given scope.
// It does not authorize an operation or supersede the current writer fence.
func Verify(raw []byte, owner, agent [32]byte) ([32]byte, error) {
	c, err := verify(raw, owner, agent)
	return c.Writer, err
}

func (a *Access) Validate() error {
	if a == nil || a.Seed == [32]byte{} || a.Data == [32]byte{} || a.Local == [32]byte{} ||
		a.Seed == a.Data || a.Seed == a.Local || a.Data == a.Local {
		return ErrAccess
	}
	c, err := verify(a.Certificate, a.Owner, a.Agent)
	if err != nil {
		return err
	}
	key := ed25519.NewKeyFromSeed(a.Seed[:])
	defer clear(key)
	h := sha256.New()
	h.Write([]byte("bunker/storage/keys/v1\x00"))
	h.Write(a.Data[:])
	h.Write(a.Local[:])
	if !bytes.Equal(key[ed25519.SeedSize:], c.Writer[:]) || !bytes.Equal(h.Sum(nil), c.Keys[:]) {
		return ErrAccess
	}
	return nil
}

// Consume verifies one binary reply from the pinned signer and clears the
// caller's buffer even on failure. The first 100 bytes are never serialized.
func Consume(raw []byte, owner, agent [32]byte) (*Access, error) {
	defer clear(raw)
	if len(raw) <= keyEnd || len(raw) > MaxReply || !bytes.HasPrefix(raw, []byte(frameMagic)) {
		return nil, ErrAccess
	}
	a := &Access{Owner: owner, Agent: agent, Certificate: bytes.Clone(raw[keyEnd:])}
	copy(a.Seed[:], raw[4:36])
	copy(a.Data[:], raw[36:68])
	copy(a.Local[:], raw[68:keyEnd])
	if err := a.Validate(); err != nil {
		a.Clear()
		return nil, err
	}
	return a, nil
}
