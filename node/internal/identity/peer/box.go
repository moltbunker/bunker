//go:build darwin || linux

package peer

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/sha256"

	"bunker.local/node/internal/records"
	"filippo.io/edwards25519"
	"filippo.io/edwards25519/field"
)

const boxDomain = "bunker/node-box"

// MaxBoxBytes bounds one signed box record.
const MaxBoxBytes = 256

type boxRecord struct {
	Domain  string   `cbor:"1,keyasint"`
	Major   uint64   `cbor:"2,keyasint"`
	Network string   `cbor:"3,keyasint"`
	Node    [32]byte `cbor:"4,keyasint"`
	Box     [32]byte `cbor:"5,keyasint"`
}

// The box is this node's encryption key. It comes from the identity seed
// under its own label, so it is neither the signing key nor that key
// converted, and a profile needs no second secret file.
func (s *keyState) box() (*ecdh.PrivateKey, error) {
	if s.private == nil {
		return nil, ErrTransport
	}
	seed := s.private.Seed()
	defer clear(seed)
	secret, err := hkdf.Key(sha256.New, seed, nil, "bunker/node-box/v1", 32)
	if err != nil {
		return nil, ErrTransport
	}
	defer clear(secret)
	return ecdh.X25519().NewPrivateKey(secret)
}

// SignBox states which encryption key belongs to this node. An owner seals
// an agent's data key to it only after checking this record against a node
// key they already trust.
func (id *Identity) SignBox(network string) ([]byte, error) {
	if id == nil || id.state == nil || !records.ValidNetwork(network) {
		return nil, ErrTransport
	}
	s := id.state
	s.mu.Lock()
	defer s.mu.Unlock()
	box, err := s.box()
	if err != nil {
		return nil, err
	}
	raw, err := records.Canonical(boxRecord{boxDomain, 1, network, [32]byte(s.private.Public().(ed25519.PublicKey)), [32]byte(box.PublicKey().Bytes())})
	if err != nil {
		return nil, err
	}
	return records.Seal(s.private, raw)
}

// VerifyBox returns the encryption key that the node with this pinned key
// signed for itself. The record never chooses its own signer.
func VerifyBox(raw []byte, network string, node ed25519.PublicKey) ([32]byte, error) {
	var zero [32]byte
	if len(raw) == 0 || len(raw) > MaxBoxBytes || !records.ValidNetwork(network) {
		return zero, records.ErrEncoding
	}
	r, err := records.OpenTyped[boxRecord](raw, node)
	if err != nil {
		return zero, err
	}
	if r.Domain != boxDomain || r.Major != 1 || r.Network != network || !bytes.Equal(r.Node[:], node) {
		return zero, records.ErrAuthorization
	}
	if !ValidBox(r.Box, node) {
		return zero, records.ErrAuthorization
	}
	return r.Box, nil
}

// ValidBox reports whether a key may have a secret sealed to it. X25519
// takes more than one spelling of a point and takes points of low order, so
// both are refused here, and so is any of the given signing keys, as
// written or converted to an encryption key.
func ValidBox(box [32]byte, signers ...ed25519.PublicKey) bool {
	x, err := new(field.Element).SetBytes(box[:])
	if err != nil || !bytes.Equal(x.Bytes(), box[:]) {
		return false
	}
	for _, signer := range signers {
		point, err := new(edwards25519.Point).SetBytes(signer)
		if err != nil || bytes.Equal(box[:], signer) || bytes.Equal(box[:], point.BytesMontgomery()) {
			return false
		}
	}
	pk, err := ecdh.X25519().NewPublicKey(box[:])
	if err != nil {
		return false
	}
	probe, err := ecdh.X25519().NewPrivateKey([]byte("bunker/node-box/public-key-probe"))
	if err != nil {
		return false
	}
	// The exchange fails when the result is all zero, which is what every
	// point of low order gives.
	_, err = probe.ECDH(pk)
	return err == nil
}

// OpenBoxed opens one 32-byte key that was sealed to this node's box under
// the given info. The node's own keys never leave the identity.
func (id *Identity) OpenBoxed(info, wrap []byte) ([]byte, error) {
	if id == nil || id.state == nil || len(wrap) != 80 {
		return nil, ErrTransport
	}
	s := id.state
	s.mu.Lock()
	defer s.mu.Unlock()
	box, err := s.box()
	if err != nil {
		return nil, err
	}
	sk, err := hpke.NewDHKEMPrivateKey(box)
	if err != nil {
		return nil, ErrTransport
	}
	key, err := hpke.Open(sk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info, wrap)
	if err != nil || len(key) != 32 {
		clear(key)
		return nil, ErrTransport
	}
	return key, nil
}
