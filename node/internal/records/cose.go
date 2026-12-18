package records

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"regexp"

	"filippo.io/edwards25519"
)

var (
	ErrAuthorization = errors.New("invalid record authorization")
	ErrExpired       = errors.New("record authorization expired")
	networkID        = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	// Deterministic CBOR {1: -19}, RFC 9864 Ed25519.
	protected = []byte{0xa1, 0x01, 0x32}
)

func ValidNetwork(network string) bool { return networkID.MatchString(network) }

// ValidIssuer rejects malformed and noncanonical compressed points and the
// small-order subgroup. A well-formed public key still needs a trust anchor.
func ValidIssuer(pub ed25519.PublicKey) bool {
	if len(pub) != ed25519.PublicKeySize {
		return false
	}
	p, err := new(edwards25519.Point).SetBytes(pub)
	if err != nil || !bytes.Equal(p.Bytes(), pub) {
		return false
	}
	return new(edwards25519.Point).MultByCofactor(p).Equal(edwards25519.NewIdentityPoint()) == 0
}
func issuerOf(signer crypto.Signer) (ed25519.PublicKey, error) {
	if signer == nil {
		return nil, ErrAuthorization
	}
	if k, ok := signer.(ed25519.PrivateKey); ok && len(k) != ed25519.PrivateKeySize {
		return nil, ErrAuthorization
	}
	pub, ok := signer.Public().(ed25519.PublicKey)
	if !ok || !ValidIssuer(pub) {
		return nil, ErrAuthorization
	}
	return bytes.Clone(pub), nil
}
func signatureInput(payload []byte) ([]byte, error) {
	return Canonical([]any{"Signature1", protected, []byte{}, payload})
}
func canonicalMap(payload []byte) bool {
	var decoded any
	if !exact(payload, &decoded) || !allowed(decoded) {
		return false
	}
	data, ok := decoded.(map[any]any)
	return ok && len(data) > 0
}

// Seal is an internal COSE primitive. Only operation-specific code that owns
// its key may construct the payload. Never bind this function to a remote API.
func Seal(signer crypto.Signer, canonicalPayload []byte) ([]byte, error) {
	key, err := issuerOf(signer)
	if err != nil {
		return nil, err
	}
	if !canonicalMap(canonicalPayload) {
		return nil, ErrEncoding
	}
	input, err := signatureInput(canonicalPayload)
	if err != nil {
		return nil, err
	}
	sig, err := signer.Sign(rand.Reader, input, crypto.Hash(0))
	if err != nil {
		return nil, fmt.Errorf("sign control record: %w", err)
	}
	if !ed25519.Verify(key, input, sig) {
		return nil, ErrAuthorization
	}
	return Canonical(sign1{Protected: protected, Payload: canonicalPayload, Signature: sig})
}

func openSigned(raw []byte, issuer ed25519.PublicKey) ([]byte, error) {
	if !ValidIssuer(issuer) {
		return nil, ErrAuthorization
	}
	var envelope sign1
	if !exact(raw, &envelope) || !bytes.Equal(envelope.Protected, protected) || len(envelope.Signature) != ed25519.SignatureSize || !canonicalMap(envelope.Payload) {
		return nil, ErrEncoding
	}
	input, err := signatureInput(envelope.Payload)
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(issuer, input, envelope.Signature) {
		return nil, ErrAuthorization
	}
	return envelope.Payload, nil
}

// Verify requires the expected canonical payload from independently trusted
// fields. The expected bytes must never be copied from an unverified envelope.
func Verify(raw []byte, issuer ed25519.PublicKey, expectedPayload []byte) error {
	payload, err := openSigned(raw, issuer)
	if err != nil {
		return err
	}
	if !bytes.Equal(payload, expectedPayload) {
		return ErrAuthorization
	}
	return nil
}

// OpenTyped verifies an envelope against an independent public pin, then
// decodes into a fresh closed schema. Callers must still validate the domain,
// version, live authority and all operation-specific scope restrictions.
func OpenTyped[T any](raw []byte, issuer ed25519.PublicKey) (T, error) {
	var zero, result T
	payload, err := openSigned(raw, issuer)
	if err != nil {
		return zero, err
	}
	if !exact(payload, &result) {
		return zero, ErrEncoding
	}
	return result, nil
}
