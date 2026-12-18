// Package recovery handles encrypted logical checkpoints on the trusted owner
// device. It has no route to a guest, a remote service or the owner vault.
package recovery

import (
	"bytes"
	"crypto/ecdh"
	"crypto/sha256"
	"math"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/records"
	"filippo.io/edwards25519"
	"filippo.io/edwards25519/field"
)

const AuthorityDomain = "bunker/recovery-authority"

// Authority is the exact reviewed input to the separate owner authority.
// Each recipient can independently read the entire checkpoint.
type Authority struct {
	Domain          string         `cbor:"1,keyasint"`
	Version         uint64         `cbor:"2,keyasint"`
	Network         string         `cbor:"3,keyasint"`
	Owner           policy.Key     `cbor:"4,keyasint"`
	Audience        policy.Key     `cbor:"5,keyasint"`
	Signer          policy.Key     `cbor:"6,keyasint"`
	Agent           policy.Digest  `cbor:"7,keyasint"`
	Stream          policy.Digest  `cbor:"8,keyasint"`
	Program         policy.Digest  `cbor:"9,keyasint"`
	Release         policy.Digest  `cbor:"10,keyasint"`
	Schema          policy.Digest  `cbor:"11,keyasint"`
	Head            policy.Digest  `cbor:"12,keyasint"`
	Generation      uint64         `cbor:"13,keyasint"`
	NotBefore       int64          `cbor:"14,keyasint"`
	Expires         int64          `cbor:"15,keyasint"`
	Recipients      [][32]byte     `cbor:"16,keyasint"`
	HistoricalEvent *policy.Digest `cbor:"17,keyasint,omitempty"`
}

func (a Authority) Payload() ([]byte, error) {
	if a.Domain != AuthorityDomain || a.Version != 1 || !records.ValidNetwork(a.Network) ||
		a.Generation == 0 || a.Generation > math.MaxInt64 || a.NotBefore <= 0 || a.Expires <= a.NotBefore ||
		a.Expires-a.NotBefore > 86400 || len(a.Recipients) < 1 || len(a.Recipients) > 4 {
		return nil, policy.ErrDenied
	}
	if a.HistoricalEvent != nil && (a.Generation < 2 || *a.HistoricalEvent == (policy.Digest{})) {
		return nil, policy.ErrDenied
	}
	for _, d := range []policy.Digest{a.Agent, a.Stream, a.Program, a.Release, a.Schema, a.Head} {
		if d == (policy.Digest{}) {
			return nil, policy.ErrDenied
		}
	}
	if a.Owner == a.Audience || a.Owner == a.Signer || a.Signer == a.Audience {
		return nil, policy.ErrDenied
	}
	excluded := map[[32]byte]bool{}
	for _, id := range []policy.Key{a.Owner, a.Audience, a.Signer} {
		if !records.ValidIssuer(id[:]) {
			return nil, policy.ErrDenied
		}
		point, err := new(edwards25519.Point).SetBytes(id[:])
		if err != nil {
			return nil, policy.ErrDenied
		}
		excluded[id] = true
		excluded[[32]byte(point.BytesMontgomery())] = true
	}
	// X25519 normally accepts noncanonical coordinates. Reject aliases
	// and low-order points before admitting a recipient to an approval.
	probe, err := ecdh.X25519().NewPrivateKey([]byte("bunker/recovery/public-key-probe"))
	if err != nil {
		return nil, policy.ErrDenied
	}
	for i, recipient := range a.Recipients {
		x, err := new(field.Element).SetBytes(recipient[:])
		if err != nil || !bytes.Equal(x.Bytes(), recipient[:]) || excluded[recipient] ||
			i > 0 && bytes.Compare(a.Recipients[i-1][:], recipient[:]) >= 0 {
			return nil, policy.ErrDenied
		}
		pk, err := ecdh.X25519().NewPublicKey(recipient[:])
		if err != nil {
			return nil, policy.ErrDenied
		}
		if _, err = probe.ECDH(pk); err != nil {
			return nil, policy.ErrDenied
		}
	}
	return records.Canonical(a)
}

// Verify checks the authority's signature against an independently pinned
// policy and reviewed payload. A historical signature alone has no live rights.
func Verify(anchor policy.Anchor, reviewed policy.Digest, envelope []byte) (Authority, error) {
	if len(envelope) > 1152 {
		return Authority{}, policy.ErrDenied
	}
	a, err := records.OpenTyped[Authority](envelope, anchor.Owner[:])
	if err != nil || a.Owner != anchor.Owner || a.Network != anchor.Network || a.Audience != anchor.Audience ||
		a.Generation != anchor.Generation || a.Head != anchor.Head {
		return Authority{}, policy.ErrDenied
	}
	raw, err := a.Payload()
	if err != nil || len(raw) > 1024 || sha256.Sum256(raw) != reviewed {
		return Authority{}, policy.ErrDenied
	}
	return a, nil
}
