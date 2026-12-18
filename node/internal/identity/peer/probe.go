//go:build darwin || linux

package peer

import (
	"bytes"
	"crypto/rand"
	"time"

	"bunker.local/node/internal/records"
)

// ProbeBinding names both end peers and the exact single-use relay slot.
// Neither proof is a general capability, execution receipt or delegation.
type ProbeBinding struct {
	Network   string   `cbor:"1,keyasint"`
	Client    [32]byte `cbor:"2,keyasint"`
	Provider  [32]byte `cbor:"3,keyasint"`
	Relay     [32]byte `cbor:"4,keyasint"`
	Ticket    [32]byte `cbor:"5,keyasint"`
	ExpiresMS int64    `cbor:"6,keyasint"`
}

const (
	requestDomain = "bunker/relay-probe-request"
	answerDomain  = "bunker/relay-probe-answer"
	MaxProbeTTL   = 15 * time.Second
	MaxProofBytes = 512
)

type proof struct {
	Domain  string       `cbor:"1,keyasint"`
	Major   uint64       `cbor:"2,keyasint"`
	Binding ProbeBinding `cbor:"3,keyasint"`
	Nonce   [32]byte     `cbor:"4,keyasint"`
}

func (b ProbeBinding) valid() bool {
	now := time.Now().UnixMilli()
	return b.ExpiresMS > now && b.ExpiresMS <= now+MaxProbeTTL.Milliseconds() &&
		b.Ticket != [32]byte{} && records.ValidNetwork(b.Network) &&
		b.Client != b.Provider && b.Client != b.Relay && b.Provider != b.Relay &&
		records.ValidIssuer(b.Client[:]) && records.ValidIssuer(b.Provider[:]) && records.ValidIssuer(b.Relay[:])
}

func (id *Identity) signProof(p proof, expected [32]byte) ([]byte, error) {
	if !p.Binding.valid() || p.Nonce == [32]byte{} || !bytes.Equal(id.Public(), expected[:]) {
		return nil, ErrTransport
	}
	raw, err := records.Canonical(p)
	if err != nil {
		return nil, err
	}
	s := id.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.bound || s.private == nil {
		return nil, ErrTransport
	}
	return records.Seal(s.private, raw)
}

// Challenge creates a fresh nonce locally. The relay never supplies it.
func (id *Identity) Challenge(b ProbeBinding) ([]byte, [32]byte, error) {
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, nonce, err
	}
	raw, err := id.signProof(proof{requestDomain, 1, b, nonce}, b.Client)
	return raw, nonce, err
}

// VerifyChallenge checks the independently known slot and intended audience.
func VerifyChallenge(b ProbeBinding, raw []byte) ([32]byte, error) {
	if len(raw) > MaxProofBytes || !b.valid() {
		return [32]byte{}, ErrTransport
	}
	p, err := records.OpenTyped[proof](raw, b.Client[:])
	if err != nil || p.Domain != requestDomain || p.Major != 1 || p.Binding != b || p.Nonce == [32]byte{} {
		return [32]byte{}, ErrTransport
	}
	return p.Nonce, nil
}

// Answer requires the client signature as well as a matching local reservation.
func (id *Identity) Answer(b ProbeBinding, raw []byte) ([]byte, error) {
	nonce, err := VerifyChallenge(b, raw)
	if err != nil {
		return nil, err
	}
	return id.signProof(proof{answerDomain, 1, b, nonce}, b.Provider)
}

func VerifyAnswer(b ProbeBinding, nonce [32]byte, raw []byte) error {
	if len(raw) > MaxProofBytes || nonce == [32]byte{} || !b.valid() {
		return ErrTransport
	}
	expected, err := records.Canonical(proof{answerDomain, 1, b, nonce})
	if err != nil {
		return err
	}
	return records.Verify(raw, b.Provider[:], expected)
}
