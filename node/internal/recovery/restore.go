package recovery

import (
	"crypto/ecdh"
	"crypto/sha256"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/records"
)

// OpenLink verifies one encrypted revision against a separately trusted
// signature digest. The caller checks continuity and current authorization,
// and clears the returned logical plaintext after use.
func OpenLink(anchor policy.Anchor, link Link, expected policy.Digest, recipient *ecdh.PrivateKey) (Authority, []byte, []byte, error) {
	obj := link.Object
	if recipient == nil || recipient.Curve() != ecdh.X25519() || expected == (policy.Digest{}) ||
		len(obj.Ciphertext) < 41 || len(obj.Ciphertext) > MaxCiphertext ||
		len(obj.Signature) > MaxSignature || sha256.Sum256(obj.Signature) != expected {
		return Authority{}, nil, nil, ErrCheckpoint
	}
	a, err := Verify(anchor, link.Pin.Authority, link.Approval)
	if err != nil {
		return Authority{}, nil, nil, ErrCheckpoint
	}
	m, err := records.OpenTyped[manifest](obj.Signature, a.Signer[:])
	// match reconstructs the header and checks any historical-event pin.
	if err != nil || a.match(link.Pin, m, obj.Ciphertext) != nil {
		return Authority{}, nil, nil, ErrCheckpoint
	}
	proposal, err := records.Canonical(m)
	if err != nil || len(proposal) > MaxProposal {
		return Authority{}, nil, nil, ErrCheckpoint
	}
	plain, err := a.unwrap(m, obj.Ciphertext, recipient)
	if err != nil {
		return Authority{}, nil, nil, ErrCheckpoint
	}
	return a, proposal, plain, nil
}
