package workload

import (
	"crypto/ed25519"
	"crypto/sha256"
)

// AgentID and JobID are independent, unpredictable identifiers assigned by
// the trusted control plane. They are not keys or proofs of authorization.
type AgentID [32]byte
type JobID [32]byte

// RecipientKey is the public X25519 recipient, never an Ed25519 key.
type RecipientKey [32]byte

const (
	agentDomain = "bunker/agent-key-binding"
	jobDomain   = "bunker/job-result"
	major       = 1
)

type agentRecord struct {
	Domain    string                      `cbor:"1,keyasint"`
	Major     uint64                      `cbor:"2,keyasint"`
	Network   string                      `cbor:"3,keyasint"`
	Issuer    [ed25519.PublicKeySize]byte `cbor:"4,keyasint"`
	Agent     AgentID                     `cbor:"5,keyasint"`
	Recipient RecipientKey                `cbor:"6,keyasint"`
}

type jobResult struct {
	Domain  string                      `cbor:"1,keyasint"`
	Major   uint64                      `cbor:"2,keyasint"`
	Network string                      `cbor:"3,keyasint"`
	Issuer  [ed25519.PublicKeySize]byte `cbor:"4,keyasint"`
	Agent   AgentID                     `cbor:"5,keyasint"`
	Job     JobID                       `cbor:"6,keyasint"`
	Input   [sha256.Size]byte           `cbor:"7,keyasint"`
	Result  [sha256.Size]byte           `cbor:"8,keyasint"`
}
