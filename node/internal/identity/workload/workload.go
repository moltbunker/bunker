// Package workload holds ephemeral keys only in the trusted control plane.
// A valid signature authenticates a key binding or result claim. It does not
// prove execution, authorize a release, establish freshness or replace the
// caller's independent identity pins and replay checks.
package workload

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"log/slog"
	"sync"

	"bunker.local/node/internal/records"
)

var (
	ErrScope    = errors.New("invalid workload scope")
	ErrLocked   = errors.New("workload key unavailable")
	ErrConflict = errors.New("job already signed a different claim")
)

// Agent signs its immutable public binding and scoped build and workflow requests.
// Copies share lock state. No private key, ECDH or general signing is exposed.
type Agent struct{ state *agentState }

type agentState struct {
	mu         sync.Mutex
	record     agentRecord
	signing    ed25519.PrivateKey
	encryption *ecdh.PrivateKey
}

func (Agent) String() string         { return "[agent key redacted]" }
func (a Agent) GoString() string     { return a.String() }
func (a Agent) LogValue() slog.Value { return slog.StringValue(a.String()) }

// NewAgent generates two independent ephemeral keypairs for this identity.
func NewAgent(network string, id AgentID) (*Agent, error) {
	if !records.ValidNetwork(network) || id == (AgentID{}) {
		return nil, ErrScope
	}
	pub, signing, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, ErrLocked
	}
	encryption, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		clear(signing)
		return nil, ErrLocked
	}
	return &Agent{state: &agentState{
		record: agentRecord{
			Domain: agentDomain, Major: major, Network: network, Issuer: [ed25519.PublicKeySize]byte(pub),
			Agent: id, Recipient: RecipientKey(encryption.PublicKey().Bytes()),
		},
		signing: signing, encryption: encryption,
	}}, nil
}

// Public and Recipient return copies of the immutable public material. They
// remain available after Close so outstanding claims can still be checked.
func (a *Agent) Public() ed25519.PublicKey {
	if a == nil || a.state == nil {
		return nil
	}
	return bytes.Clone(a.state.record.Issuer[:])
}

func (a *Agent) Recipient() RecipientKey {
	if a == nil || a.state == nil {
		return RecipientKey{}
	}
	return a.state.record.Recipient
}

// SignRecord signs the fixed public binding created by NewAgent.
func (a *Agent) SignRecord() ([]byte, error) {
	if a == nil || a.state == nil {
		return nil, ErrLocked
	}
	s := a.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.signing == nil || s.encryption == nil {
		return nil, ErrLocked
	}
	payload, err := records.Canonical(s.record)
	if err != nil {
		return nil, err
	}
	return records.Seal(s.signing, payload)
}

// Close permanently locks all copies of this handle. Clearing owned signing
// bytes and dropping the opaque ECDH key cannot guarantee erasure of copies
// made by the cryptographic implementation, runtime or operating system.
func (a *Agent) Close() error {
	if a == nil || a.state == nil {
		return nil
	}
	s := a.state
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.signing)
	s.signing = nil
	s.encryption = nil
	return nil
}

// VerifyRecord compares against an independently pinned key and binding.
// Owner authorization and key rotation require separate records.
func VerifyRecord(raw []byte, issuer ed25519.PublicKey, network string, id AgentID, recipient RecipientKey) error {
	if !records.ValidIssuer(issuer) || !records.ValidNetwork(network) ||
		id == (AgentID{}) || recipient == (RecipientKey{}) {
		return ErrScope
	}
	expected, err := records.Canonical(agentRecord{
		Domain: agentDomain, Major: major, Network: network, Issuer: [ed25519.PublicKeySize]byte(issuer),
		Agent: id, Recipient: recipient,
	})
	if err != nil {
		return err
	}
	return records.Verify(raw, issuer, expected)
}

// Job signs one result claim under an independent key. No agent or owner
// signing credential is needed to create this handle.
type Job struct{ state *jobState }

type jobState struct {
	mu      sync.Mutex
	record  jobResult
	signing ed25519.PrivateKey
	signed  []byte
}

func (Job) String() string         { return "[job key redacted]" }
func (j Job) GoString() string     { return j.String() }
func (j Job) LogValue() slog.Value { return slog.StringValue(j.String()) }

// NewJob creates a fresh key even if all identifiers are reused. The caller
// must pin the specific key for the authorized job before accepting results.
func NewJob(network string, agent AgentID, job JobID) (*Job, error) {
	if !records.ValidNetwork(network) || agent == (AgentID{}) || job == (JobID{}) {
		return nil, ErrScope
	}
	pub, secret, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, ErrLocked
	}
	return &Job{state: &jobState{
		record: jobResult{
			Domain: jobDomain, Major: major, Network: network, Issuer: [ed25519.PublicKeySize]byte(pub),
			Agent: agent, Job: job,
		},
		signing: secret,
	}}, nil
}

func (j *Job) Public() ed25519.PublicKey {
	if j == nil || j.state == nil {
		return nil
	}
	return bytes.Clone(j.state.record.Issuer[:])
}

// SignResult binds digests of the approved invocation and exact result. The
// host must construct these from validated inputs, never accept guest-chosen
// signing requests. Identical retries are allowed for this key's lifetime.
func (j *Job) SignResult(input, result [sha256.Size]byte) ([]byte, error) {
	if j == nil || j.state == nil {
		return nil, ErrLocked
	}
	s := j.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.signing == nil && s.signed == nil {
		return nil, ErrLocked
	}
	if input == ([sha256.Size]byte{}) || result == ([sha256.Size]byte{}) {
		return nil, ErrScope
	}
	if s.signed != nil {
		if s.record.Input != input || s.record.Result != result {
			return nil, ErrConflict
		}
		return bytes.Clone(s.signed), nil
	}
	claim := s.record
	claim.Input, claim.Result = input, result
	payload, err := records.Canonical(claim)
	if err != nil {
		return nil, err
	}
	signed, err := records.Seal(s.signing, payload)
	if err != nil {
		return nil, err
	}
	// All further identical requests can reuse the public proof. Keep no
	// signing material for a second result after the first success.
	clear(s.signing)
	s.signing = nil
	s.record.Input, s.record.Result = input, result
	s.signed = signed
	return bytes.Clone(signed), nil
}

func (j *Job) Close() error {
	if j == nil || j.state == nil {
		return nil
	}
	s := j.state
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.signing)
	s.signing = nil
	s.signed = nil
	return nil
}

// VerifyResult matches the pinned job issuer and every expected claim field.
func VerifyResult(raw []byte, issuer ed25519.PublicKey, network string, agent AgentID, job JobID, input, result [sha256.Size]byte) error {
	if !records.ValidIssuer(issuer) || !records.ValidNetwork(network) ||
		agent == (AgentID{}) || job == (JobID{}) || input == ([sha256.Size]byte{}) || result == ([sha256.Size]byte{}) {
		return ErrScope
	}
	expected, err := records.Canonical(jobResult{
		Domain: jobDomain, Major: major, Network: network, Issuer: [ed25519.PublicKeySize]byte(issuer),
		Agent: agent, Job: job, Input: input, Result: result,
	})
	if err != nil {
		return err
	}
	return records.Verify(raw, issuer, expected)
}
