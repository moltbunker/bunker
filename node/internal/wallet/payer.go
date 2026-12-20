package wallet

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"

	"bunker.local/node/internal/records"
	v1 "bunker.local/node/internal/rpc/controlv1"
)

var ErrPayer = errors.New("current independent SIM payer approval required")

const DecisionDomain = "bunker/sim-pay"

// PaymentDecision is the complete public record reviewed by a disposable
// payer. Ed25519 signs these canonical CBOR bytes, never a caller's payload.
type PaymentDecision struct {
	Domain       string `cbor:"1,keyasint"`
	Version      uint64 `cbor:"2,keyasint"`
	Profile      string `cbor:"3,keyasint"`
	Network      string `cbor:"4,keyasint"`
	Asset        string `cbor:"5,keyasint"`
	Account      string `cbor:"6,keyasint"`
	Payer        []byte `cbor:"7,keyasint"`
	Operation    string `cbor:"8,keyasint"`
	Order        string `cbor:"9,keyasint"`
	TermsSHA256  []byte `cbor:"10,keyasint"`
	Hours        uint32 `cbor:"11,keyasint"`
	TotalUnits   uint64 `cbor:"12,keyasint"`
	MaxUnits     uint64 `cbor:"13,keyasint"`
	Expires      uint64 `cbor:"14,keyasint"`
	Nonce        uint64 `cbor:"15,keyasint"`
	Generation   uint64 `cbor:"16,keyasint"`
	Challenge    []byte `cbor:"17,keyasint"`
	OfferIssuer  []byte `cbor:"18,keyasint"`
	Slots        uint32 `cbor:"19,keyasint"`
	Cancellation string `cbor:"20,keyasint"`
	Renew        bool   `cbor:"21,keyasint"`
}

// Only the public decision fingerprint and its context enter the journal.
// No signature or signed envelope is stored or returned.
type approval struct {
	Generation     uint64
	Challenge      []byte
	DecisionSHA256 []byte
}

func ValidPayer(payer, issuer []byte) bool {
	return records.ValidIssuer(payer) && !bytes.Equal(payer, issuer)
}

func (s *Simulation) restorePayer(key []byte) error {
	if len(key) == 0 {
		return nil
	}
	if s.generation == 0 || !ValidPayer(key, s.issuer) {
		return ErrJournal
	}
	s.payer = bytes.Clone(key)
	rand.Read(s.boot[:])
	return nil
}

func decision(r *v1.WalletSnapshot, generation uint64, challenge []byte) ([]byte, error) {
	p := r.Payment
	if generation == 0 || len(challenge) != sha256.Size || bytes.Equal(challenge, make([]byte, sha256.Size)) ||
		p == nil || p.State != "reserved" || !ValidPayer(r.Payer, r.OfferIssuer) {
		return nil, ErrPayer
	}
	// A fixed-price unsigned quote authorizes exactly the quoted total.
	limit := p.MaxUnits
	if limit == 0 {
		limit = p.TotalUnits
	}
	return records.Canonical(PaymentDecision{
		Domain: DecisionDomain, Version: 1, Profile: r.Profile, Network: r.Network, Asset: r.Asset, Account: r.Account,
		Payer: r.Payer, Operation: p.OperationId, Order: p.Order, TermsSHA256: p.TermsSha256, Hours: p.Hours,
		TotalUnits: p.TotalUnits, MaxUnits: limit, Expires: p.QuoteExpiresUnix, Nonce: p.Nonce,
		Generation: generation, Challenge: challenge, OfferIssuer: r.OfferIssuer, Slots: 3, Cancellation: UnservedHours,
	})
}

// Validate the decision as part of the authenticated snapshot. A pinned
// reservation without its exact decision must never be treated as unsigned.
func CheckDecisionSnapshot(r *v1.WalletSnapshot) bool {
	raw := r.Payment.GetDecision()
	if len(r.Payer) == 0 {
		return len(raw) == 0
	}
	if !ValidPayer(r.Payer, r.OfferIssuer) {
		return false
	}
	if r.Payment.GetState() != "reserved" {
		return len(raw) == 0
	}
	if len(raw) == 0 || len(raw) > 768 {
		return false
	}
	d, err := records.DecodeUnsigned[PaymentDecision](raw)
	if err != nil {
		return false
	}
	expected, err := decision(r, r.Generation, d.Challenge)
	return err == nil && bytes.Equal(raw, expected)
}

func (s *Simulation) challenge(p *v1.SimulatedPayment) []byte {
	// Stable for one reservation in one boot. A new boot invalidates every
	// outstanding decision, including after a restored database snapshot.
	sum := sha256.New()
	sum.Write(s.boot[:])
	sum.Write(p.TermsSha256)
	return sum.Sum(nil)
}

func (s *Simulation) approve(e *event, signature []byte) error {
	if e.Action != Submit || len(s.payer) == 0 {
		if len(signature) != 0 {
			return ErrPayer
		}
		return nil
	}
	op := s.operations[e.ID]
	if op == nil || op.caller != e.Caller || op.payment.State != "reserved" || e.At >= op.payment.QuoteExpiresUnix ||
		!bytes.Equal(e.Digest[:], op.payment.TermsSha256) || len(signature) != ed25519.SignatureSize {
		return ErrPayer
	}
	challenge := s.challenge(op.payment)
	raw, err := decision(s.snapshot(e.At, e.ID), s.generation, challenge)
	if err != nil || !ed25519.Verify(s.payer, raw, signature) {
		return ErrPayer
	}
	hash := sha256.Sum256(raw)
	e.Approval = &approval{Generation: s.generation, Challenge: challenge, DecisionSHA256: hash[:]}
	return nil
}

// Recheck the public terms of an already committed approval, never accept
// a journal entry as authorization to initiate a new transfer.
func (s *Simulation) validApproval(e event) bool {
	if e.Action != Submit || len(s.payer) == 0 {
		return e.Approval == nil
	}
	a := e.Approval
	if a == nil || a.Generation > s.generation {
		return false
	}
	raw, err := decision(s.snapshot(e.At, e.ID), a.Generation, a.Challenge)
	hash := sha256.Sum256(raw)
	return err == nil && bytes.Equal(a.DecisionSHA256, hash[:])
}
