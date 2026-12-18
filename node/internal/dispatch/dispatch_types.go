// Package dispatch forwards one signed public storage-extension operation.
// The recipient must independently enforce authority, freshness and single use.
// No URLs, private values or ambient credentials are part of the protocol.
package dispatch

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/storage"
)

const (
	Binding     = "extend-storage"
	maxAttempts = 3
)

var (
	ErrDenied    = errors.New("invalid storage extension authorization")
	ErrUncertain = errors.New("no verifiable acceptance")
	ErrReconcile = storage.ErrReconcile
)

type Extension struct {
	Provider           policy.Key `cbor:"1,keyasint"`
	LeaseID            string     `cbor:"2,keyasint"`
	Seconds            uint32     `cbor:"3,keyasint"`
	MaxSpendMicrounits uint64     `cbor:"4,keyasint"`
	Recipient          policy.Key `cbor:"5,keyasint"`
}

type Voucher struct {
	Domain       string        `cbor:"1,keyasint"`
	Version      uint64        `cbor:"2,keyasint"`
	Network      string        `cbor:"3,keyasint"`
	Owner        policy.Key    `cbor:"4,keyasint"`
	Generation   uint64        `cbor:"5,keyasint"`
	Head         policy.Digest `cbor:"6,keyasint"`
	Operation    policy.Digest `cbor:"7,keyasint"`
	Request      Extension     `cbor:"8,keyasint"`
	NotBeforeMS  int64         `cbor:"9,keyasint"`
	ExpiresMS    int64         `cbor:"10,keyasint"`
	Deduplicates bool          `cbor:"11,keyasint"`
	Writer       policy.Key    `cbor:"12,keyasint"`
}

type Acceptance struct {
	Domain      string        `cbor:"1,keyasint"`
	Version     uint64        `cbor:"2,keyasint"`
	Network     string        `cbor:"3,keyasint"`
	Operation   policy.Digest `cbor:"4,keyasint"`
	VoucherHash policy.Digest `cbor:"5,keyasint"`
	Recipient   policy.Key    `cbor:"6,keyasint"`
	AcceptedMS  int64         `cbor:"7,keyasint"`
}

// Rule comes from the current local authority, independently from the voucher.
// The recipient needs its own rule. Key possession alone is insufficient.
type Rule struct {
	Anchor           policy.Anchor
	Operation        policy.Digest
	Request          Extension
	StartsMS, EndsMS int64
	Deduplicates     bool
}

// A destination is attached by a trusted local adapter. Never dial an address
// in a forwarded message. Delivery errors are always treated as ambiguous.
// The adapter must honor the context at every transport boundary, cap
// responses at 1024 bytes and return promptly when canceled.
type Destination interface {
	Deliver(context.Context, []byte) ([]byte, error)
}

type Dispatcher struct {
	State     *storage.Store
	Current   func(context.Context, policy.Digest) (Rule, error)
	Now       func() time.Time
	Recipient Destination
}

func (r Rule) template() Voucher {
	return Voucher{
		Domain: "bunker/storage-extension", Version: 1, Network: r.Anchor.Network, Owner: r.Anchor.Owner,
		Generation: r.Anchor.Generation, Head: r.Anchor.Head, Operation: r.Operation, Request: r.Request,
		NotBeforeMS: r.StartsMS, ExpiresMS: r.EndsMS, Deduplicates: r.Deduplicates, Writer: r.Anchor.Audience,
	}
}

// Payload is the exact body a separate trusted signer must independently
// confirm. It neither signs nor authorizes the operation.
func (r Rule) Payload() ([]byte, error) {
	if !r.valid() {
		return nil, ErrDenied
	}
	return records.Canonical(r.template())
}

func (r Rule) verify(raw []byte) (Voucher, error) {
	if !r.valid() || len(raw) > 2048 {
		return Voucher{}, ErrDenied
	}
	v, err := records.OpenTyped[Voucher](raw, r.Anchor.Owner[:])
	if err != nil || v != r.template() {
		return Voucher{}, ErrDenied
	}
	return v, nil
}

func (r Rule) Authorize(raw []byte, nowMS int64) (Voucher, error) {
	if nowMS < r.StartsMS || nowMS >= r.EndsMS {
		return Voucher{}, ErrDenied
	}
	return r.verify(raw)
}

// The recipient signs this only after consuming the operation in durable
// storage. An acknowledgement attests to that assertion, not actual retention.
func (v Voucher) ReceiptPayload(raw []byte, acceptedMS int64) ([]byte, error) {
	if acceptedMS < v.NotBeforeMS || acceptedMS >= v.ExpiresMS {
		return nil, ErrDenied
	}
	return records.Canonical(Acceptance{"bunker/storage-acceptance", 1, v.Network, v.Operation, sha256.Sum256(raw), v.Request.Recipient, acceptedMS})
}

func (r Rule) VerifyReceipt(raw, evidence []byte, nowMS int64) (Acceptance, error) {
	v, err := r.verify(raw)
	if err != nil || len(evidence) > 1024 {
		return Acceptance{}, ErrDenied
	}
	a, err := records.OpenTyped[Acceptance](evidence, r.Request.Recipient[:])
	if err != nil || a.AcceptedMS > nowMS {
		return Acceptance{}, ErrDenied
	}
	payload, err := v.ReceiptPayload(raw, a.AcceptedMS)
	if err != nil || records.Verify(evidence, r.Request.Recipient[:], payload) != nil {
		return Acceptance{}, ErrDenied
	}
	return a, nil
}
