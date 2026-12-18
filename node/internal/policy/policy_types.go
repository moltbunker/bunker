// Package policy checks an explicitly pinned authority head and signed,
// attenuating grants on every call. It performs no IO or effects.
package policy

import (
	"crypto/ed25519"
	"crypto/sha256"
	"time"

	"bunker.local/node/internal/records"
)

type Digest [sha256.Size]byte
type Key [ed25519.PublicKeySize]byte
type Phase uint8

const (
	Plan Phase = 1 << iota
	Admission
	Invocation
	Dispatch
)

type Operation uint8

const (
	Build Operation = iota + 1
	ProposeRelease
	StartService
	Query
	Transition
	Workflow
)

type DataClass uint8

const (
	Public DataClass = iota + 1
	Ciphertext
	OwnerPrivate
)

type Scope struct {
	Binding     string    `cbor:"1,keyasint"`
	Operation   Operation `cbor:"2,keyasint"`
	Class       DataClass `cbor:"3,keyasint"`
	Resource    Digest    `cbor:"4,keyasint"`
	Destination Digest    `cbor:"5,keyasint"`
}

// These are per-request ceilings. Zero is never a wildcard.
type Limits struct {
	InputBytes       uint32 `cbor:"1,keyasint"`
	ReplyBytes       uint32 `cbor:"2,keyasint"`
	WasmMemoryBytes  uint64 `cbor:"3,keyasint"`
	Fuel             uint64 `cbor:"4,keyasint"`
	WallMS           uint32 `cbor:"5,keyasint"`
	AmountMicrounits uint64 `cbor:"6,keyasint"`
}

type Binding struct {
	Scope    Scope  `cbor:"1,keyasint"`
	Phases   Phase  `cbor:"2,keyasint"`
	Maximum  Limits `cbor:"3,keyasint"`
	MaxDepth uint8  `cbor:"4,keyasint"`
}

type Head struct {
	Network    string    `cbor:"1,keyasint"`
	Audience   Key       `cbor:"2,keyasint"`
	Generation uint64    `cbor:"3,keyasint"`
	Previous   Digest    `cbor:"4,keyasint"`
	NotBefore  int64     `cbor:"5,keyasint"`
	Expires    int64     `cbor:"6,keyasint"`
	Bindings   []Binding `cbor:"7,keyasint"`
}

type Grant struct {
	Network    string  `cbor:"1,keyasint"`
	Audience   Key     `cbor:"2,keyasint"`
	Head       Digest  `cbor:"3,keyasint"`
	Generation uint64  `cbor:"4,keyasint"`
	ID         Digest  `cbor:"5,keyasint"`
	Parent     Digest  `cbor:"6,keyasint"`
	Issuer     Key     `cbor:"7,keyasint"`
	Subject    Key     `cbor:"8,keyasint"`
	NotBefore  int64   `cbor:"9,keyasint"`
	Expires    int64   `cbor:"10,keyasint"`
	Permission Binding `cbor:"11,keyasint"`
}

type SignedGrant struct {
	Grant     Grant
	Signature []byte
}

// Anchor is local trusted input. Never learn it from a submitted chain.
type Anchor struct {
	Network    string
	Owner      Key
	Audience   Key
	Generation uint64
	Head       Digest
}

// Request is constructed by the trusted caller from an authenticated session
// and actual resolved inputs, not by accepting a guest's identity claims.
type Request struct {
	Network    string
	Audience   Key
	Principal  Key
	Generation uint64
	Phase      Phase
	Scope      Scope
	Usage      Limits
	// Private inbox expiry in Unix seconds, checked again at commit.
	InboxExpires int64
	// Signed expiry of one agent operation on the local workflow executor.
	WorkflowExpires int64
}

type Clock interface{ Now() time.Time }

type record[T Head | Grant] struct {
	Domain string `cbor:"1,keyasint"`
	Major  uint64 `cbor:"2,keyasint"`
	Body   T      `cbor:"3,keyasint"`
}

func (h Head) Payload() ([]byte, error) {
	if len(h.Bindings) > MaxBindings || len(h.Network) > 64 {
		return nil, ErrDenied
	}
	for _, b := range h.Bindings {
		if len(b.Scope.Binding) > 63 {
			return nil, ErrDenied
		}
	}
	return records.Canonical(record[Head]{"bunker/policy-head", 1, h})
}
func (g Grant) Payload() ([]byte, error) {
	if len(g.Network) > 64 || len(g.Permission.Scope.Binding) > 63 {
		return nil, ErrDenied
	}
	return records.Canonical(record[Grant]{"bunker/capability-grant", 1, g})
}
