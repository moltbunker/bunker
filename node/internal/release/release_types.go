// Package release verifies an independently pinned owner approval for one
// public component. An approval alone is neither build evidence nor a lease.
package release

import (
	"errors"

	"bunker.local/node/internal/manifest"
)

const (
	MaxEnvelope = 8192 + 128
	domain      = "bunker/public-release"
	witSHA      = "65c9fd960ee021839410dd1ee57d3eb95ac871484fcb3bac636e61e27f77fd67"
	corpusSHA   = "f9923512e57fc561b6c830cf74fdf3177b01416732f2532d6785f08e2108cc1e"

	// MaxHistory bounds the number of signed ancestors, excluding the live head.
	MaxHistory = 128
)

var ErrInvalid = errors.New("invalid or unapproved public release")

// Pin comes from trusted local policy, never from the envelope or its sender.
// Digest commits to the unsigned canonical record, including its predecessor.
type Pin struct {
	Network              string
	Owner, Agent, Digest [32]byte
	Generation           uint64
}

// Review carries previously checked references. The evidence digest is a
// commitment. Checking the underlying independent rebuild is a separate step.
type Review struct {
	Owner, Agent, Previous, Evidence [32]byte
	Issued, Expires                  int64
	Generation                       uint64
}

type body struct {
	Domain     string          `cbor:"1,keyasint"`
	Version    uint64          `cbor:"2,keyasint"`
	Network    string          `cbor:"3,keyasint"`
	Owner      [32]byte        `cbor:"4,keyasint"`
	Agent      [32]byte        `cbor:"5,keyasint"`
	Generation uint64          `cbor:"6,keyasint"`
	Previous   [32]byte        `cbor:"7,keyasint"`
	Plan       [32]byte        `cbor:"8,keyasint"`
	Evidence   [32]byte        `cbor:"9,keyasint"`
	Component  [32]byte        `cbor:"10,keyasint"`
	Size       uint32          `cbor:"11,keyasint"`
	Chunks     [][32]byte      `cbor:"12,keyasint"`
	World      [32]byte        `cbor:"13,keyasint"`
	Corpus     [32]byte        `cbor:"14,keyasint"`
	Name       string          `cbor:"15,keyasint"`
	Protocol   string          `cbor:"16,keyasint"`
	Routes     []string        `cbor:"17,keyasint"`
	Limits     manifest.Limits `cbor:"18,keyasint"`
	Issued     int64           `cbor:"19,keyasint"`
	Expires    int64           `cbor:"20,keyasint"`
}

// Verified can only be constructed by Verify. Recheck time and current local
// authority on every use. The zero value always fails closed.
type Verified struct {
	pin       Pin
	record    body
	placement manifest.Placement
	canStart  bool
}

// History proves ancestry for one independently verified reader head. It
// grants no activation, serving rights or authority over an expired release.
type History struct {
	head       Pin
	ancestors  []Pin
	components [][32]byte
}

// ChangeKind describes the relationship to the independently pinned release.
// It confers no serving or placement authority.
type ChangeKind string

const (
	Renewal  ChangeKind = "renewal"
	Update   ChangeKind = "update"
	Rollback ChangeKind = "rollback"
)
