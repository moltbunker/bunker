package build

import (
	"bytes"

	"bunker.local/node/internal/policy"
)

// PaperPins come from local configuration and an authenticated author session.
// Generation and Previous refer to the proposed head and its trusted predecessor.
type PaperPins struct {
	Owner, Audience policy.Key
	Author          Author
	Generation      uint64
	Previous        policy.Digest
}

const (
	MaxPaperRequest  = 512
	MaxPaperApproval = 4096
	MaxPaperPacket   = 8192
)

type paperRequest struct {
	_                                struct{} `cbor:",toarray"`
	Domain                           string
	Version                          uint64
	Network                          string
	Owner, Audience, Author, Builder policy.Key
	Plan, Revision, Resource         policy.Digest
	Input                            uint32
	Generation                       uint64
	Previous, Operation              policy.Digest
	Start, End                       int64
}

type paperApproval struct {
	_           struct{} `cbor:",toarray"`
	Domain      string
	Version     uint64
	Review      policy.Digest
	Head, Grant []byte
}

type paperPacket struct {
	_                 struct{} `cbor:",toarray"`
	Domain            string
	Version           uint64
	Request, Approval []byte
	Signatures        [2][]byte
}

// PaperReview has no authority. All fields are reconstructed from the local
// frozen snapshot and pins, apart from the proposed validity interval.
type PaperReview struct {
	preview Preview
	pins    PaperPins
	request paperRequest
	raw     []byte
	digest  policy.Digest
	anchor  policy.Anchor
	head    policy.Head
	grant   policy.Grant
	rebuild policy.Digest
	checked int64
}

func (r PaperReview) Request() []byte                 { return bytes.Clone(r.raw) }
func (r PaperReview) Digest() policy.Digest           { return r.digest }
func (r PaperReview) Head() policy.Digest             { return r.anchor.Head }
func (r PaperReview) Operation() policy.Digest        { return r.request.Operation }
func (r PaperReview) RebuildOperation() policy.Digest { return r.rebuild }
func (r PaperReview) Window() (int64, int64)          { return r.request.Start, r.request.End }

// VerifiedPaper holds the exact inputs checked by the controller. Signatures
// alone cannot install a head, reserve capacity or start a VM.
type VerifiedPaper struct {
	snapshot          Snapshot
	author            Author
	anchor            policy.Anchor
	head              policy.Head
	verifiedAt        int64
	signedHead        []byte
	proposal, rebuild Proposal
}

func (v VerifiedPaper) SignedHead() []byte { return bytes.Clone(v.signedHead) }
func (VerifiedPaper) String() string       { return "[verified public build]" }
func (v VerifiedPaper) GoString() string   { return v.String() }
