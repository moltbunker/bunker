package build

import (
	"bytes"
	"context"
	"crypto/sha256"
	"math"
	"time"

	"bunker.local/node/internal/identity/workload"
	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/storage"
)

// NewPaperReview constructs the only owner request accepted by this profile.
// The grant ID commits to the authenticated agent ID as well as the entire
// request with a zeroed ID. It is the first idempotency key.
func (s Snapshot) NewPaperReview(pins PaperPins, start, end int64, now time.Time) (*PaperReview, error) {
	p := s.preview
	if p.Network != "research" || p.Limit != 2 || pins.Author.ID == (workload.AgentID{}) ||
		pins.Generation == 0 || pins.Generation > math.MaxInt64 || (pins.Generation == 1) != (pins.Previous == (policy.Digest{})) {
		return nil, policy.ErrDenied
	}
	if start <= 0 || start > now.Unix() || end <= now.Unix() || end-start > 3600 {
		return nil, policy.ErrStale
	}
	keys := []policy.Key{pins.Owner, pins.Audience, pins.Author.Key, p.Environment.Builder}
	for i, key := range keys {
		if !records.ValidIssuer(key[:]) {
			return nil, policy.ErrDenied
		}
		for _, other := range keys[:i] {
			if other == key {
				return nil, policy.ErrDenied
			}
		}
	}
	req := paperRequest{Domain: "bunker/paper-build-review", Version: 1, Network: p.Network,
		Owner: pins.Owner, Audience: pins.Audience, Author: pins.Author.Key, Builder: p.Environment.Builder,
		Plan: p.Plan, Revision: p.Revision, Resource: p.Binding.Scope.Resource, Input: p.Binding.Maximum.InputBytes,
		Generation: pins.Generation, Previous: pins.Previous, Start: start, End: end}
	op, err := digest([]any{"bunker/paper-build-operation", uint64(1), pins.Author.ID, req})
	if err != nil || op == (policy.Digest{}) {
		return nil, policy.ErrDenied
	}
	rebuild, err := digest([]any{"bunker/paper-build-rebuild", uint64(1), op})
	if err != nil || rebuild == (policy.Digest{}) || rebuild == op {
		return nil, policy.ErrDenied
	}
	req.Operation = op
	raw, err := records.Canonical(req)
	if err != nil || len(raw) > MaxPaperRequest {
		return nil, policy.ErrDenied
	}
	head := policy.Head{Network: p.Network, Audience: pins.Audience, Generation: pins.Generation,
		Previous: pins.Previous, NotBefore: start, Expires: end, Bindings: []policy.Binding{p.Binding}}
	payload, err := head.Payload()
	if err != nil {
		return nil, policy.ErrDenied
	}
	a := policy.Anchor{Network: p.Network, Owner: pins.Owner, Audience: pins.Audience, Generation: pins.Generation, Head: sha256.Sum256(payload)}
	g := policy.Grant{Network: p.Network, Audience: a.Audience, Head: a.Head, Generation: a.Generation, ID: op,
		Issuer: a.Owner, Subject: pins.Author.Key, NotBefore: start, Expires: end, Permission: p.Binding}
	return &PaperReview{preview: p, pins: pins, request: req, raw: raw, digest: sha256.Sum256(raw), anchor: a, head: head, grant: g, rebuild: rebuild, checked: now.Unix()}, nil
}

func (s Snapshot) ReviewPaper(pins PaperPins, raw []byte, now time.Time) (*PaperReview, error) {
	if len(raw) > MaxPaperRequest {
		return nil, policy.ErrDenied
	}
	req, err := records.DecodeUnsigned[paperRequest](raw)
	if err != nil {
		return nil, policy.ErrDenied
	}
	review, err := s.NewPaperReview(pins, req.Start, req.End, now)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(raw, review.raw) {
		return nil, policy.ErrDenied
	}
	return review, nil
}

// openApproval verifies both signatures against the expected payloads.
// The outer correlation hash carries no authority on its own.
func (r PaperReview) openApproval(ctx context.Context, raw []byte, clock policy.Clock) ([]byte, policy.SignedGrant, error) {
	var zero policy.SignedGrant
	if len(raw) > MaxPaperApproval || r.digest == (policy.Digest{}) {
		return nil, zero, policy.ErrDenied
	}
	a, err := records.DecodeUnsigned[paperApproval](raw)
	if err != nil || a.Domain != "bunker/paper-build-approval" || a.Version != 1 || a.Review != r.digest {
		return nil, zero, policy.ErrDenied
	}
	e, err := policy.New(r.anchor, r.head, a.Head, clock)
	if err != nil {
		return nil, zero, err
	}
	g := policy.SignedGrant{Grant: r.grant, Signature: a.Grant}
	request := policy.Request{Network: r.anchor.Network, Audience: r.anchor.Audience, Principal: r.pins.Author.Key, Generation: r.anchor.Generation,
		Scope: r.preview.Binding.Scope, Usage: r.preview.Binding.Maximum}
	for _, phase := range []policy.Phase{policy.Plan, policy.Admission, policy.Invocation} {
		request.Phase = phase
		if err := e.Check(ctx, request, []policy.SignedGrant{g}); err != nil {
			return nil, zero, err
		}
	}
	return a.Head, g, nil
}

// One private clock per verification. A rollback must invalidate the result
// even if both readings fell inside the original grant window.
type reviewClock struct {
	source policy.Clock
	last   int64
}

func (c *reviewClock) Now() time.Time {
	t := c.source.Now()
	if t.Unix() < c.last {
		return time.Time{}
	}
	c.last = t.Unix()
	return t
}

func (r PaperReview) checkSignatures(g policy.SignedGrant, pair [2][]byte) error {
	for i, id := range [2]policy.Digest{r.Operation(), r.RebuildOperation()} {
		intent := r.preview.Intent(r.anchor, id, g)
		if workload.VerifyBuild(pair[i], r.anchor.Network, r.pins.Author.ID, r.pins.Author.Key, intent) != nil {
			return policy.ErrDenied
		}
	}
	return nil
}

// Propose signs only after checking owner approval for these exact inputs.
func (r PaperReview) Propose(ctx context.Context, agent *workload.Agent, approval []byte, clock policy.Clock) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(approval) > MaxPaperApproval || clock == nil {
		return nil, policy.ErrDenied
	}
	approval = bytes.Clone(approval)
	checked := &reviewClock{clock, r.checked}
	_, g, err := r.openApproval(ctx, approval, checked)
	if err != nil {
		return nil, err
	}
	var pair [2][]byte
	for i, id := range [2]policy.Digest{r.Operation(), r.RebuildOperation()} {
		pair[i], err = agent.ProposeBuild(r.preview.Intent(r.anchor, id, g))
		if err != nil {
			return nil, policy.ErrDenied
		}
	}
	if err := r.checkSignatures(g, pair); err != nil {
		return nil, err
	}
	packet, err := records.Canonical(paperPacket{Domain: "bunker/paper-build-proposal", Version: 1, Request: r.raw, Approval: approval, Signatures: pair})
	if err != nil || len(packet) > MaxPaperPacket {
		return nil, policy.ErrDenied
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if now := checked.Now().Unix(); now < r.request.Start || now >= r.request.End {
		return nil, policy.ErrStale
	}
	return packet, nil
}

// VerifyPaper is offline and non-consuming. The review digest and head come
// from the independent owner review and locally accepted policy checkpoint.
func (s Snapshot) VerifyPaper(ctx context.Context, pins PaperPins, review, head policy.Digest, packet []byte, clock policy.Clock) (*VerifiedPaper, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(packet) > MaxPaperPacket || clock == nil {
		return nil, policy.ErrDenied
	}
	v, err := records.DecodeUnsigned[paperPacket](packet)
	if err != nil || v.Domain != "bunker/paper-build-proposal" || v.Version != 1 {
		return nil, policy.ErrDenied
	}
	r, err := s.ReviewPaper(pins, v.Request, clock.Now())
	if err != nil {
		return nil, err
	}
	if r.digest != review || r.anchor.Head != head {
		return nil, policy.ErrDenied
	}
	checked := &reviewClock{clock, r.checked}
	signed, g, err := r.openApproval(ctx, v.Approval, checked)
	if err != nil {
		return nil, err
	}
	if err := r.checkSignatures(g, v.Signatures); err != nil {
		return nil, err
	}
	if now := checked.Now().Unix(); now < r.request.Start || now >= r.request.End {
		return nil, policy.ErrStale
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return &VerifiedPaper{snapshot: s, author: pins.Author, anchor: r.anchor, head: r.head, verifiedAt: checked.last, signedHead: signed,
		proposal: Proposal{ID: r.Operation(), Signature: v.Signatures[0], Grant: g},
		rebuild:  Proposal{ID: r.RebuildOperation(), Signature: v.Signatures[1], Grant: g}}, nil
}

// Admit uses the enrolled controller's current evaluator. Refreshing a
// preview can never update that evaluator or resurrect an old authority.
func (v VerifiedPaper) Admit(ctx context.Context, db *storage.Store, e *policy.Evaluator) (storage.BuildReceipt, *Ticket, error) {
	if e == nil || v.anchor != e.Anchor() {
		return storage.BuildReceipt{}, nil, policy.ErrStale
	}
	return v.snapshot.admitAt(ctx, db, e, v.author, v.proposal, 1)
}

// AdmitRebuild requires the candidate ticket from this pair and controller.
// Each ticket still has its own one-use state and launch-time checks.
func (v VerifiedPaper) AdmitRebuild(ctx context.Context, db *storage.Store, e *policy.Evaluator, candidate *Ticket) (storage.BuildReceipt, *Ticket, error) {
	if candidate == nil || candidate.state == nil || e == nil || v.anchor != e.Anchor() {
		return storage.BuildReceipt{}, nil, policy.ErrDenied
	}
	a := candidate.state
	if a.db != db || a.evaluator != e || a.snapshot.preview != v.snapshot.preview ||
		a.attempt.Ordinal != 1 || a.attempt.ProposalHash != sha256.Sum256(v.proposal.Signature) ||
		a.attempt.Intent != v.snapshot.preview.Intent(v.anchor, v.proposal.ID, v.proposal.Grant) {
		return storage.BuildReceipt{}, nil, policy.ErrDenied
	}
	return v.snapshot.admitAt(ctx, db, e, v.author, v.rebuild, 2)
}
