package build

import (
	"bytes"
	"context"
	"crypto/sha256"
	"sync/atomic"

	"bunker.local/node/internal/build/vmimage"
	"bunker.local/node/internal/identity/workload"
	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/storage"
)

// Ticket is an in-process permission for a single VM launch. Copies share
// consumption state. Neither a receipt nor the submitted signature is a ticket.
type Ticket struct {
	state *admission
}

type admission struct {
	used       atomic.Bool
	attempt    attempt
	snapshot   Snapshot
	evaluator  *policy.Evaluator
	db         *storage.Store
	invocation policy.Request
	grant      policy.SignedGrant
}

func (p Preview) Intent(a policy.Anchor, id policy.Digest, grant policy.SignedGrant) workload.BuildIntent {
	if len(grant.Signature) == 0 || len(grant.Signature) > 4096 {
		return workload.BuildIntent{}
	}
	return workload.BuildIntent{
		Grant: sha256.Sum256(grant.Signature),
		ID:    id, Resource: p.Binding.Scope.Resource, Destination: p.Binding.Scope.Destination,
		Head: a.Head, Generation: a.Generation, Owner: a.Owner, Audience: a.Audience,
	}
}

// admitAt checks possession separately from authority. The deployment plan
// and even a valid proposal confer no owner build grant on their own.
func (s Snapshot) admitAt(ctx context.Context, db *storage.Store, e *policy.Evaluator, author Author, proposal Proposal, ordinal uint32) (storage.BuildReceipt, *Ticket, error) {
	var zero storage.BuildReceipt
	if err := ctx.Err(); err != nil {
		return zero, nil, err
	}
	p := s.preview
	if db == nil || e == nil || p.Limit == 0 || len(proposal.Grant.Signature) > 4096 ||
		proposal.Grant.Grant.Permission != p.Binding || len(proposal.Signature) > 1024 {
		return zero, nil, policy.ErrDenied
	}
	a := e.Anchor()
	if a.Network != p.Network || p.Environment.Builder == a.Owner || p.Environment.Builder == author.Key || p.Environment.Builder == a.Audience {
		return zero, nil, policy.ErrDenied
	}
	g := proposal.Grant
	g.Signature = bytes.Clone(g.Signature)
	intent := p.Intent(a, proposal.ID, g)
	signature := bytes.Clone(proposal.Signature)
	if workload.VerifyBuild(signature, a.Network, author.ID, author.Key, intent) != nil {
		return zero, nil, policy.ErrDenied
	}
	chain := []policy.SignedGrant{g}
	r := policy.Request{Network: a.Network, Audience: a.Audience, Principal: author.Key, Generation: a.Generation,
		Phase: policy.Plan, Scope: p.Binding.Scope, Usage: p.Binding.Maximum}
	if err := e.Check(ctx, r, chain); err != nil {
		return zero, nil, err
	}

	r.Phase = policy.Admission
	if err := checkLedger(ctx, db, a.Audience); err != nil {
		return zero, nil, err
	}
	receipt, err := db.ReserveBuild(ctx, e, r, chain, storage.BuildReservation{
		ExpectedOrdinal: ordinal, ID: proposal.ID, Revision: p.Revision, Limit: p.Limit, Resource: r.Scope.Resource, Destination: r.Scope.Destination,
	})
	if err != nil || receipt.Replay {
		return receipt, nil, err
	}
	r.Phase = policy.Invocation
	return receipt, &Ticket{&admission{
		attempt:  attempt{Intent: intent, ProposalHash: sha256.Sum256(signature), Ordinal: receipt.Ordinal},
		snapshot: s, evaluator: e, db: db, invocation: r, grant: g,
	}}, nil
}

func checkLedger(ctx context.Context, db *storage.Store, audience policy.Key) error {
	pin, err := db.PeerPin(ctx)
	if err != nil {
		return err
	}
	if !bytes.Equal(pin, audience[:]) {
		return policy.ErrDenied
	}
	return nil
}

// Failures burn the attempt, including cancellation, changed tooling,
// expiry and revoked authority. Keep all keys and grants on the controller.
func (t Ticket) consume(ctx context.Context, current *policy.Evaluator, actual Environment) (*admission, error) {
	s := t.state
	if s == nil || !s.used.CompareAndSwap(false, true) {
		return nil, ErrConsumed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.snapshot.preview.Environment != actual {
		return nil, ErrEnvironment
	}
	if current != s.evaluator {
		return nil, policy.ErrStale
	}
	if err := s.checkCurrent(ctx, current); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *admission) checkCurrent(ctx context.Context, current *policy.Evaluator) error {
	if err := s.db.CheckBuildAuthority(ctx, current); err != nil {
		return err
	}
	return current.Check(ctx, s.invocation, []policy.SignedGrant{s.grant})
}

func (s *admission) handoff(ctx context.Context, current *policy.Evaluator) (launchInput, error) {
	// Copy and verify again at handoff. No change to either editable file
	// between admission and serialization can inherit the prior approval.
	checked, pins, size, err := freezeSource(ctx, s.snapshot.files)
	if err != nil {
		return launchInput{}, err
	}
	revision, err := paperRevision(pins)
	if err != nil || revision != s.snapshot.preview.Revision || size != s.snapshot.preview.Binding.Maximum.InputBytes {
		return launchInput{}, ErrInput
	}
	files := make(map[string][]byte, len(checked))
	for _, file := range checked {
		files[file.Path] = file.Data
	}
	crates := make(map[string][]byte, len(s.snapshot.archives))
	for _, a := range s.snapshot.archives {
		crates[a.Name] = a.Data
	}
	payload, err := vmimage.Payload(ctx, files, crates)
	if err != nil {
		return launchInput{}, err
	}
	// Authorization can expire or be revoked while preparing the image.
	if err := s.checkCurrent(ctx, current); err != nil {
		return launchInput{}, err
	}
	return launchInput{attempt: s.attempt, preview: s.snapshot.preview, payload: payload}, nil
}
