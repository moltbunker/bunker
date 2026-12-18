package policy

import (
	"context"

	"bunker.local/node/internal/records"
)

// Load requires an independently retained policy head, never just the issuer
// named by a peer. Authority changes use Advance and the previous head.
func Load(a Anchor, signedHead []byte, clock Clock) (*Evaluator, error) {
	h, err := decodeHead(a, signedHead)
	if err != nil {
		return nil, err
	}
	return New(a, h, signedHead, clock)
}

func decodeHead(a Anchor, signedHead []byte) (Head, error) {
	h, err := records.OpenTyped[record[Head]](signedHead, a.Owner[:])
	if err != nil || h.Domain != "bunker/policy-head" || h.Major != 1 {
		return Head{}, ErrDenied
	}
	return h.Body, nil
}

// ValidateWorkflowEnrollment checks a pinned grant's structure, signature
// and containment within the current policy. Each binding can have a distinct
// interval. Actual requests must always pass CheckRecords at the current time.
func (e *Evaluator) ValidateWorkflowEnrollment(ctx context.Context, subject Key, scope Scope, envelope []byte) error {
	if e == nil || scope.Operation != Workflow || len(envelope) == 0 || len(envelope) > 4096 {
		return ErrDenied
	}
	v, _, err := e.viewAt(ctx, nil)
	if err != nil {
		return err
	}
	a := v.anchor
	signed, err := records.OpenTyped[record[Grant]](envelope, a.Owner[:])
	if err != nil || signed.Domain != "bunker/capability-grant" || signed.Major != 1 {
		return ErrDenied
	}
	r := Request{Network: a.Network, Audience: a.Audience, Principal: subject, Generation: a.Generation,
		Phase: Plan, Scope: scope, WorkflowExpires: signed.Body.Expires}
	chain := []SignedGrant{{Grant: signed.Body, Signature: envelope}}
	if err := v.checkChainAt(ctx, r, chain, signed.Body.NotBefore); err != nil {
		return err
	}
	_, _, err = e.viewAt(ctx, v)
	return err
}

// CheckRecords takes a root-to-leaf chain of untrusted envelope bytes. Verify
// before extracting the next issuer. Check revalidates the complete chain
// against the current snapshot before allowing the caller to proceed.
func (e *Evaluator) CheckRecords(ctx context.Context, r Request, envelopes [][]byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(envelopes) == 0 || len(envelopes) > MaxDelegations+1 {
		return ErrDenied
	}
	issuer := e.Anchor().Owner
	grants := make([]SignedGrant, 0, len(envelopes))
	for _, raw := range envelopes {
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(raw) > 4096 {
			return ErrDenied
		}
		signed, err := records.OpenTyped[record[Grant]](raw, issuer[:])
		if err != nil || signed.Domain != "bunker/capability-grant" || signed.Major != 1 {
			return ErrDenied
		}
		grants = append(grants, SignedGrant{Grant: signed.Body, Signature: raw})
		issuer = signed.Body.Subject
	}
	return e.Check(ctx, r, grants)
}
