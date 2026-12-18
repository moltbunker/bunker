package workflow

import (
	"bytes"
	"context"
	"crypto/sha256"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/storage"
)

// VerifyDelivery is the recipient-side check. Its enrollment must be supplied
// independently of the caller and must be current at the recipient. The
// recipient must durably deduplicate the operation before applying an effect.
// This check never opens a journal or receives its encryption key.
func VerifyDelivery(ctx context.Context, current Enrollment, name string, packet []byte, clock policy.Clock) (Call, error) {
	if len(packet) == 0 || len(packet) > 40960 || clock == nil {
		return Call{}, ErrDenied
	}
	s, err := authorize(ctx, "", current, clock)
	if err != nil {
		return Call{}, ErrDenied
	}
	d, err := records.DecodeUnsigned[Dispatch](packet)
	if err != nil || d.Domain != "bunker/workflow-dispatch" || d.Version != 1 || len(d.Request) > 32768 {
		return Call{}, ErrDenied
	}
	q, err := records.OpenTyped[Call](d.Request, s.subject[:])
	if err != nil || q.Binding != name || q.Operation == (policy.Digest{}) {
		return Call{}, ErrDenied
	}
	op, err := s.inspect(ctx, q.Operation, d.Request)
	if err != nil {
		return Call{}, ErrDenied
	}
	expected, err := s.dispatchPacket(op, storage.WorkflowEntry{Request: d.Request, Approval: d.Approval})
	if err != nil || !bytes.Equal(expected, packet) {
		return Call{}, ErrDenied
	}
	r := op.request
	r.Phase = policy.Dispatch
	if s.policy.CheckRecords(ctx, r, [][]byte{op.binding.grant}) != nil {
		return Call{}, ErrDenied
	}
	return q, nil
}

// ReviewEmail authenticates the exact request and checks the owner's
// independently supplied policy before producing bytes for review. Only the
// separate owner signer may approve after reviewing the returned call.
func ReviewEmail(ctx context.Context, current Enrollment, request []byte, clock policy.Clock) (Call, []byte, error) {
	if len(request) == 0 || len(request) > 32768 || clock == nil {
		return Call{}, nil, ErrDenied
	}
	s, err := authorize(ctx, "", current, clock)
	if err != nil {
		return Call{}, nil, ErrDenied
	}
	q, err := records.OpenTyped[Call](request, s.subject[:])
	if err != nil || q.Binding != Email {
		return Call{}, nil, ErrDenied
	}
	if _, err = s.inspect(ctx, q.Operation, request); err != nil {
		return Call{}, nil, ErrDenied
	}
	raw, err := records.Canonical(Approval{"bunker/workflow-approval", 1, sha256.Sum256(request)})
	return q, raw, err
}
