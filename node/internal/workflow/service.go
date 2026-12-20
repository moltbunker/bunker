package workflow

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"time"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/storage"
)

type operation struct {
	call    Call
	binding *connector
	request policy.Request
}

func (s *Service) inspect(ctx context.Context, id policy.Digest, raw []byte) (operation, error) {
	op, err := s.authenticate(id, raw)
	if err != nil || s.policy.CheckRecords(ctx, op.request, [][]byte{op.binding.grant}) != nil {
		return operation{}, ErrDenied
	}
	return op, nil
}

// authenticate binds the call to its sender and pinned enrollment. Live
// use always requires a separate current-time policy check.
func (s *Service) authenticate(id policy.Digest, raw []byte) (operation, error) {
	if len(raw) == 0 || len(raw) > 32768 {
		return operation{}, ErrDenied
	}
	q, err := records.OpenTyped[Call](raw, s.subject[:])
	c := s.bindings[q.Binding]
	if err != nil || c == nil || !q.Valid() || q.Network != s.anchor.Network ||
		q.Owner != s.anchor.Owner || q.Audience != s.anchor.Audience || q.Head != s.anchor.Head || q.Operation != id ||
		q.Target != c.target || q.Destination != c.scope.Destination || q.Grant != sha256.Sum256(c.grant) {
		return operation{}, ErrDenied
	}
	req := policy.Request{Network: q.Network, Audience: q.Audience, Principal: s.subject, Generation: s.anchor.Generation,
		Phase: policy.Plan, Scope: c.scope, WorkflowExpires: q.Expires, Usage: policy.Limits{
			InputBytes: uint32(len(q.Input)), ReplyBytes: q.ReplyBytes, WallMS: q.WallMS, AmountMicrounits: q.AmountMicrounits}}
	return operation{q, c, req}, nil
}

func (s *Service) approved(req, approval []byte) bool {
	if len(approval) == 0 || len(approval) > 4096 {
		return false
	}
	a, err := records.OpenTyped[Approval](approval, s.anchor.Owner[:])
	return err == nil && a.Domain == "bunker/workflow-approval" && a.Version == 1 && a.Request == sha256.Sum256(req)
}

func (s *Service) dispatchPacket(op operation, entry storage.WorkflowEntry) ([]byte, error) {
	if op.call.Binding == Email {
		if !s.approved(entry.Request, entry.Approval) {
			return nil, ErrDenied
		}
	} else if entry.Approval != nil {
		return nil, ErrDenied
	}
	return records.Canonical(Dispatch{"bunker/workflow-dispatch", 1, entry.Request, entry.Approval})
}

func (op operation) completion(dispatch, raw []byte) ([]byte, error) {
	if len(raw) == 0 || len(raw) > 32768 {
		return nil, ErrDenied
	}
	r, err := records.OpenTyped[Completion](raw, op.binding.recipient[:])
	if err != nil || r.Domain != "bunker/workflow-completion" || r.Version != 1 ||
		r.Dispatch != sha256.Sum256(dispatch) || len(r.Reply) == 0 || len(r.Reply) > int(op.call.ReplyBytes) {
		return nil, ErrDenied
	}
	return bytes.Clone(r.Reply), nil
}

func mapError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, storage.ErrWorkflowConflict):
		return ErrConflict
	case errors.Is(err, storage.ErrWorkflowFull):
		return ErrLimit
	case errors.Is(err, policy.ErrDenied), errors.Is(err, policy.ErrStale), errors.Is(err, storage.ErrWorkflowMissing):
		return ErrDenied
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded
	default:
		return ErrUnavailable
	}
}

func (s *Service) change(ctx context.Context, op operation, phase policy.Phase, from string, next storage.WorkflowEntry) error {
	r := op.request
	r.Phase = phase
	return mapError(s.journal.Change(ctx, op.call.Operation, from, next, func(tx *sql.Tx) error {
		return s.policy.CommitWorkflow(ctx, r, op.binding.grant, tx)
	}))
}

// Do never treats a retry as permission to resend an ambiguous operation.
// The owner-only CLI is independently authenticated before entering Do.
func (s *Service) Do(ctx context.Context, action string, id [32]byte, packet []byte) (Status, error) {
	if s == nil || s.journal == nil || id == [32]byte{} || len(packet) > 32768 {
		return Status{}, ErrDenied
	}
	if err := ctx.Err(); err != nil {
		return Status{}, err
	}
	switch action {
	case "submit", "schedule", "approve", "reconcile":
		if len(packet) == 0 || (action == "approve" && len(packet) > 4096) {
			return Status{}, ErrDenied
		}
	case "dispatch", "status", "cancel":
		if len(packet) != 0 {
			return Status{}, ErrDenied
		}
	default:
		return Status{}, ErrDenied
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		return Status{}, ErrLimit
	}
	packet = bytes.Clone(packet)
	if action == "submit" || action == "schedule" {
		op, err := s.inspect(ctx, id, packet)
		if err != nil {
			return Status{}, err
		}
		if (action == "schedule") != (op.call.NotBefore != 0) {
			return Status{}, ErrDenied
		}
		initial := storage.WorkflowEntry{Phase: Queued, Request: packet}
		if op.call.Binding == Email {
			initial.Phase = Pending
		}
		if action == "schedule" {
			err = s.schedule(ctx, op, initial)
		} else {
			err = s.change(ctx, op, policy.Admission, "", initial)
		}
		if err != nil && !errors.Is(err, ErrConflict) {
			return Status{}, err
		}
	}
	entry, err := s.journal.Get(ctx, id)
	if err != nil {
		return Status{}, mapError(err)
	}
	if (action == "submit" || action == "schedule") && !bytes.Equal(entry.Request, packet) {
		return Status{}, ErrConflict
	}
	op, err := s.inspect(ctx, id, entry.Request)
	if err != nil {
		return Status{}, err
	}
	if entry.Phase == Cancelled {
		if op.call.NotBefore == 0 || action == "approve" || action == "reconcile" {
			return Status{}, ErrDenied
		}
		return Status{Binding: op.call.Binding, Phase: Cancelled}, nil
	}
	if action == "cancel" {
		if op.call.NotBefore == 0 || (entry.Phase != Pending && entry.Phase != Queued) {
			return Status{}, ErrConflict
		}
		from := entry.Phase
		entry.Phase = Cancelled
		if err := s.change(ctx, op, policy.Admission, from, entry); err != nil {
			return Status{}, err
		}
		return Status{Binding: op.call.Binding, Phase: Cancelled}, nil
	}
	if action == "approve" {
		if op.call.Binding != Email || !s.approved(entry.Request, packet) {
			return Status{}, ErrDenied
		}
		if entry.Phase == Pending {
			entry.Phase, entry.Approval = Queued, packet
			if err = s.change(ctx, op, policy.Admission, Pending, entry); err != nil {
				return Status{}, err
			}
			if op.call.NotBefore != 0 {
				s.notifyTimer()
			}
		} else if !bytes.Equal(entry.Approval, packet) {
			return Status{}, ErrConflict
		}
	}
	status := Status{Binding: op.call.Binding, Phase: entry.Phase}
	if entry.Phase == Pending {
		if op.call.Binding != Email || action == "reconcile" {
			return Status{}, ErrDenied
		}
		return status, nil
	}
	wire, err := s.dispatchPacket(op, entry)
	if err != nil {
		return Status{}, ErrDenied
	}
	if entry.Phase == Completed {
		if action == "reconcile" && !bytes.Equal(entry.Reply, packet) {
			return Status{}, ErrConflict
		}
		result, err := op.completion(wire, entry.Reply)
		if err != nil {
			return Status{}, err
		}
		status.Reply = result
		return status, nil
	}
	if action == "reconcile" {
		if entry.Phase != Uncertain {
			return Status{}, ErrConflict
		}
		return s.complete(ctx, op, entry, wire, packet)
	}
	if action != "dispatch" || entry.Phase != Queued || op.call.NotBefore > s.clock.Now().Unix() {
		return status, nil
	}
	return s.send(ctx, op, entry, wire)
}

func (s *Service) complete(ctx context.Context, op operation, entry storage.WorkflowEntry, wire, receipt []byte) (Status, error) {
	reply, err := op.completion(wire, receipt)
	if err != nil {
		return Status{}, err
	}
	entry.Phase, entry.Reply = Completed, receipt
	if err = s.change(ctx, op, policy.Invocation, Uncertain, entry); err != nil {
		if !errors.Is(err, ErrConflict) {
			return Status{}, err
		}
		// Concurrent receipt recovery may win the commit. Accept only the
		// very same authenticated event under a still-current capability.
		current, readErr := s.journal.Get(ctx, op.call.Operation)
		if readErr != nil || current.Phase != Completed ||
			!bytes.Equal(current.Request, entry.Request) || !bytes.Equal(current.Approval, entry.Approval) ||
			!bytes.Equal(current.Reply, receipt) {
			return Status{}, ErrConflict
		}
		r := op.request
		r.Phase = policy.Invocation
		if s.policy.CheckRecords(ctx, r, [][]byte{op.binding.grant}) != nil {
			return Status{}, ErrDenied
		}
	}
	return Status{Binding: op.call.Binding, Phase: Completed, Reply: reply}, nil
}

func (s *Service) send(parent context.Context, op operation, entry storage.WorkflowEntry, wire []byte) (Status, error) {
	q := op.call
	r := op.request
	r.Phase = policy.Invocation
	if s.policy.CheckRecords(parent, r, [][]byte{op.binding.grant}) != nil {
		return Status{}, ErrDenied
	}
	deadline := min(time.Duration(q.WallMS)*time.Millisecond, time.Unix(q.Expires, 0).Sub(s.clock.Now()))
	if deadline <= 0 {
		return Status{}, ErrDenied
	}
	ctx, cancel := context.WithTimeout(parent, deadline)
	defer cancel()

	// Before committing a send attempt, only establish an authenticated
	// local connection. An offline socket receives no application bytes.
	conn, err := op.binding.connect(ctx)
	if err != nil {
		if parent.Err() != nil {
			return Status{}, parent.Err()
		}
		if errors.Is(err, errOffline) {
			return Status{Binding: q.Binding, Phase: Queued}, nil
		}
		return Status{}, ErrDenied
	}
	defer conn.NetConn().Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.NetConn().Close() })
	defer stop()

	entry.Phase = Uncertain
	if err = s.change(ctx, op, policy.Dispatch, Queued, entry); err != nil {
		return Status{}, err
	}
	uncertain := Status{Binding: q.Binding, Phase: Uncertain}
	r.Phase = policy.Dispatch
	if s.policy.CheckRecords(ctx, r, [][]byte{op.binding.grant}) != nil || ctx.Err() != nil || q.NotBefore > s.clock.Now().Unix() {
		return uncertain, nil
	}
	receipt, err := exchange(conn, wire)
	if err != nil {
		return uncertain, nil
	}
	result, err := s.complete(ctx, op, entry, wire, receipt)
	if err != nil {
		return uncertain, nil
	}
	return result, nil
}
