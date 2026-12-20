package rpc

import (
	"bytes"

	v1 "bunker.local/node/internal/rpc/controlv1"
)

const (
	MaxWorkflowPacket   = 32768
	MaxWorkflowApproval = 4096
	MaxWorkflowReply    = 16384
)

func checkWorkflowRequest(q *v1.WorkflowRequest) error {
	if !validSnapshotHeader(q.Header, q.Generation) || !validCommitment(q.Operation) {
		return ErrControl
	}
	switch q.Action {
	case "submit", "schedule", "reconcile":
		if len(q.Packet) == 0 || len(q.Packet) > MaxWorkflowPacket {
			return ErrControl
		}
	case "approve":
		if len(q.Packet) == 0 || len(q.Packet) > MaxWorkflowApproval {
			return ErrControl
		}
	case "dispatch", "status", "cancel":
		if len(q.Packet) != 0 {
			return ErrControl
		}
	default:
		return ErrControl
	}
	return nil
}

func checkWorkflowReply(r *v1.WorkflowReply) error {
	if r.Generation == 0 || len(r.RequestId) > 128 || !identifier.MatchString(r.RequestId) ||
		!validCommitment(r.Operation) {
		return ErrControl
	}
	switch r.Action {
	case "approve":
		if r.Binding != "email-send" || r.Phase == "pending_approval" || r.Phase == "cancelled" {
			return ErrControl
		}
	case "reconcile":
		if r.Phase != "completed" {
			return ErrControl
		}
	case "cancel":
		if r.Phase != "cancelled" {
			return ErrControl
		}
	case "submit":
		if r.Phase == "cancelled" {
			return ErrControl
		}
	case "schedule", "dispatch", "status":
	default:
		return ErrControl
	}
	switch r.Binding {
	case "model-complete", "email-send", "repository-read":
	default:
		return ErrControl
	}
	switch r.Phase {
	case "completed":
		if len(r.Reply) == 0 || len(r.Reply) > MaxWorkflowReply {
			return ErrControl
		}
		return nil
	case "pending_approval":
		if r.Binding != "email-send" {
			return ErrControl
		}
	case "queued", "uncertain", "cancelled":
	default:
		return ErrControl
	}
	if len(r.Reply) != 0 {
		return ErrControl
	}
	return nil
}

// CheckWorkflow binds a durable operation to one request in the selected boot.
// An idempotent retry may report a later phase than the original response.
func CheckWorkflow(q *v1.WorkflowRequest, r *v1.WorkflowReply) error {
	if CheckRequest(q) != nil || checkControl(r) != nil || q.Generation != r.Generation ||
		q.Header.RequestId != r.RequestId || q.Action != r.Action || !bytes.Equal(q.Operation, r.Operation) {
		return ErrControl
	}
	return nil
}
