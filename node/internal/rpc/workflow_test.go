package rpc

import (
	"bytes"
	"testing"

	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/protobuf/proto"
)

func workflowPair() (*v1.WorkflowRequest, *v1.WorkflowReply) {
	h := controlHeader()
	h.Nonce = bytes.Repeat([]byte{1}, 32)
	h.Proof = bytes.Repeat([]byte{2}, 32)
	q := &v1.WorkflowRequest{
		Header: h, Generation: 1<<53 + 1, Action: "submit",
		Operation: bytes.Repeat([]byte{3}, 32), Packet: []byte{4},
	}
	r := &v1.WorkflowReply{
		RequestId: h.RequestId, Generation: q.Generation, Action: q.Action,
		Operation: bytes.Clone(q.Operation), Binding: "email-send", Phase: "pending_approval",
	}
	return q, r
}

func TestWorkflowWire(t *testing.T) {
	for _, a := range []struct {
		name, binding, phase string
		size                 int
	}{
		{"submit", "email-send", "pending_approval", MaxWorkflowPacket},
		{"schedule", "model-complete", "queued", MaxWorkflowPacket},
		{"cancel", "model-complete", "cancelled", 0},
		{"approve", "email-send", "queued", MaxWorkflowApproval},
		{"dispatch", "repository-read", "uncertain", 0},
		{"status", "model-complete", "completed", 0},
		{"reconcile", "model-complete", "completed", MaxWorkflowPacket},
	} {
		q, r := workflowPair()
		q.Action, r.Action, r.Binding, r.Phase = a.name, a.name, a.binding, a.phase
		q.Packet = bytes.Repeat([]byte{0xab}, a.size)
		if r.Phase == "completed" {
			r.Reply = bytes.Repeat([]byte{0xff}, MaxWorkflowReply)
		}
		if err := CheckWorkflow(q, r); err != nil {
			t.Fatal(a.name, err)
		}
		for _, m := range []proto.Message{q, r} {
			encoded, err := (controlCodec{}).Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			copy := m.ProtoReflect().New().Interface()
			if err := (controlCodec{}).Unmarshal(encoded, copy); err != nil || !proto.Equal(m, copy) {
				t.Fatal("wire mismatch", a.name, err)
			}
			raw := encoded.Materialize()
			encoded.Free()
			// Duplicate root fields and an appended unknown field must fail
			// before touching the supplied destination.
			for _, bad := range [][]byte{append(bytes.Clone(raw), raw...), append(bytes.Clone(raw), 0x78, 1)} {
				if DecodeControl(bad, copy) == nil || !proto.Equal(m, copy) {
					t.Fatal("accepted ambiguous output", a.name)
				}
			}
		}
		q.Packet = append(q.Packet, 0)
		if CheckRequest(q) == nil {
			t.Fatal("packet limit ignored", a.name)
		}
	}
}

func TestWorkflowMalformed(t *testing.T) {
	for _, mutate := range []func(*v1.WorkflowRequest){
		func(q *v1.WorkflowRequest) { q.Generation = 0 },
		func(q *v1.WorkflowRequest) { q.Operation = make([]byte, 32) },
		func(q *v1.WorkflowRequest) { q.Operation = q.Operation[:31] },
		func(q *v1.WorkflowRequest) { q.Action = "other" },
		func(q *v1.WorkflowRequest) { q.Header.Proof = nil },
		func(q *v1.WorkflowRequest) { q.Packet = nil },
		func(q *v1.WorkflowRequest) { q.Action = "approve"; q.Packet = nil },
		func(q *v1.WorkflowRequest) { q.Action = "schedule"; q.Packet = nil },
		func(q *v1.WorkflowRequest) { q.Action = "cancel" },
		func(q *v1.WorkflowRequest) { q.Action = "reconcile"; q.Packet = nil },
	} {
		q, r := workflowPair()
		mutate(q)
		if CheckRequest(q) == nil || CheckWorkflow(q, r) == nil {
			t.Fatal("accepted bad request")
		}
	}
	for _, mutate := range []func(*v1.WorkflowReply){
		func(r *v1.WorkflowReply) { r.Generation++ },
		func(r *v1.WorkflowReply) { r.RequestId = "other" },
		func(r *v1.WorkflowReply) { r.Action = "approve" },
		func(r *v1.WorkflowReply) { r.Operation[0]++ },
		func(r *v1.WorkflowReply) { r.Binding = "repository-write" },
		func(r *v1.WorkflowReply) { r.Binding = "model-complete" },
		func(r *v1.WorkflowReply) { r.Phase = "retry" },
		func(r *v1.WorkflowReply) { r.Phase = "completed" },
		func(r *v1.WorkflowReply) { r.Phase = "completed"; r.Reply = make([]byte, MaxWorkflowReply+1) },
		func(r *v1.WorkflowReply) { r.Phase = "uncertain"; r.Reply = []byte{1} },
		func(r *v1.WorkflowReply) { r.Reply = []byte{1} },
	} {
		q, r := workflowPair()
		mutate(r)
		if CheckWorkflow(q, r) == nil {
			t.Fatal("accepted malformed or unbound response")
		}
	}
	q, r := workflowPair()
	if CheckWorkflow(nil, r) == nil || CheckWorkflow(q, nil) == nil {
		t.Fatal("accepted nil message")
	}
	q.Action, r.Action = "approve", "approve"
	if CheckWorkflow(q, r) == nil {
		t.Fatal("approval remained pending")
	}
	r.Binding, r.Phase = "model-complete", "queued"
	if CheckWorkflow(q, r) == nil {
		t.Fatal("approval of a different connector")
	}
	q.Action, r.Action = "reconcile", "reconcile"
	if CheckWorkflow(q, r) == nil {
		t.Fatal("reconciliation without a completed response")
	}
}
