package api

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/workflow"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func workflowRequest(f authCase) *v1.WorkflowRequest {
	return &v1.WorkflowRequest{Header: f.header(), Generation: f.server.generation, Action: "submit",
		Operation: bytes.Repeat([]byte{1}, 32), Packet: []byte("signed request")}
}

func TestWorkflowAuth(t *testing.T) {
	f := authSetup(t)
	f.server.keys["lifecycle"] = secret{1}
	const method = v1.Control_Workflow_FullMethodName
	for _, role := range []string{"cli", "desktop", "lifecycle"} {
		q := workflowRequest(f)
		f.sign(t, role, method, q)
		_, err := f.server.authorize(f.ctx, method, q)
		if (role == "cli" && err != nil) || (role != "cli" && status.Code(err) != codes.PermissionDenied) {
			t.Fatal("unexpected role result", role, err)
		}
		if _, err := f.server.authorize(f.ctx, method, q); err != denied {
			t.Fatal("replayed challenge", role)
		}
	}
	q := workflowRequest(f)
	q.Generation++
	f.sign(t, "cli", method, q)
	if _, err := f.server.authorize(f.ctx, method, q); status.Code(err) != codes.PermissionDenied {
		t.Fatal("stale boot accepted", err)
	}
	for _, mutate := range []func(*v1.WorkflowRequest){
		func(q *v1.WorkflowRequest) { q.Operation[0]++ },
		func(q *v1.WorkflowRequest) { q.Action = "reconcile" },
		func(q *v1.WorkflowRequest) { q.Packet[0]++ },
	} {
		q := workflowRequest(f)
		f.sign(t, "cli", method, q)
		mutate(q)
		if _, err := f.server.authorize(f.ctx, method, q); err != denied {
			t.Fatal("changed request passed")
		}
	}
}

func TestWorkflowClientBinding(t *testing.T) {
	for _, role := range []string{"cli", "desktop", "lifecycle"} {
		client, f := snapshotClient(t, role)
		for _, mode := range []string{"stale", "boot", "id", "action", "operation", "uncertain", "ok"} {
			q := workflowRequest(f)
			if mode == "stale" {
				q.Generation--
			}
			out := new(v1.WorkflowReply)
			dispatched := false
			err := client.unary(f.ctx, v1.Control_Workflow_FullMethodName, q, out, nil,
				func(ctx context.Context, path string, raw, _ any, _ *grpc.ClientConn, _ ...grpc.CallOption) error {
					dispatched = true
					if _, err := f.server.authorize(ctx, path, raw.(*v1.WorkflowRequest)); err != nil {
						return err
					}
					out.Generation, out.RequestId, out.Action = q.Generation, q.Header.RequestId, q.Action
					out.Operation, out.Binding, out.Phase, out.Reply = bytes.Clone(q.Operation), "model-complete", "completed", []byte("result")
					switch mode {
					case "boot":
						out.Generation++
					case "id":
						out.RequestId = "other"
					case "action":
						out.Action = "dispatch"
					case "operation":
						out.Operation[1]++
					case "uncertain":
						out.Phase = "uncertain"
					}
					return nil
				})
			if dispatched != (role == "cli" && mode != "stale") || (err == nil) != (role == "cli" && mode == "ok") ||
				(err != nil && proto.Size(out) != 0) {
				t.Fatal("unexpected response", role, mode, err)
			}
		}
	}
}

func TestWorkflowUnavailable(t *testing.T) {
	c, f := activityControl(t)
	ctx := context.WithValue(context.WithValue(f.ctx, callerKey{}, "caller"), roleKey{}, "cli")
	q := workflowRequest(f)
	if res, err := c.Workflow(ctx, q); res != nil || err != unavailable {
		t.Fatal("unconfigured workflow allowed", err)
	}
	c.cfg.Workflow = &workflow.Service{}
	c.draining = true
	if res, err := c.Workflow(ctx, q); res != nil || status.Code(err) != codes.Unavailable {
		t.Fatal("admitted on draining node", err)
	}
	if res, err := c.Workflow(ctx, q); res != nil || err != duplicateInvocation {
		t.Fatal("reused request id", err)
	}
	if c.workflowJobs != 0 || c.invocations.active != 0 {
		t.Fatal("leaked invocation")
	}
	if res, err := c.Workflow(context.WithValue(ctx, roleKey{}, "desktop"), q); res != nil || err != denied {
		t.Fatal("accepted a desktop workflow")
	}
}

func TestWorkflowErrorRedaction(t *testing.T) {
	for cause, category := range map[error]codes.Code{
		workflow.ErrDenied: codes.PermissionDenied, workflow.ErrConflict: codes.AlreadyExists,
		workflow.ErrUnavailable: codes.Unavailable, errors.New("private"): codes.Unavailable,
		context.Canceled: codes.Canceled, context.DeadlineExceeded: codes.DeadlineExceeded,
	} {
		err := workflowError(fmt.Errorf("private URL or credential: %w", cause))
		if status.Code(err) != category || strings.Contains(err.Error(), "private") {
			t.Fatal("unexpected workflow error category")
		}
	}
}
