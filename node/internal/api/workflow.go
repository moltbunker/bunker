package api

import (
	"bytes"
	"context"
	"errors"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/workflow"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// StartWorkflowTimers runs only on the dedicated owner profile. Reuse
// normal admission, drain and active-job accounting for automatic delivery.
func (s *Server) StartWorkflowTimers(ctx context.Context) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		c := s.service
		c.cfg.Workflow.RunTimers(ctx, func(job context.Context, id policy.Digest) {
			result, _ := c.doWorkflow(job, &v1.WorkflowRequest{Action: "dispatch", Operation: id[:]})
			clear(result.Reply)
		})
	}()
	return done
}

// Workflow uses the same generation-scoped invocation IDs as the local
// runtime. Cancellation ends this RPC only. If dispatch started, the caller
// must inspect the durable operation before deciding what to do next.
func (c *control) Workflow(ctx context.Context, req *v1.WorkflowRequest) (*v1.WorkflowReply, error) {
	caller, err := c.invocationCaller(ctx, req, req.GetGeneration(), c.cfg.Workflow != nil)
	if err != nil {
		return nil, err
	}
	if req.Header.Profile != c.auth.profile {
		return nil, denied
	}

	key := invocationKey(caller, req.Header.RequestId)
	job, cancel := context.WithCancel(ctx)
	defer cancel()
	if err := c.invocations.begin(key, cancel); err != nil {
		return nil, err
	}
	result, err := c.doWorkflow(job, req)
	if c.invocations.finish(key) {
		return nil, status.Error(codes.Canceled, "workflow canceled")
	}
	if ctx.Err() != nil {
		return nil, status.FromContextError(ctx.Err()).Err()
	}
	if err != nil {
		return nil, workflowError(err)
	}
	out := &v1.WorkflowReply{
		RequestId: req.Header.RequestId, Generation: req.Generation, Action: req.Action,
		Operation: bytes.Clone(req.Operation), Binding: result.Binding, Phase: result.Phase,
		Reply: result.Reply,
	}
	if rpc.CheckWorkflow(req, out) != nil {
		return nil, unavailable
	}
	out.Reply = bytes.Clone(out.Reply)
	return out, nil
}

func (c *control) doWorkflow(ctx context.Context, req *v1.WorkflowRequest) (workflow.Status, error) {
	// Serialize admission with drain. Don't hold the control lock over
	// policy, database or connector work. Stop cancels through the book.
	c.mu.Lock()
	if c.draining {
		c.mu.Unlock()
		return workflow.Status{}, workflow.ErrUnavailable
	}
	c.workflowJobs++
	c.notifyLocked()
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.workflowJobs--
		c.notifyLocked()
		c.mu.Unlock()
	}()
	if err := ctx.Err(); err != nil {
		return workflow.Status{}, err
	}
	return c.cfg.Workflow.Do(ctx, req.Action, [32]byte(req.Operation), req.Packet)
}

// Never propagate connector errors or packet bytes to gRPC diagnostics.
func workflowError(err error) error {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return status.FromContextError(context.DeadlineExceeded).Err()
	case errors.Is(err, context.Canceled):
		return status.FromContextError(context.Canceled).Err()
	case errors.Is(err, workflow.ErrDenied):
		return status.Error(codes.PermissionDenied, "workflow denied")
	case errors.Is(err, workflow.ErrConflict):
		return status.Error(codes.AlreadyExists, "workflow operation conflict")
	case errors.Is(err, workflow.ErrLimit):
		return full
	default:
		return status.Error(codes.Unavailable, "workflow unavailable")
	}
}
