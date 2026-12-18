package api

import (
	"context"
	"errors"

	"bunker.local/node/internal/records"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// OwnerService is installed only where an independent owner prompt is
// available. It returns a public identity or a verified agent snapshot.
// Neither a signing packet nor a signature passes through these methods.
type OwnerService interface {
	Open(context.Context, *v1.OpenOwnerRequest) ([32]byte, error)
	ApproveRelease(context.Context, AgentHost, *v1.OwnerAgentRequest) (*v1.Agent, error)
	ApproveActivation(context.Context, AgentHost, *v1.OwnerAgentRequest) (*v1.Agent, error)
}

var (
	ErrOwnerRefused   = errors.New("owner approval refused")
	ErrOwnerCancelled = errors.New("owner approval cancelled")
)

func ownerError(ctx context.Context, err error) error {
	switch {
	case ctx.Err() != nil:
		return status.FromContextError(ctx.Err()).Err()
	case errors.Is(err, ErrOwnerCancelled):
		return status.Error(codes.Canceled, ErrOwnerCancelled.Error())
	case errors.Is(err, ErrOwnerRefused):
		return status.Error(codes.FailedPrecondition, ErrOwnerRefused.Error())
	default:
		return agentError(ctx, err)
	}
}

func (c *control) ownerHost() (AgentHost, error) {
	if c.cfg.OwnerService == nil {
		return nil, status.Error(codes.Unimplemented, "this node has no owner prompt")
	}
	return c.agents(true)
}

func (c *control) OpenOwner(ctx context.Context, req *v1.OpenOwnerRequest) (*v1.OwnerReply, error) {
	if _, err := c.ownerHost(); err != nil {
		return nil, err
	}
	owner, err := c.cfg.OwnerService.Open(ctx, req)
	if err != nil {
		return nil, ownerError(ctx, err)
	}
	if !records.ValidIssuer(owner[:]) {
		return nil, unavailable
	}
	return &v1.OwnerReply{RequestId: req.Header.RequestId, Owner: owner[:]}, nil
}

func (c *control) ApproveAgentRelease(ctx context.Context, req *v1.OwnerAgentRequest) (*v1.AgentReply, error) {
	host, err := c.ownerHost()
	if err != nil {
		return nil, err
	}
	agent, err := c.cfg.OwnerService.ApproveRelease(ctx, host, req)
	if err != nil {
		return nil, ownerError(ctx, err)
	}
	return agentReply(ctx, req.Header, agent, nil)
}

func (c *control) ApproveAgentActivation(ctx context.Context, req *v1.OwnerAgentRequest) (*v1.AgentReply, error) {
	host, err := c.ownerHost()
	if err != nil {
		return nil, err
	}
	agent, err := c.cfg.OwnerService.ApproveActivation(ctx, host, req)
	if err != nil {
		return nil, ownerError(ctx, err)
	}
	return agentReply(ctx, req.Header, agent, nil)
}
