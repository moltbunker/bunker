package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"

	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/wasmapp"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Builder is installed only by a daemon packaged with an isolated build kit.
// There is no client-supplied executable, environment or compiler command.
type Builder interface {
	Project(context.Context, string) (*v1.ProjectBuildReply, error)
	Build(context.Context, *v1.BuildAgentRequest) (*v1.BuildAgentReply, error)
	Inspect(context.Context, *v1.InspectBuildRequest) (*v1.BuildReview, error)
	Test(context.Context, *v1.TestBuildRequest) (*v1.TestBuildReply, error)
}

func (c *control) builder() (Builder, error) {
	if _, err := c.agents(true); err != nil {
		return nil, err
	}
	if c.cfg.Builder == nil {
		return nil, status.Error(codes.Unimplemented, "build kit unavailable")
	}
	return c.cfg.Builder, nil
}

func (c *control) BuildAgent(ctx context.Context, q *v1.BuildAgentRequest) (*v1.BuildAgentReply, error) {
	b, err := c.builder()
	if err != nil {
		return nil, err
	}
	out, err := b.Build(ctx, q)
	if err != nil {
		return nil, err
	}
	if checkBuildReply(q, out) != nil {
		return nil, unavailable
	}
	return out, nil
}

func (c *control) InspectBuild(ctx context.Context, q *v1.InspectBuildRequest) (*v1.BuildReview, error) {
	b, err := c.builder()
	if err != nil {
		return nil, err
	}
	out, err := b.Inspect(ctx, q)
	if err != nil {
		return nil, err
	}
	if checkBuildReply(q, out) != nil {
		return nil, unavailable
	}
	return out, nil
}

func (c *control) TestBuild(ctx context.Context, q *v1.TestBuildRequest) (*v1.TestBuildReply, error) {
	b, err := c.builder()
	if err != nil {
		return nil, err
	}
	out, err := b.Test(ctx, q)
	if err != nil {
		return nil, err
	}
	if checkBuildReply(q, out) != nil {
		return nil, unavailable
	}
	return out, nil
}

func checkBuildReply(req rpc.ControlRequest, reply any) error {
	id := req.GetHeader().GetRequestId()
	switch q := req.(type) {
	case *v1.BuildAgentRequest:
		r, _ := reply.(*v1.BuildAgentReply)
		if r.GetRequestId() != id {
			return denied
		}
		receipt, err := wasmapp.ParseReceipt(r.Receipt)
		input, expected := sha256.Sum256(q.Input), sha256.Sum256(r.Reply)
		if err != nil || receipt.Route != q.Route || receipt.Source != hex.EncodeToString(q.SourceSha256) ||
			receipt.Input != hex.EncodeToString(input[:]) || receipt.Expected != hex.EncodeToString(q.ExpectedSha256) ||
			!bytes.Equal(expected[:], q.ExpectedSha256) {
			return denied
		}
	case *v1.TestBuildRequest:
		r, _ := reply.(*v1.TestBuildReply)
		if r.GetRequestId() != id || !bytes.Equal(r.GetComponentSha256(), q.ComponentSha256) {
			return denied
		}
	case *v1.InspectBuildRequest:
		r, _ := reply.(*v1.BuildReview)
		if r.GetRequestId() != id {
			return denied
		}
		if _, err := wasmapp.ParseReceipt(r.Receipt); err != nil {
			return denied
		}
	default:
		return denied
	}
	return nil
}

func (c *control) BuildProject(ctx context.Context, q *v1.BuildProjectRequest) (*v1.ProjectBuildReply, error) {
	b, err := c.builder()
	if err != nil {
		return nil, err
	}
	r, err := b.Project(ctx, q.Directory)
	if err != nil {
		return nil, err
	}
	if r == nil {
		return nil, unavailable
	}
	r.RequestId = q.Header.RequestId
	if checkProjectBuildReply(q, r) != nil {
		return nil, unavailable
	}
	return r, nil
}

func checkProjectBuildReply(q *v1.BuildProjectRequest, r *v1.ProjectBuildReply) error {
	if rpc.CheckProjectBuildReply(r) != nil || r.RequestId != q.Header.RequestId {
		return denied
	}
	if r.Directory == q.Directory {
		if r.Name != "" || r.Input != "" {
			return denied
		}
		return nil
	}
	if filepath.Dir(r.Directory) != filepath.Join(q.Directory, ".bunker") || !projectBuildName.MatchString(filepath.Base(r.Directory)) {
		return denied
	}
	return nil
}
