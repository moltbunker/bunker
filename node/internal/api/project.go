package api

import (
	"context"
	"crypto/sha256"
	"errors"
	"path/filepath"

	"bunker.local/node/internal/projects"
	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/storage"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func checkProjectReply(q *v1.CreateProjectRequest, r *v1.CreateProjectReply) error {
	if rpc.CheckRequest(q) != nil || rpc.CheckProjectReply(r) != nil ||
		r.Directory != filepath.Join(q.Parent, q.Name) || r.Source != rpc.ProjectSource(q.Language) {
		return denied
	}
	return nil
}

func (c *control) CreateProject(ctx context.Context, q *v1.CreateProjectRequest) (*v1.CreateProjectReply, error) {
	caller, _ := ctx.Value(callerKey{}).(string)
	if caller == "" || ctx.Value(roleKey{}) != "cli" || rpc.CheckRequest(q) != nil || q.Header.Profile != c.auth.profile {
		return nil, denied
	}
	select {
	case <-ctx.Done():
		return nil, status.FromContextError(ctx.Err()).Err()
	case c.commits <- struct{}{}:
	}
	defer func() { <-c.commits }()
	if _, err := c.agents(true); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, status.FromContextError(err).Err()
	}

	// The receipt binds the stable authenticated principal and request ID
	// to all three arguments. Authentication challenges change on every call.
	key := sha256.Sum256([]byte("CreateProject\x00" + q.Header.Profile + "\x00" + caller + "\x00" + q.Header.RequestId))
	input := sha256.Sum256([]byte(q.Parent + "\x00" + q.Name + "\x00" + q.Language))
	prior, record, err := c.cfg.State.ProjectReceipt(key, input)
	if err == nil {
		err = projects.Create(ctx, c.cfg.Dir, q, prior, record)
	}
	switch {
	case err == nil:
		return &v1.CreateProjectReply{Directory: filepath.Join(q.Parent, q.Name), Source: rpc.ProjectSource(q.Language)}, nil
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return nil, status.FromContextError(err).Err()
	case errors.Is(err, projects.ErrExists):
		return nil, status.Error(codes.AlreadyExists, "project destination exists")
	case errors.Is(err, projects.ErrDestination):
		return nil, status.Error(codes.InvalidArgument, "cannot use that project folder")
	case errors.Is(err, projects.ErrChanged), errors.Is(err, storage.ErrProjectConflict):
		return nil, status.Error(codes.Aborted, "cannot confirm the original project request")
	case errors.Is(err, storage.ErrProjectLimit):
		return nil, status.Error(codes.OutOfRange, "project receipt limit reached")
	default:
		return nil, unavailable
	}
}
