package api

import (
	"context"

	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func clearStorageKeys(q *v1.PrivateStorageRequest) {
	clear(q.Seed)
	clear(q.Data)
	clear(q.Local)
}

func (c *control) PrivateStorage(ctx context.Context, q *v1.PrivateStorageRequest) (*v1.PrivateStorageReply, error) {
	caller, _ := ctx.Value(callerKey{}).(string)
	role, _ := ctx.Value(roleKey{}).(string)
	if caller == "" || role != "cli" || q == nil || rpc.CheckRequest(q) != nil || q.Header.Profile != c.auth.profile {
		return nil, denied
	}
	if c.cfg.PrivateStorage == nil {
		return nil, status.Error(codes.Unimplemented, "private storage disabled")
	}
	if err := ctx.Err(); err != nil {
		return nil, status.FromContextError(err).Err()
	}
	r, err := c.cfg.PrivateStorage(ctx, q)
	if err != nil {
		return nil, err
	}
	if rpc.CheckPrivateStorageReply(r) != nil || r.RequestId != q.Header.RequestId {
		return nil, denied
	}
	return r, nil
}
