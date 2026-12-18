package api

import (
	"context"
	"runtime"

	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func (c *control) GetDiagnostics(ctx context.Context, q *v1.DiagnosticsRequest) (*v1.DiagnosticsReply, error) {
	if ctx.Value(roleKey{}) != "cli" || rpc.CheckRequest(q) != nil || q.Header.Profile != c.auth.profile {
		return nil, denied
	}
	if c.cfg.Diagnostics == nil {
		return nil, status.Error(codes.Unimplemented, "host checks unavailable")
	}
	if ctx.Err() != nil {
		return nil, status.FromContextError(ctx.Err()).Err()
	}
	r, err := c.cfg.Diagnostics(ctx)
	if ctx.Err() != nil {
		return nil, status.FromContextError(ctx.Err()).Err()
	}
	if err != nil || r == nil {
		return nil, unavailable
	}
	r.RequestId, r.Profile, r.Generation = q.Header.RequestId, c.auth.profile, c.auth.generation
	r.Agents = c.cfg.Agents != nil
	r.System, r.Architecture = runtime.GOOS, runtime.GOARCH
	if checkDiagnosticsReply(q, r, c.auth.generation) != nil {
		return nil, denied
	}
	return r, nil
}

func checkDiagnosticsReply(q *v1.DiagnosticsRequest, r *v1.DiagnosticsReply, generation uint64) error {
	if rpc.CheckRequest(q) != nil || rpc.CheckDiagnosticsReply(r) != nil || r.Profile != q.Header.Profile ||
		r.RequestId != q.Header.RequestId || r.Generation != generation || r.System != runtime.GOOS {
		return denied
	}
	return nil
}
