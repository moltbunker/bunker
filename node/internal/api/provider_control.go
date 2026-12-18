package api

import (
	"context"

	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
)

// Only the native lifecycle client may run diagnostics and save a preset
// for the desktop. Its read-only role cannot do either.
func providerRole(role, action string) bool {
	switch action {
	case "read":
		return role == "cli" || role == "desktop"
	case "check", "save":
		return role == "cli" || role == "lifecycle"
	}
	return false
}

func (c *control) ProviderControl(ctx context.Context, q *v1.ProviderControlRequest) (*v1.ProviderControlReply, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	role, _ := ctx.Value(roleKey{}).(string)
	if c.cfg.ProviderControl == nil || rpc.CheckRequest(q) != nil || !providerRole(role, q.Action) ||
		q.Generation != c.auth.generation || q.Header.Profile != c.auth.profile {
		return nil, denied
	}
	select {
	case <-c.halt:
		return nil, unavailable
	default:
	}
	r, err := c.cfg.ProviderControl(ctx, q)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil || r == nil {
		return nil, unavailable
	}
	r.Profile, r.Generation, r.RequestId, r.Action = c.auth.profile, c.auth.generation, q.Header.RequestId, q.Action
	if rpc.CheckProviderControl(q, r) != nil {
		return nil, unavailable
	}
	return r, nil
}
