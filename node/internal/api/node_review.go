package api

import (
	"context"

	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func (a *auth) mayReadReview(role string) bool {
	return role == "cli" || role == "desktop" && a.desktopReview
}

func (c *control) GetNodeReview(ctx context.Context, req *v1.StatusRequest) (*v1.NodeReview, error) {
	caller, _ := ctx.Value(callerKey{}).(string)
	role, _ := ctx.Value(roleKey{}).(string)
	if caller == "" || !c.auth.mayReadReview(role) {
		return nil, denied
	}
	if rpc.CheckRequest(req) != nil || req.Header.Profile != c.auth.profile {
		return nil, invalid
	}
	if c.cfg.NodeReview == nil {
		return nil, unavailable
	}
	if err := c.snapshotAvailable(ctx); err != nil {
		return nil, err
	}
	// Bound concurrent journal checks without holding a lifecycle or
	// scheduler lock during storage access.
	if !c.reviewMu.TryLock() {
		return nil, status.Error(codes.ResourceExhausted, "node review busy")
	}
	defer c.reviewMu.Unlock()
	result, err := c.cfg.NodeReview(ctx)
	if stopped := c.snapshotAvailable(ctx); stopped != nil {
		return nil, stopped
	}
	if err != nil || result == nil || result.Profile != "" || result.Generation != 0 {
		return nil, unavailable
	}
	result.Profile, result.Generation = c.auth.profile, c.auth.generation
	if rpc.CheckNodeReview(result) != nil {
		return nil, unavailable
	}
	return result, nil
}
