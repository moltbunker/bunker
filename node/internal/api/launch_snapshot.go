package api

import (
	"context"

	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/storage"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// The unary interceptor authenticated a desktop caller. Resolve only the
// lookup key for the pinned CLI intent. The context remains desktop throughout.
func (a *auth) snapshotLookup(ctx context.Context) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	desktop, cli := a.keys["desktop"], a.keys["cli"]
	defer clear(desktop[:])
	defer clear(cli[:])
	caller, _ := ctx.Value(callerKey{}).(string)
	if ctx.Value(roleKey{}) != "desktop" || desktop == (secret{}) || cli == (secret{}) ||
		desktop == cli || caller != credentialCaller("desktop", desktop) {
		return "", denied
	}
	return credentialCaller("cli", cli), nil
}

func (c *control) snapshotAvailable(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	select {
	case <-ctx.Done():
		return status.FromContextError(ctx.Err()).Err()
	case <-c.halt:
		return unavailable
	default:
	}
	if c.draining {
		return unavailable
	}
	return nil
}

func (c *control) GetLaunchSnapshot(ctx context.Context, req *v1.LaunchSnapshotRequest) (*v1.LaunchSnapshot, error) {
	if rpc.CheckRequest(req) != nil || req.Header.Profile != c.auth.profile {
		return nil, invalid
	}
	caller, err := c.auth.snapshotLookup(ctx)
	if err != nil {
		return nil, err
	}
	if !c.cfg.DesktopLaunch {
		return nil, status.Error(codes.PermissionDenied, "desktop launch view disabled")
	}
	id := c.cfg.RequesterDeployment
	if req.Generation != c.auth.generation || c.cfg.State == nil || id == "" || c.cfg.InspectLaunch == nil {
		return nil, unavailable
	}
	if err := c.snapshotAvailable(ctx); err != nil {
		return nil, err
	}
	intent, err := c.cfg.State.InspectIntent(ctx, caller, id)
	if err != nil || intent.ID != id || intent.Phase != storage.IntentPending {
		return nil, unavailable
	}
	launch, err := c.cfg.InspectLaunch(ctx, caller, id)
	if ctx.Err() != nil {
		return nil, status.FromContextError(ctx.Err()).Err()
	}
	if err != nil {
		return nil, unavailable
	}
	// No transaction spans the callback. A cancellation must also suppress
	// an empty launch, which would otherwise disclose the pending intent.
	current, err := c.cfg.State.InspectIntent(ctx, caller, id)
	if err != nil || current.ID != id || current.Phase != storage.IntentPending ||
		current.Revision != intent.Revision || current.Digest != intent.Digest {
		return nil, unavailable
	}
	out, _ := intentResponse(current, nil)
	if launch != (LaunchStatus{}) {
		launch.project(out)
	}
	if err := c.snapshotAvailable(ctx); err != nil {
		return nil, err
	}
	reply := &v1.LaunchSnapshot{RequestId: req.Header.RequestId, Generation: req.Generation, Deployment: out}
	snapshot, err := rpc.CheckLaunchSnapshot(req, reply, c.auth.now())
	if err != nil {
		return nil, unavailable
	}
	return snapshot, nil
}
