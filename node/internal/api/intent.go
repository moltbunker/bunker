package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/storage"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const maxEntries = 128

var invalid = status.Error(codes.InvalidArgument, "invalid control input")
var unavailable = status.Error(codes.FailedPrecondition, "operation unavailable")
var full = status.Error(codes.ResourceExhausted, "control capacity reached")

type previewID struct {
	caller string
	digest [32]byte
}
type planPreview struct {
	network string
	expires time.Time
}
type approval struct {
	previewID
	raw []byte
	end int64
}

func (c *control) expireLocked(now time.Time) {
	for id, preview := range c.previews {
		if !now.Before(preview.expires) {
			delete(c.previews, id)
		}
	}
	for id, item := range c.approvals {
		if now.Unix() >= item.end {
			delete(c.approvals, id)
		}
	}
}
func (c *control) Plan(ctx context.Context, req *v1.PlanRequest) (*v1.PlanResponse, error) {
	p, err := manifest.ParseYAML(req.ManifestYaml)
	if err != nil {
		return nil, invalid
	}
	raw, err := p.Canonical()
	if err != nil {
		return nil, invalid
	}
	normalized, err := json.Marshal(p)
	if err != nil {
		return nil, invalid
	}
	id := previewID{ctx.Value(callerKey{}).(string), sha256.Sum256(raw)}
	now := c.auth.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.expireLocked(now)
	if _, ok := c.previews[id]; !ok && len(c.previews) >= maxEntries {
		return nil, full
	}
	c.previews[id] = planPreview{network: p.Network.Alias, expires: now.Add(5 * time.Minute)}
	return &v1.PlanResponse{PlanSha256: id.digest[:], NormalizedJson: normalized}, nil
}

func (c *control) Approve(ctx context.Context, req *v1.ApprovalRequest) (*v1.Approval, error) {
	if len(req.PlanSha256) != 32 || len(req.Authorization) == 0 || len(req.Authorization) > 4096 {
		return nil, invalid
	}
	id := previewID{ctx.Value(callerKey{}).(string), [32]byte(req.PlanSha256)}
	now := c.auth.now()
	end, err := c.cfg.Owner.PlanExpiry(req.Authorization, id.digest, now)
	if err != nil {
		return nil, unavailable
	}
	digest := sha256.Sum256(req.Authorization)
	name := hex.EncodeToString(digest[:])
	c.mu.Lock()
	defer c.mu.Unlock()
	c.expireLocked(now)
	// A valid owner signature over an opaque digest can still name a
	// different network from the normalized manifest that produced it.
	if preview, ok := c.previews[id]; !ok || !c.cfg.Owner.MatchesNetwork(preview.network) || c.draining {
		return nil, unavailable
	}
	if _, ok := c.approvals[name]; !ok && len(c.approvals) >= maxEntries {
		return nil, full
	}
	c.approvals[name] = approval{id, req.Authorization, end}
	return &v1.Approval{ApprovalId: name, PlanSha256: id.digest[:], ExpiresAtUnix: uint64(end)}, nil
}
func intentResponse(i storage.Intent, err error) (*v1.Deployment, error) {
	switch {
	case err == nil:
		return &v1.Deployment{DeploymentId: i.ID, PlanSha256: i.Digest[:], Revision: i.Revision, Phase: i.Phase}, nil
	case errors.Is(err, storage.ErrIntentConflict):
		return nil, status.Error(codes.AlreadyExists, "deployment intent conflict")
	case errors.Is(err, storage.ErrIntentMissing):
		return nil, status.Error(codes.NotFound, "deployment not found")
	case errors.Is(err, storage.ErrIntentInvalid):
		return nil, invalid
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return nil, status.FromContextError(err).Err()
	default:
		return nil, status.Error(codes.Unavailable, "intent store unavailable")
	}
}
func (c *control) Deploy(ctx context.Context, req *v1.DeployRequest) (*v1.Deployment, error) {
	if len(req.PlanSha256) != 32 || len(req.ApprovalId) != 64 {
		return nil, invalid
	}
	caller := ctx.Value(callerKey{}).(string)
	id := previewID{caller, [32]byte(req.PlanSha256)}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case c.commits <- struct{}{}:
	}
	defer func() { <-c.commits }()
	s := c.cfg.State
	// Return an immutable previous outcome without applying the effect again.
	existing, err := s.LookupIntent(ctx, caller, req.Header.RequestId, id.digest)
	if !errors.Is(err, storage.ErrIntentMissing) {
		return intentResponse(existing, err)
	}
	c.mu.Lock()
	signed, ok := c.approvals[req.ApprovalId]
	draining := c.draining
	c.mu.Unlock()
	if !ok || signed.previewID != id || draining {
		return nil, unavailable
	}
	if _, err := c.cfg.Owner.PlanExpiry(signed.raw, id.digest, c.auth.now()); err != nil {
		return nil, unavailable
	}
	// Pending intent only. No activation, scheduling or lease calls belong here.
	return intentResponse(s.BeginIntent(ctx, caller, req.Header.RequestId, id.digest, req.ApprovalId))
}
func (c *control) Inspect(ctx context.Context, req *v1.InspectRequest) (*v1.Deployment, error) {
	caller := ctx.Value(callerKey{}).(string)
	return c.inspectDeployment(ctx, caller, req.DeploymentId, ctx.Value(roleKey{}) == "cli")
}

func (c *control) inspectDeployment(ctx context.Context, caller, id string, withLaunch bool) (*v1.Deployment, error) {
	out, err := intentResponse(c.cfg.State.InspectIntent(ctx, caller, id))
	if err != nil || !withLaunch || c.cfg.InspectLaunch == nil ||
		out.Phase != storage.IntentPending || out.DeploymentId != c.cfg.RequesterDeployment {
		return out, err
	}
	launch, err := c.cfg.InspectLaunch(ctx, caller, out.DeploymentId)
	if ctx.Err() != nil {
		return nil, status.FromContextError(ctx.Err()).Err()
	}
	if err != nil {
		return nil, unavailable
	}
	// No transaction spans the callback. Never project a launch onto a
	// cancellation or a different intent revision that raced the read.
	current, err := intentResponse(c.cfg.State.InspectIntent(ctx, caller, id))
	if err != nil || current.Phase != storage.IntentPending || current.Revision != out.Revision || launch == (LaunchStatus{}) {
		return current, err
	}
	if current.DeploymentId != id || current.DeploymentId != out.DeploymentId || [32]byte(current.PlanSha256) != [32]byte(out.PlanSha256) {
		return nil, unavailable
	}
	launch.project(out)
	result, err := rpc.DeploymentSnapshot(out, c.auth.now())
	if err != nil {
		return nil, unavailable
	}
	return result, nil
}
func (c *control) Cancel(ctx context.Context, req *v1.CancelRequest) (*v1.Acknowledgement, error) {
	caller := ctx.Value(callerKey{}).(string)
	if _, err := intentResponse(c.cfg.State.CancelIntent(ctx, caller, req.OperationId)); err != nil {
		return nil, err
	}
	c.cancelReservation(caller, req.OperationId)
	if c.cfg.RequesterDeployment != "" && c.cfg.RequesterDeployment == req.OperationId {
		// After commit, finish returning the in-memory slots even if the
		// client goes away. A crash here leaves the durable release intact.
		finish, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := c.drain(finish); err != nil {
			return nil, unavailable
		}
	}
	return &v1.Acknowledgement{RequestId: req.Header.RequestId}, nil
}
