//go:build darwin || linux

package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"

	"bunker.local/node/internal/placement"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/storage"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// LockPlacement is a local CLI decision. Keep signature and endpoint checks
// outside the lifecycle gate. The transaction rechecks the original approval,
// time, pending intent and both enrolled identities before recording anything.
func (c *control) LockPlacement(ctx context.Context, req *v1.LockPlacementRequest) (*v1.LockPlacementResponse, error) {
	caller, err := c.invocationCaller(ctx, req, req.GetGeneration(), c.cfg.State != nil)
	if err != nil {
		return nil, err
	}
	choice, err := placement.Verify(ctx, req, c.auth.now())
	if err != nil {
		if ctx.Err() != nil {
			return nil, status.FromContextError(ctx.Err()).Err()
		}
		return nil, unavailable
	}
	pin := choice.Release.Pin()
	if !c.cfg.Owner.Matches(pin.Network, pin.Owner) {
		return nil, unavailable
	}
	select {
	case <-ctx.Done():
		return nil, status.FromContextError(ctx.Err()).Err()
	case c.commits <- struct{}{}:
	}
	defer func() { <-c.commits }()
	c.mu.Lock()
	draining := c.draining
	c.mu.Unlock()
	if draining {
		return nil, unavailable
	}
	var digest [32]byte
	if choice.Standby != nil {
		members := [4]routing.SelectionMember{choice.Members[0], choice.Members[1], choice.Members[2], *choice.Standby}
		digest, err = c.cfg.State.LockHandover(ctx, caller, req.DeploymentId, choice.Release, req.PlanApproval, members)
	} else {
		digest, err = c.cfg.State.LockPlacement(ctx, caller, req.DeploymentId, choice.Release, req.PlanApproval, choice.Members)
	}
	switch {
	case errors.Is(err, storage.ErrIntentConflict):
		return nil, status.Error(codes.AlreadyExists, "placement conflicts with existing state")
	case ctx.Err() != nil:
		return nil, status.FromContextError(ctx.Err()).Err()
	case err != nil || digest != choice.Digest:
		return nil, unavailable
	}
	return &v1.LockPlacementResponse{RequestId: req.Header.RequestId, Generation: req.Generation, DeploymentId: req.DeploymentId, SelectionSha256: digest[:]}, nil
}

// Serialize admission with drain. Release the lifecycle gate before any
// durable checks or peer calls so drain can cancel an active reservation.
func (c *control) beginReservation(ctx context.Context, op *placementReservation) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case c.commits <- struct{}{}:
	}
	defer func() { <-c.commits }()
	c.mu.Lock()
	defer c.mu.Unlock()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-c.halt:
		return unavailable
	default:
	}
	if c.draining {
		return unavailable
	}
	if c.reservation != nil {
		return full
	}
	c.reservation = op
	return nil
}

// Only lifecycle shutdown cancels unconditionally. A deployment cancellation
// must have committed under the same authenticated caller first.
func (c *control) cancelReservation(caller, deployment string) {
	c.mu.Lock()
	op := c.reservation
	if op == nil || (caller != "" || deployment != "") && (caller != op.caller || deployment != op.deployment) {
		c.mu.Unlock()
		return
	}
	op.canceled = true
	c.mu.Unlock()
	op.cancel()
}

// Reserve, prepare and commit each occupy the requester's single slot.
// No lifecycle lock is held during verification, storage or peer traffic.
func (c *control) runPlacement(ctx context.Context, caller, deployment string, action func(context.Context) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	op := &placementReservation{caller: caller, deployment: deployment, cancel: cancel}
	if err := c.beginReservation(ctx, op); err != nil {
		return err
	}
	err := action(ctx)
	c.mu.Lock()
	c.reservation = nil
	canceled := op.canceled || c.draining
	c.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return status.FromContextError(err).Err()
	}
	if canceled {
		return unavailable
	}
	return err
}

func (c *control) ReservePlacement(ctx context.Context, req *v1.ReservePlacementRequest) (*v1.ReservePlacementResponse, error) {
	// Reject a mismatched profile before the first offer or durable write.
	available := c.cfg.ReservePlacement != nil
	if req.GetStandby() {
		available = c.cfg.ReserveHandover != nil
	}
	caller, err := c.invocationCaller(ctx, req, req.GetGeneration(), available && req.GetStandby() == c.cfg.Handover)
	if err != nil {
		return nil, err
	}
	var receipts [][32]byte
	err = c.runPlacement(ctx, caller, req.DeploymentId, func(ctx context.Context) error {
		var err error
		if req.Standby {
			var pins [4][32]byte
			pins, err = c.cfg.ReserveHandover(ctx, caller, req.DeploymentId, [32]byte(req.SelectionSha256))
			receipts = pins[:]
		} else {
			var pins [3][32]byte
			pins, err = c.cfg.ReservePlacement(ctx, caller, req.DeploymentId, [32]byte(req.SelectionSha256))
			receipts = pins[:]
		}
		if errors.Is(err, placement.ErrOfferExpired) {
			return status.Error(codes.OutOfRange, "unconfirmed offer expired")
		}
		if err != nil {
			return unavailable
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	reply := &v1.ReservePlacementResponse{
		RequestId: req.Header.RequestId, Generation: req.Generation, DeploymentId: req.DeploymentId,
		SelectionSha256: req.SelectionSha256,
	}
	for i := range receipts {
		reply.ReceiptSha256 = append(reply.ReceiptSha256, receipts[i][:])
	}
	if rpc.CheckReservation(req, reply) != nil {
		return nil, unavailable
	}
	return reply, nil
}

func (c *control) PrepareLaunch(ctx context.Context, req *v1.PrepareLaunchRequest) (*v1.PrepareLaunchResponse, error) {
	caller, err := c.invocationCaller(ctx, req, req.GetGeneration(), c.cfg.PrepareLaunch != nil && req.GetStandby() == c.cfg.Handover)
	if err != nil {
		return nil, err
	}
	selection := [32]byte(req.SelectionSha256)
	var reply *v1.PrepareLaunchResponse
	err = c.runPlacement(ctx, caller, req.DeploymentId, func(ctx context.Context) error {
		activation, packet, err := c.cfg.PrepareLaunch(ctx, caller, req.DeploymentId, selection)
		if err != nil || ctx.Err() != nil {
			return unavailable
		}
		reply = &v1.PrepareLaunchResponse{
			RequestId: req.Header.RequestId, Generation: req.Generation, DeploymentId: req.DeploymentId,
			SelectionSha256: req.SelectionSha256, ActivationSha256: activation[:], Packet: packet,
		}
		if rpc.CheckPreparedLaunch(req, reply) != nil {
			return unavailable
		}
		inspect := routing.InspectLaunchPacket
		if req.Standby {
			inspect = routing.InspectHandoverPacket
		}
		if _, err := inspect(packet, req.DeploymentId, selection, activation, c.auth.now()); err != nil {
			return unavailable
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return reply, nil
}

func (c *control) CommitLaunch(ctx context.Context, req *v1.CommitLaunchRequest) (*v1.CommitLaunchResponse, error) {
	caller, err := c.invocationCaller(ctx, req, req.GetGeneration(), c.cfg.CommitLaunch != nil && req.GetStandby() == c.cfg.Handover)
	if err != nil {
		return nil, err
	}
	selection, activation := [32]byte(req.SelectionSha256), [32]byte(req.ActivationSha256)
	digest := sha256.Sum256(req.ActivationApproval)
	reply := &v1.CommitLaunchResponse{
		RequestId: req.Header.RequestId, Generation: req.Generation, DeploymentId: req.DeploymentId,
		SelectionSha256: req.SelectionSha256, ActivationSha256: req.ActivationSha256, ApprovalSha256: digest[:],
	}
	if rpc.CheckCommittedLaunch(req, reply) != nil {
		return nil, invalid
	}
	err = c.runPlacement(ctx, caller, req.DeploymentId, func(ctx context.Context) error {
		verify := routing.CheckLaunchApproval
		if req.Standby {
			verify = routing.CheckHandoverApproval
		}
		if verify(req.ActivationApproval, req.DeploymentId, selection, activation, c.auth.now()) != nil {
			return invalid
		}
		if ctx.Err() != nil || c.cfg.CommitLaunch(ctx, caller, req.DeploymentId, selection, activation, bytes.Clone(req.ActivationApproval)) != nil {
			return unavailable
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return reply, nil
}
