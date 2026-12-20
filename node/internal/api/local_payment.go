package api

import (
	"context"
	"encoding/hex"
	"math/big"
	"strings"

	"bunker.local/node/internal/chain/base"
	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func localPaymentAccess(role, action string) bool {
	return role == "cli" || role == "lifecycle" || role == "desktop" && (action == "balance" || action == "status")
}

func checkLocalPaymentReply(q *v1.LocalPaymentRequest, r *v1.LocalPaymentReply, generation uint64, role string) error {
	if rpc.CheckLocalPaymentReply(r) != nil || r.Generation != generation || r.RequestId != q.Header.RequestId ||
		r.Profile != q.Header.Profile || r.Action != q.Action || r.Agent != hex.EncodeToString(q.Agent) ||
		r.Release != hex.EncodeToString(q.Release) || q.Hours != 0 && q.Hours != r.Hours {
		return denied
	}
	if role == "lifecycle" && r.Sponsor == "" || (r.TypedData != nil) != (role == "lifecycle" && q.Action == "prepare") {
		return denied
	}
	if q.MaxWei != "" {
		limit, ok := new(big.Int).SetString(q.MaxWei, 10)
		cost, _ := new(big.Int).SetString(r.CostWei, 10)
		if !ok || cost.Cmp(limit) > 0 {
			return denied
		}
	}
	if q.Action == "prepare" {
		want := q.Purpose
		if want == "fund" {
			want = "reserve"
		}
		if strings.Split(r.Decision, ":")[7] != want {
			return denied
		}
	}
	return nil
}

func (c *control) LocalPayment(ctx context.Context, q *v1.LocalPaymentRequest) (*v1.LocalPaymentReply, error) {
	caller, _ := ctx.Value(callerKey{}).(string)
	role, _ := ctx.Value(roleKey{}).(string)
	if caller == "" || !localPaymentAccess(role, q.GetAction()) || rpc.CheckRequest(q) != nil || q.Header.Profile != c.auth.profile {
		return nil, denied
	}
	if c.cfg.LocalPayment == nil {
		return nil, status.Error(codes.Unimplemented, "local EVM payments disabled")
	}
	// Check the boot configuration before dispatch. Direct EVM profiles use
	// an unlocked test payer, so refusing only the reply would be too late.
	if role == "lifecycle" && (!c.cfg.DesktopLifecycle || !c.cfg.LocalPaymentSponsored) {
		return nil, denied
	}
	if err := ctx.Err(); err != nil {
		return nil, status.FromContextError(err).Err()
	}
	r, err := c.cfg.LocalPayment(ctx, q)
	if ctx.Err() != nil {
		return nil, status.FromContextError(ctx.Err()).Err()
	}
	if err != nil {
		// Keep adapter details and RPC payloads out of control errors.
		switch code := status.Code(err); code {
		case codes.PermissionDenied, codes.InvalidArgument, codes.FailedPrecondition,
			codes.ResourceExhausted, codes.NotFound, codes.AlreadyExists, codes.Unimplemented:
			return nil, status.Error(code, "local EVM payment refused")
		}
		return nil, unavailable
	}
	if r == nil || r.TypedData != nil || r.PermitTypedData != nil {
		return nil, unavailable
	}
	r.RequestId, r.Profile, r.Generation = q.Header.RequestId, c.auth.profile, c.auth.generation
	if role == "lifecycle" && q.Action == "prepare" {
		r.TypedData, r.PermitTypedData, err = base.TypedData(r.Decision, r.CostWei, r.Digest, r.PermitDigest)
		if err != nil {
			return nil, unavailable
		}
	}
	if checkLocalPaymentReply(q, r, c.auth.generation, role) != nil {
		return nil, unavailable
	}
	return r, nil
}
