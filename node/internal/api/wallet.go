package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"

	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/wallet"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func walletAction(method string) wallet.Action {
	switch method {
	case v1.Control_GetWallet_FullMethodName:
		return wallet.Get
	case v1.Control_QuotePayment_FullMethodName:
		return wallet.Quote
	case v1.Control_RequestPayment_FullMethodName:
		return wallet.Request
	case v1.Control_CancelPayment_FullMethodName:
		return wallet.Cancel
	case v1.Control_SubmitSimulatedPayment_FullMethodName:
		return wallet.Submit
	case v1.Control_SettleSimulatedPayment_FullMethodName:
		return wallet.Settle
	case v1.Control_RefundSimulatedPayment_FullMethodName:
		return wallet.Refund
	case v1.Control_ReorganizeSimulatedPayment_FullMethodName:
		return wallet.Reorg
	case v1.Control_ReconcileSimulatedPayment_FullMethodName:
		return wallet.Reconcile
	}
	return ""
}

// A retry can report a later phase, including a fork or a refund. Never
// accept a snapshot in a phase that cannot follow the requested operation.
func walletResult(action wallet.Action, p *v1.SimulatedPayment) bool {
	if p == nil {
		return false
	}
	switch action {
	case wallet.Request:
		return p.State != "quoted"
	case wallet.Cancel:
		return p.State == "cancelled"
	case wallet.Submit:
		return p.Transaction != ""
	case wallet.Settle:
		return p.State == "confirmed" || p.State == "closed" || p.State == "disputed"
	case wallet.Reorg:
		return p.OrphanedBlockHash != ""
	case wallet.Reconcile:
		return p.OrphanedBlockHash != "" && (p.State == "confirmed" || p.State == "closed")
	}
	return false
}

func checkWalletReply(action wallet.Action, q rpc.ControlRequest, r *v1.WalletSnapshot, generation uint64) error {
	if rpc.CheckWalletSnapshot(r) != nil || r.Generation != generation || r.Profile != q.GetHeader().Profile || r.RequestId != q.GetHeader().RequestId {
		return denied
	}
	p := r.Payment
	switch req := q.(type) {
	case *v1.WalletQuery:
		if req.OperationId == "" || req.OperationId == p.GetOperationId() {
			return nil
		}
	case *v1.WalletQuoteRequest:
		if req.OperationId == p.GetOperationId() && req.Order == p.GetOrder() && req.Hours == p.GetHours() &&
			bytes.Equal(req.SignedOffer, p.GetSignedOffer()) && req.MaxUnits == p.GetMaxUnits() {
			return nil
		}
	case *v1.WalletAction:
		if action == wallet.Submit && (len(req.PayerSignature) != 0) != (len(r.Payer) != 0) {
			return denied
		}
		if walletResult(action, p) && req.OperationId == p.GetOperationId() && bytes.Equal(req.TermsSha256, p.GetTermsSha256()) {
			return nil
		}
	case *v1.WalletRefundRequest:
		if req.OperationId == p.GetOperationId() && bytes.Equal(req.TermsSha256, p.GetTermsSha256()) && p.GetState() == "closed" && p.ServedHours == req.ServedHours {
			return nil
		}
	}
	return denied
}

// Only the CLI may advance the simulator. The desktop credential can
// observe the same public fixture projection, never approve or pay.
func (c *control) walletCall(ctx context.Context, q rpc.ControlRequest, action wallet.Action) (*v1.WalletSnapshot, error) {
	if c.cfg.WalletSimulation == nil {
		return nil, status.Error(codes.Unimplemented, "wallet simulator disabled")
	}
	caller, _ := ctx.Value(callerKey{}).(string)
	role, _ := ctx.Value(roleKey{}).(string)
	if caller == "" || role != "cli" && !(role == "desktop" && action == wallet.Get) || rpc.CheckRequest(q) != nil || q.GetHeader().Profile != c.auth.profile {
		return nil, denied
	}
	cmd := wallet.Command{Action: action}
	var signature []byte
	switch req := q.(type) {
	case *v1.WalletQuery:
		cmd.ID = req.OperationId
	case *v1.WalletQuoteRequest:
		cmd.ID, cmd.Order, cmd.Hours = req.OperationId, req.Order, req.Hours
		cmd.Offer, cmd.MaxUnits = base64.StdEncoding.EncodeToString(req.SignedOffer), req.MaxUnits
	case *v1.WalletAction:
		cmd.ID, cmd.Digest = req.OperationId, [32]byte(req.TermsSha256)
		signature = req.PayerSignature
		defer clear(signature)
	case *v1.WalletRefundRequest:
		cmd.ID, cmd.Digest, cmd.Served = req.OperationId, [32]byte(req.TermsSha256), req.ServedHours
	default:
		return nil, denied
	}
	snapshot, err := c.cfg.WalletSimulation.ExecuteWithApproval(ctx, caller, cmd, signature)
	switch {
	case ctx.Err() != nil:
		return nil, status.FromContextError(ctx.Err()).Err()
	case errors.Is(err, wallet.ErrPayer):
		return nil, status.Error(codes.PermissionDenied, err.Error())
	case errors.Is(err, wallet.ErrInvalid):
		return nil, status.Error(codes.InvalidArgument, err.Error())
	case errors.Is(err, wallet.ErrMissing):
		return nil, status.Error(codes.NotFound, err.Error())
	case errors.Is(err, wallet.ErrConflict):
		return nil, status.Error(codes.AlreadyExists, err.Error())
	case errors.Is(err, wallet.ErrLimit), errors.Is(err, wallet.ErrFunds):
		return nil, status.Error(codes.ResourceExhausted, err.Error())
	case errors.Is(err, wallet.ErrPhase), errors.Is(err, wallet.ErrClock):
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	case err != nil:
		return nil, unavailable
	}
	snapshot.RequestId, snapshot.Generation = q.GetHeader().RequestId, c.auth.generation
	if checkWalletReply(action, q, snapshot, c.auth.generation) != nil {
		return nil, unavailable
	}
	return snapshot, nil
}

func (c *control) GetWallet(ctx context.Context, q *v1.WalletQuery) (*v1.WalletSnapshot, error) {
	return c.walletCall(ctx, q, wallet.Get)
}
func (c *control) QuotePayment(ctx context.Context, q *v1.WalletQuoteRequest) (*v1.WalletSnapshot, error) {
	return c.walletCall(ctx, q, wallet.Quote)
}
func (c *control) RequestPayment(ctx context.Context, q *v1.WalletAction) (*v1.WalletSnapshot, error) {
	return c.walletCall(ctx, q, wallet.Request)
}
func (c *control) CancelPayment(ctx context.Context, q *v1.WalletAction) (*v1.WalletSnapshot, error) {
	return c.walletCall(ctx, q, wallet.Cancel)
}
func (c *control) SubmitSimulatedPayment(ctx context.Context, q *v1.WalletAction) (*v1.WalletSnapshot, error) {
	return c.walletCall(ctx, q, wallet.Submit)
}
func (c *control) SettleSimulatedPayment(ctx context.Context, q *v1.WalletAction) (*v1.WalletSnapshot, error) {
	return c.walletCall(ctx, q, wallet.Settle)
}
func (c *control) RefundSimulatedPayment(ctx context.Context, q *v1.WalletRefundRequest) (*v1.WalletSnapshot, error) {
	return c.walletCall(ctx, q, wallet.Refund)
}

func (c *control) ReorganizeSimulatedPayment(ctx context.Context, q *v1.WalletAction) (*v1.WalletSnapshot, error) {
	return c.walletCall(ctx, q, wallet.Reorg)
}
func (c *control) ReconcileSimulatedPayment(ctx context.Context, q *v1.WalletAction) (*v1.WalletSnapshot, error) {
	return c.walletCall(ctx, q, wallet.Reconcile)
}
