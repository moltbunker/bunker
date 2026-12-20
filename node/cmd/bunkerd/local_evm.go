//go:build (darwin && arm64 && cgo) || linux

package main

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/chain/base"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/settlement"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// An expired term cannot be extended. Stop every placement, including
// when the daemon has just returned after the prepaid period ended.
// Never infer expiry from an unreachable chain or a missing receipt.
func (h *agentHost) watchPaidTerms() {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-h.life.Done():
			return
		case <-tick.C:
		}
		var agents []*hostedAgent
		h.mu.Lock()
		for _, a := range h.agents {
			if a.place != nil && a.signed {
				agents = append(agents, a)
			}
		}
		h.mu.Unlock()
		for _, a := range agents {
			if h.life.Err() != nil {
				return
			}
			if _, err := os.Lstat(filepath.Join(a.dir, agentWishFile)); err != nil {
				continue
			}
			ctx, cancel := context.WithTimeout(h.life, 12*time.Second)
			if h.claim(ctx, a) == nil {
				before := time.Now()
				result, err := h.net.payments.Execute(ctx, settlement.Request{Action: "monitor", Agent: a.id, Release: a.release})
				if err == nil && result.Expired() {
					// Keep the wish until every host has stopped. The start
					// gate refuses an expired escrow after an owner restart,
					// and this monitor then retries pending acknowledgements.
					if h.stopRun(ctx, a) == nil && h.net.all(ctx, a.place.Nodes, placeStop, agentMessage{Agent: a.id}) && dropWish(a.dir) == nil {
						h.note(a, v1.AgentEvent_KIND_STOPPED, 0, false)
					}
				} else if err == nil && h.recordPaid(ctx, a, result, before, false) != nil {
					h.log.Warn("paid deadline could not be refreshed", "agent", a.record.ID[:16])
				}
				<-a.change
			}
			cancel()
		}
	}
}

func (h *agentHost) paymentGate(ctx context.Context, a *hostedAgent, action string) error {
	if h.net.payments == nil {
		return nil
	}
	before := time.Now()
	result, err := h.net.payments.Execute(ctx, settlement.Request{Action: action, Agent: a.id, Release: a.release, Expires: a.record.Expires})
	if err != nil || (action == "activate" || action == "start") && h.recordPaid(ctx, a, result, before, false) != nil {
		return api.ErrAgentState
	}
	return nil
}

// Lifecycle and payment requests take the same per-agent change slot. A
// refund cannot race a restart, or a fresh enrollment race a removal.
func (h *agentHost) localPayment(ctx context.Context, q *v1.LocalPaymentRequest) (*v1.LocalPaymentReply, error) {
	if h.net.payments != nil && len(q.Agent) == 0 {
		req := settlement.Request{Action: q.Action}
		if len(q.Signature) != 0 {
			req.Signature = "0x" + hex.EncodeToString(q.Signature)
		}
		if len(q.PermitSignature) != 0 {
			req.PermitSignature = "0x" + hex.EncodeToString(q.PermitSignature)
		}
		return h.paymentReply(ctx, nil, q, req)
	}
	if h.net.payments == nil || len(q.Agent) != 32 || len(q.Release) != 32 {
		return nil, status.Error(codes.InvalidArgument, "payment")
	}
	a, err := h.find([32]byte(q.Agent), [32]byte(q.Release))
	if err != nil {
		return nil, status.Error(codes.NotFound, "release")
	}
	if err = h.claim(ctx, a); err != nil {
		return nil, status.Error(codes.Unavailable, "busy")
	}
	defer func() { <-a.change }()
	if a.place == nil {
		return nil, status.Error(codes.FailedPrecondition, "placement")
	}
	// Older placements have no provider-side ceiling. Leave status and
	// refunds available but never collect another payment for them.
	if !a.place.Paid && q.Action != "status" && q.Action != "refund" && !(q.Action == "prepare" && q.Purpose == "refund") {
		return nil, status.Error(codes.FailedPrecondition, "placement")
	}
	h.mu.Lock()
	draft, stopped := !a.signed, a.run == nil
	h.mu.Unlock()
	if q.Action == "refund" && stopped && !draft && time.Now().Unix() < a.record.Expires {
		// After a crash the local supervisor may be absent while the providers
		// are still running. Require acknowledgement from every assigned host.
		if !h.net.all(ctx, a.place.Nodes, placeStop, agentMessage{Agent: a.id}) || dropWish(a.dir) != nil {
			return nil, status.Error(codes.FailedPrecondition, "stop")
		}
	}
	return h.paymentReply(ctx, a, q, settlement.Request{Action: q.Action, Purpose: q.Purpose, Agent: a.id, Release: a.release, Hours: q.Hours, MaxWei: q.MaxWei, Expires: a.record.Expires, Draft: draft, Stopped: stopped})
}

func (h *agentHost) paymentReply(ctx context.Context, a *hostedAgent, q *v1.LocalPaymentRequest, req settlement.Request) (*v1.LocalPaymentReply, error) {
	before := time.Now()
	r, err := h.net.payments.Execute(ctx, req)
	if err != nil {
		switch {
		case errors.Is(err, settlement.ErrPairing), errors.Is(err, base.ErrSignature):
			return nil, status.Error(codes.PermissionDenied, "approval")
		case errors.Is(err, base.ErrSponsorGas):
			return nil, status.Error(codes.FailedPrecondition, "sponsor unavailable")
		case errors.Is(err, settlement.ErrLimit):
			return nil, status.Error(codes.ResourceExhausted, "limit")
		case errors.Is(err, settlement.ErrState), errors.Is(err, base.ErrCall):
			return nil, status.Error(codes.FailedPrecondition, "state")
		case errors.Is(err, base.ErrConflict):
			return nil, status.Error(codes.AlreadyExists, "conflict")
		default:
			return nil, status.Error(codes.Unavailable, "chain")
		}
	}
	if q.Action == "extend" && h.recordPaid(ctx, a, r, before, true) != nil {
		return nil, status.Error(codes.Unavailable, "extension delivery")
	}
	s := r.Summary
	hours := uint32(s.Hours)
	if q.Action == "status" || q.Action == "quote" {
		r.TxHash = ""
	}
	if q.Action == "quote" || q.Action == "prepare" && q.Hours != 0 {
		hours = q.Hours
	}
	return &v1.LocalPaymentReply{Action: q.Action, Agent: hex.EncodeToString(q.Agent), Release: hex.EncodeToString(q.Release),
		Sponsor: r.Sponsor, Paired: r.Paired, Decision: r.Decision, Digest: r.Digest, PermitDigest: r.PermitDigest,
		Hours: hours, State: [...]string{"missing", "funded", "active", "refunded"}[s.Status], BalanceWei: r.Balance, AllowanceWei: r.Allowance,
		CostWei: r.Cost, DepositedWei: s.Deposited, SpentWei: s.Spent, RefundedWei: s.Refunded, Payer: r.Payer, Token: r.Token, Escrow: r.Escrow, TxHash: r.TxHash, ChainId: 31337}, nil
}
