package api

import (
	"bytes"
	"context"

	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// TrialDeploymentTerms also serves the daemon's restricted coding agents.
// This fixed trial cannot be upgraded by choosing different request fields.
func TrialDeploymentTerms() (seconds uint32, memory uint64) {
	return rpc.TrialSeconds, rpc.MinimalMemory
}

type deploymentTermsHost interface {
	ExistingDeploymentTerms(context.Context, [32]byte, [32]byte) (seconds uint32, memory uint64, err error)
}

type deploymentDraftHost interface {
	ExistingDeploymentDraft(context.Context, [32]byte, [32]byte) (seconds uint32, memory uint64, payload []byte, err error)
}

// Only new deployments receive proposals. A resumed release retains its
// original signed or prepared payload, including its original expiry.
func deploymentTerms(q *v1.DeploymentTermsRequest, generation uint64) *v1.DeploymentTermsReply {
	r := &v1.DeploymentTermsReply{RequestId: q.Header.RequestId, Profile: q.Header.Profile,
		Generation: generation, Scope: q.Scope, Tier: q.Tier}
	if r.Tier == "" {
		r.Tier = "minimal"
	}
	r.MemoryBytes = rpc.DeploymentMemory(r.Tier)
	switch {
	case q.Scope == "trial":
		r.Seconds, r.MemoryBytes = TrialDeploymentTerms()
	case q.Minutes != 0:
		r.Seconds = q.Minutes * 60
	case q.Days != 0:
		r.Seconds = q.Days * 86400
	case q.Scope == "legacy":
		r.Seconds = 3600
	default:
		r.Seconds = 30 * 86400
	}
	return r
}

func (c *control) GetDeploymentTerms(ctx context.Context, q *v1.DeploymentTermsRequest) (*v1.DeploymentTermsReply, error) {
	if rpc.CheckRequest(q) != nil || q.Header.Profile != c.auth.profile {
		return nil, denied
	}
	if err := ctx.Err(); err != nil {
		return nil, status.FromContextError(err).Err()
	}
	host, err := c.agents(true)
	if err != nil {
		return nil, err
	}
	r := deploymentTerms(q, c.auth.generation)
	if q.Scope == "existing" {
		r.Tier, r.Agent, r.Release = "", bytes.Clone(q.Agent), bytes.Clone(q.Release)
		id, release := [32]byte(q.Agent), [32]byte(q.Release)
		if q.IncludePayload {
			reader, ok := host.(deploymentDraftHost)
			if !ok {
				return nil, status.Error(codes.Unimplemented, "deployment draft unavailable")
			}
			r.Seconds, r.MemoryBytes, r.ReleasePayload, err = reader.ExistingDeploymentDraft(ctx, id, release)
		} else {
			reader, ok := host.(deploymentTermsHost)
			if !ok {
				return nil, status.Error(codes.Unimplemented, "deployment terms unavailable")
			}
			r.Seconds, r.MemoryBytes, err = reader.ExistingDeploymentTerms(ctx, id, release)
		}
		if err != nil {
			return nil, agentError(ctx, err)
		}
	}
	if c.cfg.LocalPayment != nil {
		r.LocalEvm, r.PricePerSlotWei, r.Sponsored = true, c.cfg.LocalPricePerSlotWei, c.cfg.LocalPaymentSponsored
	}
	if checkDeploymentTermsReply(q, r, c.auth.generation) != nil {
		return nil, unavailable
	}
	return r, nil
}

func checkDeploymentTermsReply(q *v1.DeploymentTermsRequest, r *v1.DeploymentTermsReply, generation uint64) error {
	if rpc.CheckRequest(q) != nil || rpc.CheckDeploymentTermsReply(r) != nil {
		return denied
	}
	if r.RequestId != q.Header.RequestId || r.Profile != q.Header.Profile || r.Generation != generation ||
		r.Scope != q.Scope || !bytes.Equal(r.Agent, q.Agent) || !bytes.Equal(r.Release, q.Release) ||
		q.IncludePayload != (len(r.ReleasePayload) != 0) {
		return denied
	}
	if q.Scope == "existing" {
		return nil
	}
	want := deploymentTerms(q, generation)
	if r.Tier != want.Tier || r.Seconds != want.Seconds || r.MemoryBytes != want.MemoryBytes {
		return denied
	}
	return nil
}
