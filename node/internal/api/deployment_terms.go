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
	if q.Scope == "existing" {
		reader, ok := host.(deploymentTermsHost)
		if !ok {
			return nil, status.Error(codes.Unimplemented, "deployment terms unavailable")
		}
		seconds, memory, err := reader.ExistingDeploymentTerms(ctx, [32]byte(q.Agent), [32]byte(q.Release))
		if err != nil {
			return nil, agentError(ctx, err)
		}
		r := &v1.DeploymentTermsReply{RequestId: q.Header.RequestId, Profile: q.Header.Profile, Generation: c.auth.generation,
			Scope: q.Scope, Agent: bytes.Clone(q.Agent), Release: bytes.Clone(q.Release), Seconds: seconds, MemoryBytes: memory}
		if rpc.CheckDeploymentTermsReply(r) != nil {
			return nil, unavailable
		}
		return r, nil
	}
	return deploymentTerms(q, c.auth.generation), nil
}

func checkDeploymentTermsReply(q *v1.DeploymentTermsRequest, r *v1.DeploymentTermsReply, generation uint64) error {
	if rpc.CheckRequest(q) != nil || rpc.CheckDeploymentTermsReply(r) != nil {
		return denied
	}
	if r.RequestId != q.Header.RequestId || r.Profile != q.Header.Profile || r.Generation != generation ||
		r.Scope != q.Scope || !bytes.Equal(r.Agent, q.Agent) || !bytes.Equal(r.Release, q.Release) {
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
