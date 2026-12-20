package rpc

import (
	"crypto/sha256"

	v1 "bunker.local/node/internal/rpc/controlv1"
)

const (
	MinimalMemory = 512 << 20
	TrialSeconds  = 15 * 60
)

// DeploymentMemory is the exact per-clone memory of a named proposal.
// Empty means the requester did not select a tier.
func DeploymentMemory(tier string) uint64 {
	switch tier {
	case "minimal":
		return MinimalMemory
	case "standard":
		return 1 << 30
	case "performance":
		return 4 << 30
	}
	return 0
}

func CheckDeploymentTermsRequest(q *v1.DeploymentTermsRequest) error {
	if q == nil || !validControlProof(q.Header) || q.Tier != "" && DeploymentMemory(q.Tier) == 0 {
		return ErrControl
	}
	if q.Scope == "existing" {
		if !validCommitment(q.Agent) || !validCommitment(q.Release) || q.Tier != "" || q.Days != 0 || q.Minutes != 0 {
			return ErrControl
		}
		return nil
	}
	if q.IncludePayload || len(q.Agent) != 0 || len(q.Release) != 0 {
		return ErrControl
	}
	switch q.Scope {
	case "deploy":
		if q.Days > maxAgentSeconds/86400 || q.Minutes > maxAgentSeconds/60 || q.Days != 0 && q.Minutes != 0 {
			return ErrControl
		}
	case "legacy":
		if q.Days != 0 || q.Minutes > 60 {
			return ErrControl
		}
	case "trial":
		if q.Tier != "" || q.Days != 0 || q.Minutes != 0 {
			return ErrControl
		}
	default:
		return ErrControl
	}
	return nil
}

func CheckDeploymentTermsReply(r *v1.DeploymentTermsReply) error {
	if r == nil || r.Generation == 0 || len(r.Profile) > 64 || !identifier.MatchString(r.Profile) ||
		len(r.RequestId) > 128 || !identifier.MatchString(r.RequestId) ||
		r.MemoryBytes == 0 || r.MemoryBytes > maxAgentMemory || r.MemoryBytes%(64<<10) != 0 ||
		r.Seconds == 0 || r.Seconds > maxAgentSeconds ||
		r.LocalEvm && !ValidLocalPaymentLimit(r.PricePerSlotWei) ||
		!r.LocalEvm && (r.PricePerSlotWei != "" || r.Sponsored) {
		return ErrControl
	}
	// Historical payloads can use exact seconds and page-aligned memory
	// that do not match any current preset. Never round them to a tier.
	if r.Scope == "existing" {
		if !validCommitment(r.Agent) || !validCommitment(r.Release) || r.Tier != "" ||
			len(r.ReleasePayload) > 8192 || len(r.ReleasePayload) > 0 && sha256.Sum256(r.ReleasePayload) != [32]byte(r.Release) {
			return ErrControl
		}
		return nil
	}
	if len(r.ReleasePayload) != 0 || len(r.Agent) != 0 || len(r.Release) != 0 || r.Seconds%60 != 0 || r.MemoryBytes != DeploymentMemory(r.Tier) {
		return ErrControl
	}
	switch r.Scope {
	case "deploy":
	case "legacy":
		if r.Seconds > 3600 {
			return ErrControl
		}
	case "trial":
		if r.Seconds != TrialSeconds || r.MemoryBytes != MinimalMemory {
			return ErrControl
		}
	default:
		return ErrControl
	}
	return nil
}
