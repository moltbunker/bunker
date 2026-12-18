//go:build darwin || linux

// Package placement checks the operator's public selection without opening a
// socket or modifying local trust. The daemon must authenticate the operator,
// match the independently configured owner and bind the local requester.
package placement

import (
	"context"
	"errors"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/p2p/loopback"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
)

var ErrInvalid = errors.New("invalid paper placement")

// ErrOfferExpired means the requester failed to recover a signed receipt
// and the original offer can no longer support a first acceptance.
var ErrOfferExpired = errors.New("reservation offer expired without a confirmed receipt")

type Selection struct {
	Release release.Verified
	Members [3]routing.SelectionMember
	Standby *routing.SelectionMember
	Digest  [32]byte
}

// Verify reconstructs all resource limits and the requester from a closed
// profile. No input can substitute cheaper limits or extend the release.
func Verify(ctx context.Context, req *v1.LockPlacementRequest, now time.Time) (Selection, error) {
	if err := ctx.Err(); err != nil {
		return Selection{}, err
	}
	// CheckRequest requires usable intervals on either side of a handover.
	// Only the storage transaction can distinguish a new lock, which also
	// needs time remaining for issuance, from an exact retry.
	if req == nil || rpc.CheckRequest(req) != nil || !now.Before(time.UnixMilli(req.EndMs)) ||
		req.HandoverMs != 0 && !now.Before(time.UnixMilli(req.HandoverMs)) {
		return Selection{}, ErrInvalid
	}
	plan, err := manifest.ParseYAML(req.ManifestYaml)
	if err != nil {
		return Selection{}, ErrInvalid
	}
	pin := release.Pin{Network: plan.Network.Alias, Owner: [32]byte(req.Owner), Agent: [32]byte(req.Agent), Digest: [32]byte(req.ReleaseSha256), Generation: req.ReleaseGeneration}
	v, err := release.Verify(ctx, plan, pin, req.ReleaseApproval, now)
	if err != nil {
		return Selection{}, ErrInvalid
	}
	until, err := records.PlanExpiry(req.PlanApproval, pin.Owner[:], pin.Network, v.PlanDigest(), now)
	if err != nil || req.StartMs/1000 >= until || req.HandoverMs/1000 >= until {
		return Selection{}, ErrInvalid
	}
	var members [4]routing.SelectionMember
	used := map[string]bool{}
	for i, m := range req.Members {
		ep, err := loopback.Commitment(pin.Network, m.Provider, m.Addresses)
		if err != nil {
			return Selection{}, ErrInvalid
		}
		for _, addr := range m.Addresses {
			if used[addr] {
				return Selection{}, ErrInvalid
			}
			used[addr] = true
		}
		members[i] = routing.SelectionMember{Endpoint: ep, Slot: peer.LeaseSlot{
			Network: pin.Network, Provider: [32]byte(m.Provider), Requester: [32]byte(req.Members[0].Provider), Agent: pin.Agent, Release: pin.Digest,
			Deployment: req.DeploymentId, Job: m.Job, ID: m.Lease, Slot: uint32(i + 1), Generation: pin.Generation, StartsMS: req.StartMs, EndsMS: req.EndMs,
			Limits: v.Limits(), WorkerMemoryBytes: 512 << 20, StorageBytes: 4 << 20, TrafficBytesPerSecond: 1 << 20, Privacy: "public", Cancellation: peer.ReleaseRule,
		}}
	}
	result := Selection{Release: v}
	if req.HandoverMs != 0 {
		// A and D share the first serving slot. B and C cover both windows.
		members[0].Slot.EndsMS = req.HandoverMs
		members[3].Slot.Slot, members[3].Slot.StartsMS = 1, req.HandoverMs
		result.Standby = &members[3]
		result.Digest, err = routing.SelectHandover(v, req.DeploymentId, members)
	} else {
		result.Digest, err = routing.SelectPlacement(v, req.DeploymentId, [3]routing.SelectionMember(members[:3]))
	}
	copy(result.Members[:], members[:3])
	if err != nil {
		return Selection{}, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return Selection{}, err
	}
	return result, nil
}
