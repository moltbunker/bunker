package main

import (
	"context"
	"errors"
	"math"
	"time"

	"bunker.local/node/internal/p2p"
	v1 "bunker.local/node/internal/rpc/controlv1"
	worker "bunker.local/node/internal/runtime"
	"bunker.local/node/internal/runtime/paper"
	"bunker.local/node/internal/storage"
	"bunker.local/node/internal/workflow"
)

var errReview = errors.New("node review unavailable")

// Reads are local observations from independent sources. No network probe,
// workload action, signing or external lookup is needed to produce the view.
func nodeReview(store *storage.Store, host *p2p.Host, local paper.Service, provider *providerSession, flows *workflow.Service) func(context.Context) (*v1.NodeReview, error) {
	var replica *worker.PaperReplica
	if provider != nil {
		replica = provider.replica
	}
	return func(parent context.Context) (*v1.NodeReview, error) {
		if err := parent.Err(); err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(parent, 2*time.Second)
		defer cancel()
		if host == nil || store == nil {
			return nil, errReview
		}
		history, err := store.ReleaseHistory(ctx)
		if err != nil {
			return nil, errReview
		}
		result := &v1.NodeReview{Agents: history.Agents}
		for _, event := range history.Entries {
			result.Releases = append(result.Releases, &v1.ReleaseEvent{Network: event.Network, Agent: event.Agent[:], Generation: event.Generation, Digest: event.Digest[:], Kind: event.Kind})
		}
		if flows != nil {
			review, err := flows.Review(ctx)
			if err != nil {
				return nil, errReview
			}
			for _, grant := range review.Grants {
				result.Grants = append(result.Grants, &v1.GrantStatus{Binding: grant.Binding, State: grant.State, Expires: grant.Expires})
			}
			result.Pending, result.Queued, result.Uncertain, result.Completed = review.Pending, review.Queued, review.Uncertain, review.Completed
		}
		stats := host.Stats()
		if stats.Connections < 0 || uint64(stats.Connections) > math.MaxUint32 {
			return nil, errReview
		}
		result.NetworkEnabled, result.Connections = stats.Enabled, uint32(stats.Connections)
		result.Rejected, result.Failed = stats.Rejected, stats.Failed
		result.PaperEnabled, result.Strikes, result.Quarantined = worker.PaperHealth(local, replica)
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return result, nil
	}
}
