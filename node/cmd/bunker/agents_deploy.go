package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/rpc"
	pb "bunker.local/node/internal/rpc/controlv1"
	"github.com/spf13/cobra"
)

func nodeAnswers(ctx context.Context, c agentControl) bool {
	return c.call(ctx, func(ctx context.Context, client *api.Client) error {
		_, err := client.GetStatus(ctx, &pb.StatusRequest{Header: client.Header("")})
		return err
	}) == nil
}

// agentDeployment holds what the owner reviewed. The daemon gets the digests
// and a folder to read, and never the owner's key.
type agentDeployment struct {
	request, name, build      string
	source                    string // one exact GitHub commit, or empty
	component, receipt, owner [32]byte
	input                     []byte
	seconds                   uint32
	memory                    uint64
	size                      int
	// Each clone on its own hosting node instead of all on this computer.
	nodes bool
}

// Send only explicit choices. Never turn an explicitly invalid zero or
// empty flag into permission to use a longer default.
func deploymentOptions(cmd *cobra.Command, scope, tier string, days, minutes uint32) (*pb.DeploymentTermsRequest, error) {
	q := &pb.DeploymentTermsRequest{Header: &pb.Header{}, Scope: scope}
	if cmd.Flags().Changed("tier") {
		if rpc.DeploymentMemory(tier) == 0 {
			return nil, errors.New("choose a tier with --tier: minimal, standard or performance")
		}
		q.Tier = tier
	}
	if cmd.Flags().Changed("days") {
		if days == 0 {
			return nil, errors.New("choose at least one day with --days")
		}
		q.Days = days
	}
	if cmd.Flags().Changed("minutes") {
		if minutes == 0 {
			return nil, errors.New("choose at least one minute with --minutes")
		}
		q.Minutes = minutes
	}
	if rpc.CheckDeploymentTermsRequest(q) != nil {
		if scope == "legacy" {
			return nil, errors.New("use 1 to 60 minutes and at most 1 KiB of test input")
		}
		return nil, errors.New("an agent can run for 1 to 366 days. Choose with --days")
	}
	return q, nil
}

func (c agentControl) deploymentTerms(ctx context.Context, q *pb.DeploymentTermsRequest) (out *pb.DeploymentTermsReply, err error) {
	err = c.call(ctx, func(ctx context.Context, client *api.Client) error {
		q.Header = client.Header("")
		out, err = client.GetDeploymentTerms(ctx, q)
		return err
	})
	return out, err
}

func (c agentControl) prepare(ctx context.Context, d agentDeployment) (out *pb.PreparedAgent, err error) {
	err = c.call(ctx, func(ctx context.Context, client *api.Client) error {
		req := &pb.PrepareAgentRequest{Header: client.Header(d.request), Name: d.name, BuildDir: d.build,
			Component: d.component[:], Receipt: d.receipt[:], Owner: d.owner[:], Input: d.input, Seconds: d.seconds, MemoryBytes: d.memory, Source: d.source}
		if d.nodes {
			req.Placement = pb.PrepareAgentRequest_PLACEMENT_NODES
		}
		out, err = client.PrepareAgent(ctx, req)
		return err
	})
	return out, err
}

func (c agentControl) enroll(ctx context.Context, id, release, approval []byte) (out *pb.Agent, err error) {
	err = c.call(ctx, func(ctx context.Context, client *api.Client) error {
		reply, err := client.EnrollAgent(ctx, &pb.SignedAgentRequest{Header: client.Header(""), Agent: id, Release: release, Approval: approval})
		out = reply.GetAgent()
		return err
	})
	return out, err
}

func (c agentControl) prove(ctx context.Context, id, release []byte) (out *pb.AgentProof, err error) {
	err = c.call(ctx, func(ctx context.Context, client *api.Client) error {
		out, err = client.ProveAgent(ctx, &pb.AgentRequest{Header: client.Header(""), Agent: id, Release: release})
		return err
	})
	return out, err
}

func (c agentControl) activate(ctx context.Context, id, release, approval []byte) (out *pb.Agent, err error) {
	err = c.call(ctx, func(ctx context.Context, client *api.Client) error {
		reply, err := client.ActivateAgent(ctx, &pb.SignedAgentRequest{Header: client.Header(""), Agent: id, Release: release, Approval: approval})
		out = reply.GetAgent()
		return err
	})
	return out, err
}

// until polls for one state. An agent that can no longer get there ends it.
func (c agentControl) until(ctx context.Context, id [32]byte, want pb.Agent_State) (*pb.Agent, error) {
	for {
		a, err := c.get(ctx, id)
		if err != nil {
			return nil, err
		}
		if a.State == want {
			return a, nil
		}
		switch a.State {
		case pb.Agent_STATE_STOPPED, pb.Agent_STATE_EXPIRED, pb.Agent_STATE_PREPARED:
			return nil, errAgentState
		}
		for _, clone := range a.Clones {
			if clone.State == pb.Clone_STATE_FAILED {
				return nil, fmt.Errorf("clone %d could not start%s", clone.Slot, strings.TrimSuffix(problemText(clone.Problem), " unexpectedly"))
			}
		}
		select {
		case <-ctx.Done():
			return nil, errors.New("the clones took too long. Check them with: bunker agents list")
		case <-time.After(500 * time.Millisecond):
		}
	}
}
