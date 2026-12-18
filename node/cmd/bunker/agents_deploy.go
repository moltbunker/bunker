package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"bunker.local/node/internal/api"
	pb "bunker.local/node/internal/rpc/controlv1"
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

// The most memory an agent may use in each tier.
var tierMemory = map[string]uint64{"minimal": 512 << 20, "standard": 1 << 30, "performance": 4 << 30}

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
