//go:build darwin || linux

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"bunker.local/node/internal/agentdata"
	"bunker.local/node/internal/api"
	"bunker.local/node/internal/identity/peer"
	pb "bunker.local/node/internal/rpc/controlv1"
)

func storageGrantCommands(p *product) []*cobra.Command {
	makeCommand := func(verb, summary, review string, allow bool) *cobra.Command {
		var vault string
		cmd := &cobra.Command{
			Use: verb + " AGENT", Args: oneName, Short: summary,
			Long:    review + " Review the agent and the new epoch in your terminal. Your owner passphrase is always required.",
			Example: "bunker data " + verb + " prover\t" + summary,
			RunE: func(cmd *cobra.Command, args []string) error {
				return p.changeDataGrant(cmd, args[0], vault, allow)
			},
		}
		cmd.Flags().StringVar(&vault, "vault", "", "Path to the owner's private owner.vault")
		return cmd
	}
	return []*cobra.Command{
		makeCommand("allow", "Share a new agent data key with the hosting nodes",
			"Every hosting node, including the spare, can keep this epoch's key and open data sealed to it.", true),
		makeCommand("seal", "Keep the next agent data key with the owner",
			"Starts a new epoch without sharing its key. Earlier holders may still have the old keys and read earlier data.", false),
	}
}

// A plan never supplies the owner or the agent. Pin both to the selected
// deployment and only ask the signer about the requested transition.
func validDataPlan(a *pb.Agent, plan *pb.AgentDataPlan, allow bool, now uint64) bool {
	if a.DataNodes == 0 || plan == nil || plan.Network != "wasm" || plan.Epoch != a.DataEpoch+1 ||
		plan.IssuedUnix == 0 || plan.IssuedUnix > now || now-plan.IssuedUnix > 300 || allow == (a.DataHolders != 0) {
		return false
	}
	if !allow {
		return plan.Holders == "-"
	}
	if a.DataNodes > agentdata.MaxHolders || len(plan.Holders) != int(a.DataNodes)*64 {
		return false
	}
	var previous string
	for rest := plan.Holders; len(rest) > 0; rest = rest[64:] {
		key := rest[:64]
		raw, err := hex.DecodeString(key)
		if err != nil || key <= previous || hex.EncodeToString(raw) != key || !peer.ValidBox([32]byte(raw), a.Owner) {
			return false
		}
		previous = key
	}
	return true
}

func (p *product) changeDataGrant(cmd *cobra.Command, name, vault string, allow bool) error {
	ctx := cmd.Context()
	c, a, err := p.find(ctx, name)
	if err != nil {
		return err
	}
	if p.reviewOwner != "" && hex.EncodeToString(a.Owner) != p.reviewOwner {
		return errors.New("owner does not match the reviewed deployment")
	}
	if a.DataNodes == 0 {
		return errors.New("data key sharing requires an agent deployed to hosting nodes")
	}
	var plan *pb.AgentDataPlan
	err = c.call(ctx, func(ctx context.Context, client *api.Client) error {
		var err error
		plan, err = client.PlanAgentData(ctx, &pb.AgentDataRequest{Header: client.Header(""), Agent: a.Id, Release: a.Release, Open: allow})
		return err
	})
	if err != nil {
		return err
	}
	if !validDataPlan(a, plan, allow, uint64(time.Now().Unix())) {
		return errors.New("the data key plan does not match the requested change")
	}
	approval, err := storageGrant(cmd, vault, [32]byte(a.Owner), [32]byte(a.Id), plan.Epoch, plan.IssuedUnix, plan.Holders)
	if err != nil {
		return err
	}
	defer clear(approval)
	var out *pb.Agent
	err = c.call(ctx, func(ctx context.Context, client *api.Client) error {
		reply, err := client.ChangeAgent(ctx, &pb.ChangeAgentRequest{
			Header: client.Header(""), Agent: a.Id, Release: a.Release, Change: pb.ChangeAgentRequest_CHANGE_DATA, Approval: approval,
		})
		out = reply.GetAgent()
		return err
	})
	if err != nil {
		return err
	}
	if out == nil || !bytes.Equal(out.Owner, a.Owner) || !bytes.Equal(out.Id, a.Id) || !bytes.Equal(out.Release, a.Release) ||
		out.DataNodes != a.DataNodes || out.DataEpoch != plan.Epoch || out.DataHolders != uint32(len(plan.Holders)/64) {
		return errors.New("the node did not confirm the requested data key change")
	}
	if p.json {
		return p.emit(cmd, map[string]any{"agent": hex.EncodeToString(a.Id), "epoch": out.DataEpoch, "holders": out.DataHolders,
			"nodes": out.DataNodes, "confirmed": out.DataTold, "pending": out.DataNodes - out.DataTold})
	}
	notice := ""
	if out.DataTold < out.DataNodes {
		notice = " The node will retry pending deliveries."
	}
	if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s data key epoch %d · %d hosting nodes authorized · %d/%d confirmed.%s\n",
		a.Name, out.DataEpoch, out.DataHolders, out.DataTold, out.DataNodes, notice); err != nil {
		return errOutput
	}
	return nil
}
