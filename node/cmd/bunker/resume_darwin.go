//go:build darwin && arm64 && cgo && builder_vm

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	pb "bunker.local/node/internal/rpc/controlv1"
	"github.com/spf13/cobra"
)

func resumeCommand(p *product) *cobra.Command {
	var vault string
	cmd := &cobra.Command{
		Use: "resume AGENT_ID", GroupID: groupAgents, Args: cobra.ExactArgs(1),
		Short:   "Finish signing an existing deployment",
		Example: "bunker resume AGENT_ID\tReview a prepared or ready release using its full ID",
		Long:    "Use the full agent ID from bunker ls --json. Review any remaining signatures in the owner window. The release keeps its original expiry. This command never starts a stopped agent.",
		RunE: func(cmd *cobra.Command, args []string) error {
			var id [32]byte
			if !decodePin(args[0], &id) {
				return errors.New("use the full agent ID from bunker ls --json")
			}
			c := p.control()
			if err := c.ensure(cmd.Context()); err != nil {
				return err
			}
			a, err := c.resume(cmd.Context(), id, vault, func(text string) { p.say(cmd, text) })
			if err != nil {
				return err
			}
			if p.json {
				return p.emit(cmd, viewAgents([]*pb.Agent{a}, time.Now())[0])
			}
			writeDetail(cmd.OutOrStdout(), p.look(cmd.OutOrStdout()), a, time.Now())
			return nil
		},
	}
	cmd.Flags().StringVar(&vault, "vault", "", "Existing owner.vault for this agent")
	return cmd
}

func sameDeployment(a, b *pb.Agent) bool {
	return a != nil && b != nil && bytes.Equal(a.Id, b.Id) && bytes.Equal(a.Release, b.Release) &&
		bytes.Equal(a.Component, b.Component) && bytes.Equal(a.Owner, b.Owner) &&
		a.CreatedUnix == b.CreatedUnix && a.ExpiresUnix == b.ExpiresUnix
}

// Each decision is scoped to the original record. Re-reading a completed
// activation is harmless, including when a previous response was lost.
func (c agentControl) resume(ctx context.Context, id [32]byte, vault string, say func(string)) (*pb.Agent, error) {
	first, err := c.get(ctx, id)
	if err != nil {
		return nil, err
	}
	live := func(a *pb.Agent) bool {
		return sameDeployment(first, a) && a.State != pb.Agent_STATE_EXPIRED && a.ExpiresUnix > uint64(time.Now().Unix())
	}
	if !live(first) {
		return nil, errAgentState
	}
	if len(first.Activation) != 0 {
		return first, nil
	}
	if first.State == pb.Agent_STATE_STOPPED {
		return nil, errors.New("this agent is stopped. Start it before you resume signing")
	}
	if vault == "" {
		home, err := os.UserHomeDir()
		if err != nil || !filepath.IsAbs(home) || c.dir != defaultProfile() {
			return nil, errors.New("choose the existing owner.vault with --vault")
		}
		vault = filepath.Join(home, ".bunker-owner", "owner.vault")
	}
	terms, err := c.deploymentTerms(ctx, &pb.DeploymentTermsRequest{Scope: "existing", Agent: first.Id, Release: first.Release})
	if err != nil {
		return nil, err
	}
	if first.ExpiresUnix-first.CreatedUnix != uint64(terms.Seconds) {
		return nil, errAgentState
	}
	say(fmt.Sprintf("Review %s for %s. This release expires %s.\nMemory per clone %d bytes\nOwner %x\nComponent SHA-256 %x\nRelease SHA-256 %x",
		first.Name, strings.Join(first.Routes, ", "), time.Unix(int64(first.ExpiresUnix), 0).Format(time.RFC3339),
		terms.MemoryBytes, first.Owner, first.Component, first.Release))
	owner, err := c.openOwner(ctx, pb.OpenOwnerRequest_ACTION_OPEN, vault)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(owner[:], first.Owner) {
		return nil, errors.New("the selected vault belongs to a different owner")
	}
	a, err := c.get(ctx, id)
	if err != nil {
		return nil, err
	}
	if !live(a) {
		return nil, errAgentState
	}
	if len(a.Activation) != 0 {
		return a, nil
	}
	if a.State == pb.Agent_STATE_PREPARED {
		say("Review the original release in the owner window.")
		a, err = c.approveOwner(ctx, a, a.Component, false)
		if err != nil {
			return nil, err
		}
		if !live(a) {
			return nil, errAgentState
		}
		if len(a.Activation) != 0 {
			return a, nil
		}
	}
	if a.State == pb.Agent_STATE_STARTING || a.State == pb.Agent_STATE_DEGRADED {
		wait, cancel := cloneStartupContext(ctx, a.ExpiresUnix, 0)
		defer cancel()
		a, err = c.until(wait, id, pb.Agent_STATE_READY)
		if err != nil {
			return nil, err
		}
	}
	if !live(a) || a.State != pb.Agent_STATE_READY {
		return nil, errAgentState
	}
	for _, slot := range a.Clones {
		if slot.Replacement {
			return nil, errAgentState
		}
	}
	proof, err := c.prove(ctx, a.Id, a.Release)
	if err != nil {
		return nil, err
	}
	if !live(a) {
		return nil, errAgentState
	}
	say(fmt.Sprintf("Review activation SHA-256 %x in the owner window.", proof.Activation))
	a, err = c.approveOwner(ctx, a, proof.Activation, true)
	if err != nil {
		return nil, err
	}
	if !live(a) || len(a.Activation) == 0 {
		return nil, errAgentState
	}
	// Activation is durable before all three workers begin serving.
	// As in a fresh deployment, wait for the serving snapshot.
	serve, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	serving, err := c.until(serve, id, pb.Agent_STATE_SERVING)
	if err != nil {
		return nil, err
	}
	if !live(serving) || !bytes.Equal(serving.Activation, a.Activation) {
		return nil, errAgentState
	}
	return serving, nil
}
