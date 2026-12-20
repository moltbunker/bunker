package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/records"
	pb "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/runtime"
	"bunker.local/node/internal/wasmapp"
	"github.com/spf13/cobra"
)

func linuxResumeCommand(p *product) *cobra.Command {
	var vault, release string
	cmd := &cobra.Command{
		Use: "resume AGENT_ID", GroupID: groupAgents, Args: cobra.ExactArgs(1),
		Short:   "Finish signing an existing deployment",
		Long:    "Review the original release and any remaining approvals in your terminal. Resume keeps the original expiry. It never funds a deployment or restarts a stopped agent.",
		Example: "bunker resume AGENT_ID\tUse the full ID from bunker ls --json",
		RunE: func(cmd *cobra.Command, args []string) error {
			var id, digest [32]byte
			if !decodePin(args[0], &id) || release != "" && !decodePin(release, &digest) {
				return errors.New("use the full agent ID and optional release digest from bunker ls --json")
			}
			c := p.control()
			if err := c.ensure(cmd.Context()); err != nil {
				return err
			}
			a, err := c.get(cmd.Context(), id)
			if err != nil {
				return err
			}
			if release != "" && !bytes.Equal(a.Release, digest[:]) {
				return errors.New("the release differs from --release")
			}
			return linuxFinish(cmd, p, a, vault)
		},
	}
	cmd.Flags().StringVar(&vault, "vault", linuxDefaultVault(), "Encrypted owner.vault in its own private folder")
	bindUniqueString(cmd, "release", "Expected SHA-256 of the prepared release", &release)
	return cmd
}

func linuxReviewText(a *pb.Agent, r wasmapp.Release, activation []byte, funding string) string {
	var s strings.Builder
	fmt.Fprintf(&s, "\nOwner %x\nAgent %s · %x\nRelease SHA-256 %x\nComponent SHA-256 %x\nReceipt SHA-256 %x\n",
		r.Owner, a.Name, r.Agent, a.Release, r.Component, r.Receipt)
	fmt.Fprintf(&s, "Public routes %s · %d bytes per clone · expires %s\nPublic test input %+q\nExpected reply SHA-256 %x\n",
		strings.Join(r.Routes, ", "), r.Memory, time.Unix(r.Expires, 0).UTC().Format(time.RFC3339), r.Probe, r.Expected)
	for i, addr := range r.Endpoints {
		fmt.Fprintf(&s, "Clone %d at %s", i+1, addr)
		if spare, ok := r.SpareFor(uint64(i + 1)); ok {
			fmt.Fprintf(&s, " · spare at %s", spare.Endpoint)
		}
		s.WriteByte('\n')
	}
	fmt.Fprintln(&s, funding)
	if activation == nil {
		s.WriteString("Enter your passphrase to sign this public release and start the clones. Ctrl-C cancels.")
	} else {
		fmt.Fprintf(&s, "Activation SHA-256 %x\nThree fresh provider proofs verified. Enter your passphrase to sign activation and serve requests. Ctrl-C cancels.", activation)
	}
	return s.String()
}

func linuxFunding(ctx context.Context, c agentControl, a *pb.Agent, terms *pb.DeploymentTermsReply) (string, error) {
	if !terms.LocalEvm {
		return hostingCost(terms, hostingHours(terms))
	}
	var payment *pb.LocalPaymentReply
	err := c.call(ctx, func(ctx context.Context, client *api.Client) error {
		var err error
		payment, err = client.LocalPayment(ctx, &pb.LocalPaymentRequest{Header: client.Header(""), Action: "status", Agent: a.Id, Release: a.Release})
		return err
	})
	if err != nil || payment.GetState() != "funded" && payment.GetState() != "active" {
		return "", fmt.Errorf("cannot confirm escrow funding. Check bunker wallet evm status %x --release %x before signing", a.Id, a.Release)
	}
	return fmt.Sprintf("Local EVM escrow %s · %d hours · %s BUNKER base units deposited", payment.State, payment.Hours, payment.DepositedWei), nil
}

func linuxFinish(cmd *cobra.Command, p *product, a *pb.Agent, vault string) error {
	ctx, c := cmd.Context(), p.control()
	if a.State == pb.Agent_STATE_EXPIRED || a.ExpiresUnix <= uint64(time.Now().Unix()) {
		return errAgentState
	}
	if len(a.Activation) != 0 {
		return linuxDeploymentResult(cmd, p, a)
	}
	if a.State == pb.Agent_STATE_STOPPED {
		return errors.New("this agent is stopped. Start it before you resume signing")
	}
	id, digest := [32]byte(a.Id), [32]byte(a.Release)
	terms, err := c.deploymentTerms(ctx, &pb.DeploymentTermsRequest{Scope: "existing", Agent: id[:], Release: digest[:], IncludePayload: true})
	if err != nil {
		return err
	}
	r, err := originalRelease(a, terms, time.Now())
	if err != nil {
		return err
	}
	funding, err := linuxFunding(ctx, c, a, terms)
	if err != nil {
		return err
	}
	if a.State == pb.Agent_STATE_PREPARED {
		signed, err := linuxAuthority(cmd, vault, "approve-wasm", linuxReviewText(a, r, nil, funding),
			buildHex(r.Owner), buildHex(digest), buildHex(r.Component), hex.EncodeToString(terms.ReleasePayload))
		if err != nil {
			return err
		}
		if _, err := wasmapp.VerifyRelease(signed, r.Owner, digest, time.Now()); err != nil {
			return errAgentState
		}
		a, err = c.enroll(ctx, id[:], digest[:], signed)
		if err != nil {
			return err
		}
	}
	if a.State == pb.Agent_STATE_STARTING || a.State == pb.Agent_STATE_DEGRADED {
		wait, cancel := context.WithTimeout(ctx, time.Minute+2*runtime.StartAllowance(int(r.Size)))
		defer cancel()
		a, err = c.until(wait, id, pb.Agent_STATE_READY)
		if err != nil {
			return err
		}
	}
	if _, err := originalRelease(a, terms, time.Now()); err != nil || a.State != pb.Agent_STATE_READY {
		return errAgentState
	}
	for _, clone := range a.Clones {
		if clone.Replacement {
			return errAgentState
		}
	}
	proof, err := c.prove(ctx, id[:], digest[:])
	if err != nil {
		return err
	}
	if err := linuxVerifyProof(r, digest, proof, time.Now()); err != nil {
		return err
	}
	signed, err := linuxAuthority(cmd, vault, "activate-wasm", linuxReviewText(a, r, proof.Activation, funding),
		buildHex(r.Owner), buildHex(digest), hex.EncodeToString(proof.Activation), hex.EncodeToString(proof.Evidence))
	if err != nil {
		return err
	}
	if err := r.VerifyActivation(signed, [32]byte(proof.Activation), time.Now()); err != nil {
		return errAgentState
	}
	a, err = c.activate(ctx, id[:], digest[:], signed)
	if err != nil {
		if terms.Sponsored && errors.Is(err, errAgentState) {
			return errors.New("activation was not confirmed. Check escrow status and the sponsor's activation authorization before resuming")
		}
		return err
	}
	if !bytes.Equal(a.Activation, proof.Activation) {
		return errAgentState
	}
	serve, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	a, err = c.until(serve, id, pb.Agent_STATE_SERVING)
	if err != nil {
		return err
	}
	if _, err := originalRelease(a, terms, time.Now()); err != nil || !bytes.Equal(a.Activation, proof.Activation) {
		return errAgentState
	}
	answer, err := c.query(ctx, id[:], digest[:], r.Routes[0], r.Probe)
	if err != nil {
		return err
	}
	if !bytes.Equal(answer.Activation, a.Activation) || sha256.Sum256(answer.Reply) != r.Expected {
		return errors.New("the serving agent did not match its signed build test")
	}
	return linuxDeploymentResult(cmd, p, a)
}

func linuxVerifyProof(r wasmapp.Release, digest [32]byte, proof *pb.AgentProof, now time.Time) error {
	if !bytes.Equal(proof.GetAgent(), r.Agent[:]) || !bytes.Equal(proof.GetRelease(), digest[:]) || len(proof.GetActivation()) != 32 {
		return errAgentState
	}
	// The first field of the canonical launch packet carries the release
	// signature. VerifyEvidence verifies it and all three ordered proofs.
	type evidence struct {
		_       struct{} `cbor:",toarray"`
		Release []byte
		Ready   [3][]byte
	}
	packet, err := records.DecodeUnsigned[evidence](proof.Evidence)
	if err != nil || r.VerifyEvidence(packet.Release, proof.Evidence, [32]byte(proof.Activation), now) != nil {
		return errAgentState
	}
	return nil
}
