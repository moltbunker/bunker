package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"bunker.local/node/internal/records"
	"bunker.local/node/internal/rpc"
	pb "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/wasmapp"
	"github.com/spf13/cobra"
)

// These four steps also work on machines without a bundled signer.
// The daemon owns placement and accepts only approvals for the pinned release.
func preparePublicCommand(control func() agentControl) *cobra.Command {
	var d agentDeployment
	var owner, component, receipt, input, tier string
	var minutes, days uint32
	var public bool
	cmd := &cobra.Command{
		Use: "prepare BUILD_DIR", Short: "Prepare a public WASM release for independent signing and print JSON",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !public || !rpc.ValidAgentName(d.name) || !rpc.ValidRequestID(d.request) || !cmd.Flags().Changed("input") || len(input) > 1024 ||
				!decodePin(owner, &d.owner) || !decodePin(component, &d.component) || !decodePin(receipt, &d.receipt) || args[0] == "" {
				return errors.New("provide --public, --request-id, --name, --input, --owner, --sha256 and --receipt-sha256 for a reviewed build")
			}
			opts, err := deploymentOptions(cmd, "deploy", tier, days, minutes)
			if err != nil {
				return err
			}
			d.build, err = filepath.Abs(args[0])
			if err != nil {
				return errAgentInput
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 2*time.Minute)
			defer cancel()
			c := control()
			terms, err := c.deploymentTerms(ctx, opts)
			if err != nil {
				return err
			}
			d.input, d.seconds, d.memory = []byte(input), terms.Seconds, terms.MemoryBytes
			draft, err := c.prepare(ctx, d)
			if err != nil {
				return err
			}
			r, err := reviewPublicDraft(d, draft, time.Now())
			if err != nil {
				return err
			}
			return writeBuildOutput(cmd, struct {
				Request   string   `json:"request_id"`
				Agent     string   `json:"agent"`
				Owner     string   `json:"owner"`
				Component string   `json:"component_sha256"`
				Receipt   string   `json:"receipt_sha256"`
				Release   string   `json:"release_sha256"`
				Payload   string   `json:"release_hex"`
				Routes    []string `json:"routes"`
				Memory    uint64   `json:"memory_bytes"`
				Expires   int64    `json:"expires"`
				Nodes     bool     `json:"nodes"`
			}{d.request, hex.EncodeToString(r.Agent[:]), owner, component, receipt, hex.EncodeToString(draft.Agent.Release), hex.EncodeToString(draft.ReleasePayload), r.Routes, r.Memory, r.Expires, d.nodes})
		},
	}
	bindUniqueString(cmd, "owner", "Trusted owner public key in lowercase hex", &owner)
	bindUniqueString(cmd, "sha256", "Reviewed SHA-256 of agent.wasm", &component)
	bindUniqueString(cmd, "receipt-sha256", "Reviewed SHA-256 of receipt.json", &receipt)
	bindUniqueString(cmd, "name", "Agent name on this daemon", &d.name)
	bindUniqueString(cmd, "request-id", "Stable request ID for this exact draft, reused on retry", &d.request)
	cmd.Flags().StringVar(&input, "input", "", "Exact public build test input, up to 1024 bytes")
	cmd.Flags().BoolVar(&public, "public", false, "Allow the specific component and test input to be shared with providers")
	cmd.Flags().BoolVar(&d.nodes, "nodes", false, "Use the daemon's signed list of hosting nodes")
	cmd.Flags().StringVar(&tier, "tier", "", "Memory tier for each clone")
	cmd.Flags().Uint32Var(&days, "days", 0, "Runtime in days")
	cmd.Flags().Uint32Var(&minutes, "minutes", 0, "Runtime in minutes")
	cmd.MarkFlagsMutuallyExclusive("days", "minutes")
	return cmd
}

// Recheck the immutable bytes against the exact agent and terms. This also
// supports unsigned drafts prepared by the external-signing CLI, without
// having to rebuild the program or trust a local cache of old proofs.
func originalRelease(a *pb.Agent, terms *pb.DeploymentTermsReply, now time.Time) (wasmapp.Release, error) {
	body := terms.GetReleasePayload()
	pin := sha256.Sum256(body)
	if terms.GetScope() != "existing" || !bytes.Equal(terms.Agent, a.GetId()) || !bytes.Equal(terms.Release, pin[:]) ||
		!bytes.Equal(a.GetRelease(), pin[:]) || len(a.Owner) != 32 || len(a.Component) != 32 {
		return wasmapp.Release{}, errAgentState
	}
	record, err := records.DecodeUnsigned[wasmapp.Release](body)
	if err != nil {
		return wasmapp.Release{}, errAgentState
	}
	d := agentDeployment{component: [32]byte(a.Component), owner: [32]byte(a.Owner), input: record.Probe, receipt: record.Receipt,
		nodes: a.DataNodes != 0, seconds: terms.Seconds, memory: terms.MemoryBytes}
	return reviewPublicDraft(d, &pb.PreparedAgent{Agent: a, ReleasePayload: body}, now)
}

// Compare the record that will be signed with the user's choices before
// exporting it. The signer independently validates the canonical bytes.
func reviewPublicDraft(d agentDeployment, draft *pb.PreparedAgent, now time.Time) (wasmapp.Release, error) {
	r, err := records.DecodeUnsigned[wasmapp.Release](draft.GetReleasePayload())
	a := draft.GetAgent()
	if err != nil || a == nil || draft.RequestId != d.request || d.nodes != (a.DataNodes != 0) || len(a.Clones) != len(r.Providers) ||
		r.Version != 3 || r.Generation != 1 || r.Owner != d.owner || r.Component != d.component || r.Receipt != d.receipt ||
		!bytes.Equal(r.Agent[:], a.Id) || !bytes.Equal(r.Probe, d.input) || r.Memory != d.memory || r.Expires-r.Issued != int64(d.seconds) ||
		r.Expires != int64(a.ExpiresUnix) || r.Issued != int64(a.CreatedUnix) || !slices.Equal(r.Routes, a.Routes) {
		return wasmapp.Release{}, errAgentState
	}
	for i, clone := range a.Clones {
		spare, ok := r.SpareFor(uint64(i + 1))
		if !d.nodes && (!strings.HasPrefix(r.Endpoints[i], "/ip4/127.0.0.1/tcp/") ||
			ok && !strings.HasPrefix(spare.Endpoint, "/ip4/127.0.0.1/tcp/")) {
			return wasmapp.Release{}, errAgentState
		}
		if !bytes.Equal(clone.GetProvider(), r.Providers[i][:]) || ok != (len(clone.GetSpare()) > 0) ||
			(ok && !bytes.Equal(clone.Spare, spare.Key[:])) {
			return wasmapp.Release{}, errAgentState
		}
	}
	raw, err := r.Payload(now)
	if err != nil || !bytes.Equal(raw, draft.ReleasePayload) {
		return wasmapp.Release{}, errAgentState
	}
	return r, nil
}

func publicDecisionCommand(control func() agentControl, step string) *cobra.Command {
	var pin, approval string
	help := map[string]string{
		"enroll":   "Submit the owner's signed release and start the clones",
		"prove":    "Collect fresh proofs from all three clones for independent activation review",
		"activate": "Submit the owner's separate activation approval",
	}
	cmd := &cobra.Command{
		Use: step + " AGENT_ID", Short: help[step], Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var id, release [32]byte
			if !decodePin(args[0], &id) || !decodePin(pin, &release) {
				return errors.New("use the full agent ID and --release with the exact release digest")
			}
			c := control()
			ctx, cancel := context.WithTimeout(cmd.Context(), 45*time.Second)
			defer cancel()
			if step == "prove" {
				proof, err := c.prove(ctx, id[:], release[:])
				if err != nil {
					return err
				}
				return writeBuildOutput(cmd, struct {
					Agent      string `json:"agent"`
					Release    string `json:"release_sha256"`
					Activation string `json:"activation_sha256"`
					Evidence   string `json:"evidence_hex"`
				}{args[0], pin, hex.EncodeToString(proof.Activation), hex.EncodeToString(proof.Evidence)})
			}
			limit := wasmapp.MaxReleaseBytes
			if step == "activate" {
				limit = wasmapp.MaxActivationBytes
			}
			signed, err := wasmapp.ReadApproval(approval, limit)
			if err != nil {
				return errors.New("use --approval with an absolute path to the signed hex envelope")
			}
			var a *pb.Agent
			if step == "enroll" {
				a, err = c.enroll(ctx, id[:], release[:], signed)
			} else {
				a, err = c.activate(ctx, id[:], release[:], signed)
			}
			if err != nil {
				return err
			}
			return writeBuildOutput(cmd, describeAgents([]*pb.Agent{a})[0])
		},
	}
	bindUniqueString(cmd, "release", "Exact release SHA-256 from agents prepare", &pin)
	if step != "prove" {
		bindUniqueString(cmd, "approval", "Absolute path to the owner's signed "+step+" approval in lowercase hex", &approval)
	}
	return cmd
}
