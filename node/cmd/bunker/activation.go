package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"bunker.local/node/internal/identity"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/routing"
	pb "bunker.local/node/internal/rpc/controlv1"
	"github.com/spf13/cobra"
)

var errActivationPins = errors.New("expected the research network and one trusted owner, agent, generation, release digest and activation digest")

func verifyActivationCommand() *cobra.Command {
	var pins releasePins
	var activation, clockError string
	cmd := &cobra.Command{
		Use:   "verify-activation MANIFEST RELEASE_APPROVAL ACTIVATION_APPROVAL",
		Short: "Check an independently pinned public activation offline",
		Long: "Verify both owner signatures, the research paper profile and the schedule's time window. " +
			"Supply all six pins independently. Approvals are lowercase hexadecimal COSE envelopes. " +
			"Use - for at most one input. This offline check cannot establish current authorization, " +
			"worker health, retention or build provenance. For a v2 handover, supply a local " +
			"clock error bound. Eligible providers and prefetch sources are public keys " +
			"permitted by the signed schedule at verification time.",
		Args: cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			pin, ok := pins.parse()
			var expected [32]byte
			if !ok || pin.Network != "research" || !decodePin(activation, &expected) || expected == pin.Digest {
				return errActivationPins
			}
			var skew time.Duration
			if clockError != "" {
				ms, ok := decimalCounter(clockError)
				if !ok || ms == 0 || ms > 86400000 {
					return errors.New("expected a clock error bound of 1 to 86400000 milliseconds")
				}
				skew = time.Duration(ms) * time.Millisecond
			}
			return verifyActivationFiles(cmd, args, pin, expected, skew)
		},
	}
	pins.bind(cmd, errActivationPins)
	bindUniqueString(cmd, "activation", "Expected SHA-256 of the unsigned canonical schedule in lowercase `hex`", &activation)
	bindUniqueString(cmd, "clock-error-ms", "Local clock error bound in milliseconds, 1 to 86400000 (v2 handover only)", &clockError)
	return cmd
}

func verifyActivationFiles(cmd *cobra.Command, paths []string, pin release.Pin, expected [32]byte, skew time.Duration) error {
	v, text, err := paperReleaseInput(cmd, paths, pin, 2*routing.MaxEnvelope+1)
	if err != nil {
		return err
	}
	raw, err := identity.DecodeApproval(text)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(cmd.Context(), 15*time.Second)
	defer cancel()
	client, err := paperClient(ctx, cmd)
	if err != nil {
		return err
	}
	defer client.Close()
	r, err := client.VerifyActivation(ctx, &pb.VerifyActivationRequest{Header: client.Header(""), Pin: v, Activation: expected[:], Approval: raw, SkewMs: uint32(skew.Milliseconds())})
	if err != nil {
		return errInput
	}
	var eligible, sources []string
	for _, key := range r.Eligible {
		eligible = append(eligible, hex.EncodeToString(key))
	}
	for _, key := range r.Sources {
		sources = append(sources, hex.EncodeToString(key))
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return emit(json.NewEncoder(cmd.OutOrStdout()), struct {
		Network    string   `json:"network"`
		Owner      string   `json:"owner"`
		Agent      string   `json:"agent"`
		Generation uint64   `json:"generation,string"`
		Release    string   `json:"release_sha256"`
		Activation string   `json:"activation_sha256"`
		Signature  bool     `json:"signature_verified"`
		Members    int      `json:"member_count"`
		Expires    int64    `json:"expires_ms,string"`
		ClockError int64    `json:"clock_error_ms,string,omitempty"`
		Handover   int64    `json:"handover_ms,string,omitempty"`
		Eligible   []string `json:"eligible_providers,omitempty"`
		Sources    []string `json:"prefetch_sources,omitempty"`
	}{
		Network: pin.Network, Owner: hex.EncodeToString(pin.Owner[:]), Agent: hex.EncodeToString(pin.Agent[:]),
		Generation: pin.Generation, Release: hex.EncodeToString(pin.Digest[:]), Activation: hex.EncodeToString(expected[:]),
		Signature: true, Members: int(r.Members), Expires: r.ExpiresMs,
		ClockError: skew.Milliseconds(), Handover: r.HandoverMs, Eligible: eligible, Sources: sources,
	})
}
