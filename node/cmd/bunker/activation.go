package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"bunker.local/node/internal/identity"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/routing"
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
	ctx := cmd.Context()
	v, text, err := readRelease(cmd, paths, pin, 2*routing.MaxEnvelope+1)
	if err != nil {
		return err
	}
	raw, err := identity.DecodeApproval(text)
	if err != nil {
		return err
	}
	var grant routing.Grant
	if skew == 0 {
		grant, err = routing.Recover(ctx, v, expected, raw, time.Now())
	} else {
		grant, err = routing.RecoverWithSkew(ctx, v, expected, raw, time.Now(), skew)
	}
	if err != nil {
		return err
	}
	members := grant.Members()
	now := time.Now()
	if !grant.ValidAt(now) || skew == 0 && (len(members) != 3 || grant.Check(members[0], now) != nil) ||
		skew > 0 && len(members) != 4 {
		return routing.ErrInvalid
	}
	var cut int64
	var eligible, sources []string
	if skew > 0 {
		// During the handover uncertainty interval A and D may both be
		// excluded. Neither is required to verify the whole schedule.
		cut = members[3].Slot.StartsMS
		for _, m := range members {
			key := hex.EncodeToString(m.Slot.Provider[:])
			if grant.Check(m, now) == nil {
				eligible = append(eligible, key)
			}
			if grant.CheckPrefetch(m, members[3], now) == nil {
				sources = append(sources, key)
			}
		}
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
		Signature: true, Members: len(members), Expires: grant.ExpiresMS(),
		ClockError: skew.Milliseconds(), Handover: cut, Eligible: eligible, Sources: sources,
	})
}
