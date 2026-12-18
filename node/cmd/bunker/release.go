package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"os"
	"time"

	"bunker.local/node/internal/identity"
	"bunker.local/node/internal/release"
	"github.com/spf13/cobra"
)

var errReleasePins = errors.New("expected one trusted network, owner, agent, generation and release digest")

func verifyReleaseCommand() *cobra.Command {
	var pins releasePins
	cmd := &cobra.Command{
		Use:   "verify-release MANIFEST APPROVAL COMPONENT",
		Short: "Check an independently pinned public release offline",
		Long: "Verify the owner signature, manifest profile and exact component bytes offline. " +
			"Supply all five pins from a trusted source. The evidence digest is a commitment only. " +
			"This check does not establish build provenance, current release status or execution authority.",
		Args: cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			pin, ok := pins.parse()
			if !ok {
				return errReleasePins
			}
			return verifyReleaseFiles(cmd, args, pin)
		},
	}
	pins.bind(cmd, errReleasePins)
	return cmd
}

type releasePins struct {
	network, owner, agent, generation, digest string
}

// Reject duplicate values, including an identical repeat. The command's flag
// error handler keeps untrusted argument values out of the diagnostic.
func bindUniqueString(cmd *cobra.Command, name, usage string, dst *string) {
	cmd.Flags().Func(name, usage, func(value string) error {
		if value == "" || *dst != "" {
			return errors.New("empty or repeated flag")
		}
		*dst = value
		return nil
	})
}

func (p *releasePins) bind(cmd *cobra.Command, invalid error) {
	bindUniqueString(cmd, "network", "Expected network `alias`", &p.network)
	bindUniqueString(cmd, "owner", "Trusted owner public key in lowercase `hex`", &p.owner)
	bindUniqueString(cmd, "agent", "Expected stable agent ID in lowercase `hex`", &p.agent)
	bindUniqueString(cmd, "generation", "Expected positive decimal release `number`", &p.generation)
	bindUniqueString(cmd, "release", "Expected SHA-256 of the unsigned canonical release in lowercase `hex`", &p.digest)
	cmd.SetFlagErrorFunc(func(*cobra.Command, error) error { return invalid })
}

func decodePin(value string, dst *[32]byte) bool {
	if !hexID.MatchString(value) {
		return false
	}
	_, err := hex.Decode(dst[:], []byte(value))
	return err == nil && *dst != [32]byte{}
}

func (p releasePins) parse() (release.Pin, bool) {
	n, ok := decimalCounter(p.generation)
	pin := release.Pin{Network: p.network, Generation: n}
	if !ok || n == 0 || n > math.MaxInt64 || p.network == "" ||
		!decodePin(p.owner, &pin.Owner) || !decodePin(p.agent, &pin.Agent) || !decodePin(p.digest, &pin.Digest) {
		return release.Pin{}, false
	}
	return pin, true
}

// Read the manifest, release approval and one bounded companion input before
// sampling time. A slow pipe must not extend either approval's lifetime.
func readRelease(cmd *cobra.Command, paths []string, pin release.Pin, limit int) (release.Verified, []byte, error) {
	ctx := cmd.Context()
	if err := ctx.Err(); err != nil {
		return release.Verified{}, nil, err
	}
	stdin := false
	for _, path := range paths {
		if path == "-" {
			if stdin {
				return release.Verified{}, nil, errors.New("only one input may use standard input")
			}
			stdin = true
		}
	}
	if file, ok := cmd.InOrStdin().(*os.File); ok && stdin {
		cmd.SetIn(controlStdin{ctx, file})
		defer cmd.SetIn(file)
	}
	plan, err := readPlan(cmd, paths[0], false)
	if ctx.Err() != nil {
		return release.Verified{}, nil, ctx.Err()
	}
	if err != nil {
		return release.Verified{}, nil, err
	}
	text, err := readInput(cmd, paths[1], 2*release.MaxEnvelope+1)
	if ctx.Err() != nil {
		return release.Verified{}, nil, ctx.Err()
	}
	if err != nil {
		return release.Verified{}, nil, err
	}
	raw, err := identity.DecodeApproval(text)
	if err != nil {
		return release.Verified{}, nil, err
	}
	extra, err := readInput(cmd, paths[2], limit)
	if ctx.Err() != nil {
		return release.Verified{}, nil, ctx.Err()
	}
	if err != nil {
		return release.Verified{}, nil, err
	}
	v, err := release.Verify(ctx, plan, pin, raw, time.Now())
	if err != nil {
		return release.Verified{}, nil, err
	}
	return v, extra, nil
}

func verifyReleaseFiles(cmd *cobra.Command, paths []string, pin release.Pin) error {
	ctx := cmd.Context()
	v, content, err := readRelease(cmd, paths, pin, release.MaxComponent)
	if err != nil {
		return err
	}
	if err := v.CheckContent(content); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := v.Valid(pin, time.Now()); err != nil {
		return err
	}
	planDigest, component, evidence := v.PlanDigest(), v.Component(), v.Evidence()
	return emit(json.NewEncoder(cmd.OutOrStdout()), struct {
		Network    string `json:"network"`
		Owner      string `json:"owner"`
		Agent      string `json:"agent"`
		Generation uint64 `json:"generation,string"`
		Release    string `json:"release_sha256"`
		Plan       string `json:"plan_sha256"`
		Component  string `json:"component_sha256"`
		Evidence   string `json:"evidence_sha256"`
		Expires    int64  `json:"expires_at_unix,string"`
		Signature  bool   `json:"signature_verified"`
		Profile    bool   `json:"profile_verified"`
		Content    bool   `json:"content_verified"`
	}{
		Network: pin.Network, Owner: hex.EncodeToString(pin.Owner[:]), Agent: hex.EncodeToString(pin.Agent[:]),
		Generation: pin.Generation, Release: hex.EncodeToString(pin.Digest[:]), Plan: hex.EncodeToString(planDigest[:]),
		Component: hex.EncodeToString(component[:]), Evidence: hex.EncodeToString(evidence[:]), Expires: v.Expires(),
		Signature: true, Profile: true, Content: true,
	})
}
