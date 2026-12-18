package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/identity"
	"bunker.local/node/internal/manifest"
	pb "bunker.local/node/internal/rpc/controlv1"
	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"
)

func readInput(cmd *cobra.Command, path string, limit int) ([]byte, error) {
	var r io.Reader = cmd.InOrStdin()
	if path != "-" {
		f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_NOCTTY, 0)
		if err != nil {
			return nil, errors.New("cannot open input")
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() || info.Size() > int64(limit) {
			return nil, errors.New("expected a bounded regular file")
		}
		r = f
	}
	data, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if err != nil || len(data) > limit {
		return nil, errors.New("cannot read bounded input")
	}
	return data, nil
}

// Standalone paper commands can work without a network or an owner key.
// All interpretation, verification and signing still require the local daemon.
func paperClient(ctx context.Context, cmd *cobra.Command) (*api.Client, error) {
	dir, _ := cmd.Root().PersistentFlags().GetString("node")
	c := (&product{dir: dir}).control()
	if c.ensure(ctx) != nil {
		return nil, errNodeOffline
	}
	client, err := api.Dial(ctx, c.dir, "cli")
	if err != nil {
		return nil, errNodeOffline
	}
	return client, nil
}

func validateCommand() *cobra.Command {
	var form bool
	cmd := &cobra.Command{
		Use: "validate MANIFEST", Short: "Check an offline manifest and print its plan and SHA-256 digest",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := readInput(cmd, args[0], manifest.MaxBytes)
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
			r, err := client.ValidateManifest(ctx, &pb.ValidateManifestRequest{Header: client.Header(""), Manifest: raw, Form: form})
			if err != nil {
				return errInput
			}
			var view manifest.Preview
			if json.Unmarshal(r.NormalizedJson, &view.Plan) != nil {
				return errReply
			}
			view.Digest = hex.EncodeToString(r.PlanSha256)
			return emit(json.NewEncoder(cmd.OutOrStdout()), view)
		},
	}
	cmd.Flags().BoolVar(&form, "form", false, "Read a JSON form with decimal string quantities")
	return cmd
}

func verifyCommand() *cobra.Command {
	var network, public string
	var form bool
	cmd := &cobra.Command{
		Use: "verify-plan MANIFEST APPROVAL", Short: "Verify a plan approval against a pinned owner and network offline",
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if args[0] == "-" && args[1] == "-" {
				return errors.New("only one input may use standard input")
			}
			var owner [32]byte
			if !decodePin(public, &owner) {
				return errInput
			}
			plan, err := readInput(cmd, args[0], manifest.MaxBytes)
			if err != nil {
				return err
			}
			approval, err := readInput(cmd, args[1], 2*maxApprovalBytes+1)
			if err != nil {
				return err
			}
			raw, err := identity.DecodeApproval(approval)
			if err != nil {
				return errInput
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 15*time.Second)
			defer cancel()
			client, err := paperClient(ctx, cmd)
			if err != nil {
				return err
			}
			defer client.Close()
			r, err := client.VerifyPlan(ctx, &pb.VerifyPlanRequest{Header: client.Header(""), Manifest: plan, Form: form, Owner: owner[:], Network: network, Approval: raw})
			if err != nil {
				return errInput
			}
			return emit(json.NewEncoder(cmd.OutOrStdout()), struct {
				Plan    string `json:"plan_sha256"`
				Network string `json:"network"`
				Valid   bool   `json:"signature_verified"`
			}{hex.EncodeToString(r.PlanSha256), r.Network, true})
		},
	}
	cmd.Flags().StringVar(&network, "network", "", "Expected network ID")
	cmd.Flags().StringVar(&public, "owner", "", "Trusted owner public key in lowercase hexadecimal")
	cmd.Flags().BoolVar(&form, "form", false, "Read a JSON form with decimal string quantities")
	return cmd
}
