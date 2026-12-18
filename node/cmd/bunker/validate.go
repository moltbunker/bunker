package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"

	"bunker.local/node/internal/identity"
	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/records"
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
func readPlan(cmd *cobra.Command, name string, form bool) (manifest.Plan, error) {
	data, err := readInput(cmd, name, manifest.MaxBytes)
	if err != nil {
		return manifest.Plan{}, err
	}
	if form {
		return manifest.ParseForm(data)
	}
	return manifest.ParseYAML(data)
}
func validateCommand() *cobra.Command {
	var form bool
	cmd := &cobra.Command{
		Use: "validate MANIFEST", Short: "Check an offline manifest and print its plan and SHA-256 digest",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			plan, err := readPlan(cmd, args[0], form)
			if err != nil {
				return err
			}
			preview, err := plan.Preview()
			if err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(preview)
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
			owner, err := identity.PinOwner(network, public)
			if err != nil {
				return err
			}
			plan, err := readPlan(cmd, args[0], form)
			if err != nil {
				return err
			}
			approval, err := readInput(cmd, args[1], 2*records.MaxRecordBytes+1)
			if err != nil {
				return err
			}
			raw, err := identity.DecodeApproval(approval)
			if err != nil {
				return err
			}
			digest, err := owner.VerifyPlan(cmd.Context(), plan, raw, time.Now())
			if err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(struct {
				Plan    string `json:"plan_sha256"`
				Network string `json:"network"`
				Valid   bool   `json:"signature_verified"`
			}{hex.EncodeToString(digest[:]), network, true})
		},
	}
	cmd.Flags().StringVar(&network, "network", "", "Expected network ID")
	cmd.Flags().StringVar(&public, "owner", "", "Trusted owner public key in lowercase hexadecimal")
	cmd.Flags().BoolVar(&form, "form", false, "Read a JSON form with decimal string quantities")
	return cmd
}
