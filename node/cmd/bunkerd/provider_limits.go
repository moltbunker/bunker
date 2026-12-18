package main

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"bunker.local/node/internal/profile"
	"github.com/spf13/cobra"
)

func providerLimitsCommand() *cobra.Command {
	var path, preset, expect string
	cmd := &cobra.Command{
		Use:   "provider-limits",
		Short: "Read or change a stopped profile’s managed resource ceilings",
		Long: "Read the current preset and revision with --profile. To save limits, also supply " +
			"--preset and the exact --expect revision from a previous read. " +
			"Only Bunker Desktop presets are editable. This grants no permission to accept work or open a network.",
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) != 0 || path == "" || (preset == "") != (expect == "") {
				return profile.ErrLimitsArgs
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, cancel := context.WithTimeout(cmd.Context(), 5*time.Second)
			defer cancel()
			result, err := profile.ManagedLimits(ctx, path, preset, expect)
			if err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
		},
	}
	cmd.SetFlagErrorFunc(func(*cobra.Command, error) error { return profile.ErrLimitsArgs })
	bind := func(name string, target *string, description string) {
		cmd.Flags().Func(name, description, func(value string) error {
			if value == "" || *target != "" {
				return profile.ErrLimitsArgs
			}
			*target = value
			return nil
		})
	}
	bind("profile", &path, "Private profile directory, absolute path (required)")
	bind("preset", &preset, "Paused, local, standard or expanded in lowercase")
	bind("expect", &expect, "Current revision in lowercase SHA-256 hex, required with --preset")
	return cmd
}

// Only the fixed error class may cross the desktop command boundary.
func limitsFailure(err error) string {
	switch {
	case errors.Is(err, profile.ErrLocked):
		return "profile_busy"
	case errors.Is(err, profile.ErrOperatorSettings):
		return "operator_settings"
	case errors.Is(err, profile.ErrLimitsConflict):
		return "limits_conflict"
	case errors.Is(err, profile.ErrLimitsArgs):
		return "invalid_limits"
	default:
		return "limits_unavailable"
	}
}
