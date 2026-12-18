package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/profile"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"github.com/spf13/cobra"
)

// The packager pins both binaries into the daemon that opens them. A caller
// cannot change the pins, installation or test input.
var providerWorkerPin, providerValidatorPin string

func providerHandler(dir string, maintenance bool) func(context.Context, *v1.ProviderControlRequest) (*v1.ProviderControlReply, error) {
	var busy atomic.Bool
	return func(ctx context.Context, req *v1.ProviderControlRequest) (*v1.ProviderControlReply, error) {
		if !busy.CompareAndSwap(false, true) {
			return nil, api.ErrLocal
		}
		defer busy.Store(false)
		r := &v1.ProviderControlReply{State: "unknown"}
		switch req.Action {
		case "check":
			// A maintenance boot cannot run alongside an existing node.
			// Leave an absent profile absent, even on the first diagnostic.
			if maintenance {
				p, err := profile.OpenExisting(dir)
				if err == nil {
					defer p.Close()
				} else if !errors.Is(err, os.ErrNotExist) {
					return r, nil
				}
			}
			lease, err := checkBundledProvider(ctx, providerWorkerPin, providerValidatorPin)
			switch {
			case errors.Is(err, errCheckCapacity):
				r.State = "capacity"
			case errors.Is(err, errCheckTelemetry):
				r.State = "telemetry"
			case errors.Is(err, errPaper), errors.Is(err, errCheckArgs):
				r.State = "installation"
			case errors.Is(err, context.DeadlineExceeded):
				r.State = "timeout"
			case err == nil && lease.MaxJobs == 2 && lease.MemoryBytes == 1<<30 && lease.TrafficBytesPerSecond == 1<<20:
				r.State, r.StorageBytes = "passed", lease.StorageBytes
			}
		case "read", "save":
			if !maintenance {
				r.State = "profile_busy"
				break
			}
			// ManagedLimits locks the target exclusively and checks the
			// reviewed revision again immediately before the atomic save.
			ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			saved, err := profile.ManagedLimits(ctx, dir, req.Preset, req.Revision)
			switch {
			case errors.Is(err, profile.ErrLocked):
				r.State = "profile_busy"
			case errors.Is(err, profile.ErrOperatorSettings):
				r.State = "operator_settings"
			case errors.Is(err, profile.ErrLimitsConflict):
				r.State = "limits_conflict"
			case err == nil && req.Revision == saved.Revision:
				r.State = "limits_conflict"
			case err == nil:
				r.State, r.Preset, r.Revision = "ready", saved.Preset, saved.Revision
			}
		}
		return r, nil
	}
}

// A stopped profile has no socket or credentials, and reading its limits
// must not initialize it. Bootstrap the same authenticated control server
// with an isolated, temporary profile and only one provider request enabled.
func providerControlCommand() *cobra.Command {
	var target string
	cmd := &cobra.Command{
		Use: "provider-control", Hidden: true, Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return serveProviderControl(cmd.Context(), target, cmd.OutOrStdout())
		},
	}
	cmd.Flags().StringVar(&target, "profile", "", "Managed profile for this maintenance session")
	return cmd
}

func serveProviderControl(parent context.Context, target string, ready io.Writer) error {
	if !filepath.IsAbs(target) || filepath.Clean(target) != target || target == "/" || api.Reachable(target) {
		return errProfile
	}
	ctx, cancel := context.WithTimeout(parent, 22*time.Second)
	defer cancel()
	return serveMaintenance(ctx, ready, api.Config{ProviderControl: providerHandler(target, true)})
}
