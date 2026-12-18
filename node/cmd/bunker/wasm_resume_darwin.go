//go:build darwin && arm64 && cgo && builder_vm

package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"path/filepath"
	"time"

	"bunker.local/node/internal/api"
	pb "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/wasmapp"
	"github.com/spf13/cobra"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func wasmResumeCommand() *cobra.Command {
	var id string
	var wait bool
	cmd := &cobra.Command{
		Use:   "resume [DIRECTORY]",
		Short: "Check a recorded build without rebuilding it",
		Example: "  bunker wasm resume ./prover              # Original project folder from deploy\n" +
			"  bunker wasm resume ./out                 # Output folder from wasm build or wasm create\n" +
			"  bunker wasm resume --operation-id ID --wait  # Use the Build ID for GitHub",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if (id == "") == (len(args) == 0) {
				return errArguments
			}
			q := &pb.BuildStatusRequest{OperationId: id}
			if len(args) == 1 {
				path, err := filepath.Abs(args[0])
				if err != nil || args[0] == "" {
					return errArguments
				}
				q.Directory = path
			}
			ctx, stop := context.WithTimeout(cmd.Context(), 180*time.Second)
			defer stop()
			c := authoringControl(cmd)
			if err := c.ensure(ctx); err != nil {
				return err
			}
			var missing bool
			err := c.call(ctx, func(ctx context.Context, client *api.Client) error {
				for {
					q.Header = client.Header("")
					r, err := client.GetBuildStatus(ctx, q)
					missing = status.Code(err) == codes.NotFound
					if err != nil {
						return err
					}
					if !wait || r.State != "running" {
						return writeBuildStatus(cmd, r)
					}
					q.Directory, q.OperationId = "", r.OperationId
					select {
					case <-ctx.Done():
						return ctx.Err()
					case <-time.After(750 * time.Millisecond):
					}
				}
			})
			if missing {
				return errors.New("no recorded build found. Use the original project folder, the output folder from wasm build or wasm create, or --operation-id with the Build ID")
			}
			return err
		},
	}
	bindUniqueString(cmd, "operation-id", "Original request ID or Build ID from deploy (required for GitHub)", &id)
	cmd.Flags().BoolVar(&wait, "wait", false, "Wait for the daemon to finish the same build")
	return cmd
}

func writeBuildStatus(cmd *cobra.Command, r *pb.BuildStatus) error {
	out := struct {
		Operation string `json:"operation_id"`
		Kind      string `json:"kind"`
		State     string `json:"state"`
		Directory string `json:"directory"`
		Output    string `json:"output,omitempty"`
		Component string `json:"component_sha256,omitempty"`
		Receipt   string `json:"receipt_sha256,omitempty"`
	}{Operation: r.OperationId, Kind: r.Kind, State: r.State, Directory: r.Directory, Output: r.Output}
	if r.State == "built" {
		receipt, err := wasmapp.ParseReceipt(r.Receipt)
		if err != nil {
			return errWasmReview
		}
		out.Component = receipt.Component
		out.Receipt = buildHex(sha256.Sum256(r.Receipt))
	}
	return writeBuildOutput(cmd, out)
}
