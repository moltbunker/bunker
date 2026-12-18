package main

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/profile"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"github.com/spf13/cobra"
)

func readerControlCommand() *cobra.Command {
	var target string
	cmd := &cobra.Command{
		Use: "reader-control", Hidden: true, Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return serveReaderControl(cmd.Context(), target, cmd.OutOrStdout(), startReaderTransport)
		},
	}
	cmd.Flags().StringVar(&target, "profile", "", "Existing stopped reader for this session")
	return cmd
}

// The reader's own database must stay at its clean, stopped generation.
// Create an independent control endpoint and credentials for just this call.
// The endpoint cannot select or open a second reader.
func serveReaderControl(parent context.Context, target string, ready io.Writer, start readerStart) (result error) {
	if !filepath.IsAbs(target) || filepath.Clean(target) != target || target == "/" || parent.Err() != nil {
		return errProfile
	}
	reader, err := profile.OpenExisting(target)
	if err != nil {
		return errProfile
	}
	defer func() { result = errors.Join(result, reader.Close()) }()
	ctx, cancel := context.WithTimeout(parent, 100*time.Second)
	defer cancel()
	return serveMaintenance(ctx, ready, api.Config{
		WasmReader: func(call context.Context, q *v1.WasmReaderRequest) (*v1.WasmReaderReply, error) {
			return readWasmAsPeer(call, reader.Dir(), q, start)
		},
	})
}
