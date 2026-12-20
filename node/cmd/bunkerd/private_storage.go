//go:build (darwin && cgo) || linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"

	"github.com/spf13/cobra"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"bunker.local/node/internal/agentstore"
	"bunker.local/node/internal/api"
	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/storageauth"
)

func storageNodeCommand() *cobra.Command {
	var dir, profile string
	var bootstrap bool
	cmd := &cobra.Command{
		Use: "storage-node", Short: "Serve one member of a private three-node storage group", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if !filepath.IsAbs(dir) || !filepath.IsAbs(profile) || filepath.Clean(dir) == filepath.Clean(profile) {
				return errStorage
			}
			if err := agentstore.Serve(cmd.Context(), dir, profile, bootstrap); err != nil {
				return errStorage
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&dir, "config", "", "Private directory for settings and member certificates")
	cmd.Flags().StringVar(&profile, "profile", "", "Private directory for persistent replica state")
	cmd.Flags().BoolVar(&bootstrap, "bootstrap", false, "Initialize an empty group on the first member only")
	return cmd
}

func configureStorage(cfg *api.Config, dir, profile string) (func(), error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) == filepath.Clean(profile) {
		return nil, errStorage
	}
	d, err := agentstore.Open(dir, profile)
	if err != nil {
		return nil, errStorage
	}
	d.Run = storageRunner(cfg, profile)
	cfg.PrivateStorage = func(ctx context.Context, q *v1.PrivateStorageRequest) (*v1.PrivateStorageReply, error) {
		if q == nil || rpc.CheckRequest(q) != nil || [32]byte(q.Owner) != d.Owner() {
			return nil, status.Error(codes.PermissionDenied, "storage permission denied")
		}
		var a storageauth.Access
		if q.Action != "discover" {
			a = storageauth.Access{Owner: d.Owner(), Agent: [32]byte(q.Agent), Certificate: q.Certificate, Seed: [32]byte(q.Seed), Data: [32]byte(q.Data), Local: [32]byte(q.Local)}
			defer a.Clear()
		}
		op := agentstore.Operation{Action: q.Action, Name: q.Name, File: q.File, Node: q.Node, Binding: q.Binding, Seconds: q.Seconds, Revision: q.Revision, IsFile: q.IsFile}
		copy(op.Component[:], q.Component)
		result, err := d.Do(ctx, &a, op)
		switch {
		case ctx.Err() != nil:
			return nil, status.FromContextError(ctx.Err()).Err()
		case errors.Is(err, agentstore.ErrConflict):
			return nil, status.Error(codes.Aborted, "storage revision changed")
		case errors.Is(err, agentstore.ErrDenied):
			return nil, status.Error(codes.PermissionDenied, "storage permission denied")
		case errors.Is(err, agentstore.ErrMissing):
			return nil, status.Error(codes.NotFound, "storage item missing")
		case errors.Is(err, agentstore.ErrQuota):
			return nil, status.Error(codes.ResourceExhausted, "storage limit exceeded")
		case errors.Is(err, agentstore.ErrSandbox):
			return nil, status.Error(codes.FailedPrecondition, "storage worker unavailable")
		case errors.Is(err, agentstore.ErrUnavailable):
			return nil, status.Error(codes.Unavailable, "storage quorum unavailable")
		case err != nil:
			return nil, status.Error(codes.FailedPrecondition, "storage operation failed")
		}
		data, err := json.Marshal(result)
		if err != nil {
			return nil, status.Error(codes.Internal, "storage result unavailable")
		}
		return &v1.PrivateStorageReply{RequestId: q.Header.RequestId, Result: data}, nil
	}
	return d.Close, nil
}
