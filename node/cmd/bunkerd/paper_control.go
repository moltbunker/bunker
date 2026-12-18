package main

import (
	"context"
	"io"
	"path/filepath"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/build"
	"bunker.local/node/internal/profile"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/storage"
	"github.com/spf13/cobra"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type paperClock struct{}

func (paperClock) Now() time.Time { return time.Now() }

func paperControlCommand() *cobra.Command {
	var target string
	cmd := &cobra.Command{
		Use: "paper-control", Hidden: true, Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return servePaperControl(cmd.Context(), target, cmd.OutOrStdout())
		},
	}
	cmd.Flags().StringVar(&target, "profile", "", "Existing stopped controller for this session")
	return cmd
}

// Only the launcher selects the stopped profile. Its existing enrollment and
// build authority are checked separately from the ephemeral control endpoint.
func servePaperControl(parent context.Context, target string, ready io.Writer) error {
	if !filepath.IsAbs(target) || target != filepath.Clean(target) || target == "/" || parent.Err() != nil {
		return errProfile
	}
	ctx, cancel := context.WithTimeout(parent, 8*time.Minute)
	defer cancel()
	return serveMaintenance(ctx, ready, api.Config{
		ApplyPaperBuild: func(call context.Context, q *v1.ApplyPaperBuildRequest) (*v1.PaperBuildResult, error) {
			paper, err := api.VerifyStoppedPaper(call, q)
			if err != nil {
				return nil, err
			}
			return applyStoppedPaper(call, target, q, paper)
		},
	})
}

func applyStoppedPaper(ctx context.Context, target string, q *v1.ApplyPaperBuildRequest, paper *build.VerifiedPaper) (out *v1.PaperBuildResult, result error) {
	rejected := status.Error(codes.NotFound, "stopped profile unavailable")
	failed := status.Error(codes.Internal, "could not close local builder session")
	p, err := profile.OpenExisting(target)
	if err != nil {
		return nil, rejected
	}
	defer func() {
		if p.Close() != nil {
			out, result = nil, failed
		}
	}()
	if q.Action == "checkpoint" {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
	}
	db, err := storage.OpenExisting(ctx, p.Dir())
	if err != nil {
		return nil, rejected
	}
	defer func() {
		shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if db.Shutdown(shutdown) != nil {
			out, result = nil, failed
		}
	}()
	checkpoint := paper.Checkpoint()
	r := &v1.PaperBuildResult{Head: checkpoint.Head[:], Generation: checkpoint.Generation}
	switch q.Action {
	case "checkpoint":
		if err := paper.AcceptCheckpoint(ctx, db, paperClock{}); err != nil {
			return nil, status.Error(codes.PermissionDenied, "build policy rejected")
		}
	case "qualify":
		if err := qualifyStoppedPaper(ctx, p, db, paper, q, r); err != nil {
			return nil, err
		}
	default:
		return nil, status.Error(codes.InvalidArgument, "unknown build operation")
	}
	return r, nil
}
