//go:build darwin && arm64 && cgo && builder_vm

package main

import (
	"bunker.local/node/internal/api"
	pb "bunker.local/node/internal/rpc/controlv1"
	"context"
	"encoding/hex"
	"errors"
	"github.com/spf13/cobra"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"regexp"
	"time"
)

// The daemon returns only fixed stages and bounded guest refusal codes.
var qualificationStage = regexp.MustCompile(`^qualification failed during (directory checks|validator pin checks|host capacity checks|workspace lock|compiler media checks|installed validator checks|checkpoint lookup|candidate admission|rebuild admission|comparison or isolated validation|local evidence export|(candidate|rebuild) boot( \([a-z0-9-]{1,32}\))?)$`)

func init() { stoppedPaper = launchPaperControl }

func launchPaperControl(parent context.Context, dir string, q *pb.ApplyPaperBuildRequest) (*pb.PaperBuildResult, error) {
	return launchStopped(parent, dir, "paper-control", "bunker-paper-", 8*time.Minute, errBuildClose, func(ctx context.Context, endpoint string) (*pb.PaperBuildResult, error) {
		client, err := api.Dial(ctx, endpoint, "cli")
		if err != nil {
			return nil, errBuildProfile
		}
		defer client.Close()
		q.Header = client.Header("")
		r, err := client.ApplyPaperBuild(ctx, q)
		switch status.Code(err) {
		case codes.OK:
			return r, nil
		case codes.NotFound:
			return nil, errBuildProfile
		case codes.AlreadyExists:
			return nil, errors.New("build attempt already spent. No replacement ticket was issued")
		case codes.InvalidArgument, codes.FailedPrecondition:
			return nil, buildReviewError(err)
		case codes.OutOfRange:
			return nil, errBuilderMedia
		case codes.ResourceExhausted:
			return nil, errors.New("builder requires custom node.toml limits of at least one job, 4 GiB memory and 512 MiB storage")
		case codes.Aborted:
			if stage := status.Convert(err).Message(); qualificationStage.MatchString(stage) {
				return nil, errors.New(stage)
			}
			return nil, errors.New("qualification failed. Check the signed pins, local capacity and build checkpoint")
		case codes.PermissionDenied:
			return nil, errBuildHead
		}
		return nil, errBuildClose
	})
}

func qualifyBuild(cmd *cobra.Command, paper *pb.PaperBuildPacket, dir, workspace, output string, media *pb.BuilderMedia) error {
	r, err := stoppedPaper(cmd.Context(), dir, &pb.ApplyPaperBuildRequest{Packet: paper, Action: "qualify", Media: media, Workspace: workspace, Output: output})
	if err != nil {
		return err
	}
	return writeBuildOutput(cmd, struct {
		Kind      string `json:"kind"`
		Directory string `json:"directory"`
		Component string `json:"component_sha256"`
		Record    string `json:"record_sha256"`
	}{"local-unsigned", r.Directory, hex.EncodeToString(r.Component), hex.EncodeToString(r.Record)})
}
