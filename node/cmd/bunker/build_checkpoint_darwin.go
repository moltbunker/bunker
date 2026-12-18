package main

import (
	pb "bunker.local/node/internal/rpc/controlv1"
	"context"
	"encoding/hex"
	"errors"
	"github.com/spf13/cobra"
)

var (
	errBuildProfile = errors.New("builder requires an enrolled, stopped local profile with a current database")
	errBuildClose   = errors.New("could not finish the local builder session. Check the profile and output before retrying")
	errBuildHead    = errors.New("build policy rejected. Check the enrolled controller, owner, generation, previous checkpoint and expiry")
)

var stoppedPaper = func(context.Context, string, *pb.ApplyPaperBuildRequest) (*pb.PaperBuildResult, error) {
	return nil, errors.New("the matching maintenance daemon is unavailable")
}

func acceptBuildHead(cmd *cobra.Command, paper *pb.PaperBuildPacket, dir string) error {
	r, err := stoppedPaper(cmd.Context(), dir, &pb.ApplyPaperBuildRequest{Packet: paper, Action: "checkpoint"})
	if err != nil {
		return err
	}
	return writeBuildOutput(cmd, struct {
		Accepted   bool   `json:"checkpoint_accepted"`
		Generation uint64 `json:"generation,string"`
		Head       string `json:"head_sha256"`
	}{true, r.Generation, hex.EncodeToString(r.Head)})
}
