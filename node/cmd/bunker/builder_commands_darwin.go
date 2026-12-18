package main

import (
	"errors"

	pb "bunker.local/node/internal/rpc/controlv1"
	"github.com/spf13/cobra"
)

func init() { platformBuildCommands = append(platformBuildCommands, acceptBuildHeadCommand) }

var errBuildDirectories = errors.New("expected absolute local directories for the stopped profile and all requested builder paths")

func acceptBuildHeadCommand() *cobra.Command {
	var profile string
	cmd := newBuildCommand("accept-build-head MANIFEST PROPOSAL", "Install or renew the owner's build policy on a stopped profile", 2,
		func(cmd *cobra.Command, paper *pb.PaperBuildPacket) error {
			return acceptBuildHead(cmd, paper, profile)
		})
	cmd.Long += " This changes the enrolled controller's policy checkpoint. Keep the accepted head independently. This command spends no attempt and launches no build."
	bindUniqueString(cmd, "profile", "Absolute path of the stopped controller profile", &profile)
	cmd.PreRunE = func(*cobra.Command, []string) error {
		if !validBuildRoot(profile) {
			return errBuildDirectories
		}
		return nil
	}
	return cmd
}
