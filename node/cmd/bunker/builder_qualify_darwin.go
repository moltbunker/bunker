//go:build darwin && arm64 && cgo && builder_vm

package main

import (
	pb "bunker.local/node/internal/rpc/controlv1"
	"github.com/spf13/cobra"
)

func init() { platformBuildCommands = append(platformBuildCommands, qualifyBuildCommand) }

func qualifyBuildCommand() *cobra.Command {
	var profile, workspace, output, root string
	var pins builderMediaPins
	var media *pb.BuilderMedia
	cmd := newBuildCommand("qualify-build MANIFEST PROPOSAL", "Run an offline candidate build and rebuild for local qualification", 2,
		func(cmd *cobra.Command, paper *pb.PaperBuildPacket) error {
			return qualifyBuild(cmd, paper, profile, workspace, output, media)
		})
	cmd.Long += " This requires an already accepted policy on a stopped profile. It spends up to two attempts, including failed launches. Results are unsigned local evidence. No release is signed or deployed."
	bindUniqueString(cmd, "profile", "Absolute path of the stopped controller profile", &profile)
	bindUniqueString(cmd, "media", "Absolute path of the reviewed offline compiler cache", &root)
	bindUniqueString(cmd, "workspace", "Absolute path of the private bunker-builder directory", &workspace)
	bindUniqueString(cmd, "output", "Absolute path of an existing private directory for local results", &output)
	pins.bind(cmd)
	cmd.PreRunE = func(*cobra.Command, []string) error {
		if !validBuildRoot(profile) || !validBuildRoot(workspace) || !validBuildRoot(output) {
			return errBuildDirectories
		}
		var err error
		media, err = pins.parse(root)
		return err
	}
	return cmd
}
