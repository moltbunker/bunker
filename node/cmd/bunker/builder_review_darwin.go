package main

import (
	"context"
	"errors"

	"encoding/hex"
	"time"

	pb "bunker.local/node/internal/rpc/controlv1"

	"github.com/spf13/cobra"
)

func init() { platformBuildCommands = append(platformBuildCommands, measureBuilderCommand) }

var errBuilderMedia = errors.New("builder media rejected. Check the absolute cache directory, file permissions, inventory and independent SHA-256 pins")

type builderMediaPins struct {
	kernel, base, host, inventory string
}

func (p *builderMediaPins) bind(cmd *cobra.Command) {
	bindUniqueString(cmd, "kernel", "Reviewed SHA-256 of kernel", &p.kernel)
	bindUniqueString(cmd, "base", "Reviewed SHA-256 of base.cpio", &p.base)
	bindUniqueString(cmd, "host", "Reviewed SHA-256 of qemu-system-aarch64", &p.host)
	bindUniqueString(cmd, "inventory", "Reviewed SHA-256 of tools.list", &p.inventory)
}

func (p builderMediaPins) parse(root string) (*pb.BuilderMedia, error) {
	m := &pb.BuilderMedia{Root: root, Kernel: paperPin(p.kernel), Base: paperPin(p.base), Host: paperPin(p.host), Inventory: paperPin(p.inventory)}
	if !validBuildRoot(root) || m.Kernel == nil || m.Base == nil || m.Host == nil || m.Inventory == nil {
		return nil, errBuilderMedia
	}
	return m, nil
}

func measureBuilderCommand() *cobra.Command {
	var pins builderMediaPins
	cmd := &cobra.Command{
		Use:   "measure-builder CACHE",
		Short: "Measure an offline Apple silicon compiler image for owner review",
		Long:  "Measure a local, reviewed cache and report the v4 image and toolchain digests. This does not execute, qualify or install the compiler.",
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) != 1 {
				return errBuilderMedia
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, cancel := context.WithTimeout(cmd.Context(), 120*time.Second)
			defer cancel()
			m, err := pins.parse(args[0])
			if err != nil {
				return err
			}
			client, err := paperClient(ctx, cmd)
			if err != nil {
				return err
			}
			defer client.Close()
			r, err := client.MeasureBuilder(ctx, &pb.MeasureBuilderRequest{Header: client.Header(""), Media: m})
			if err != nil || ctx.Err() != nil {
				return errBuilderMedia
			}
			return writeBuildOutput(cmd, struct {
				Profile   int    `json:"profile"`
				Image     string `json:"image_sha256"`
				Toolchain string `json:"toolchain_sha256"`
				Files     int    `json:"tool_files"`
			}{4, hex.EncodeToString(r.Image), hex.EncodeToString(r.Toolchain), int(r.Files)})
		},
	}
	cmd.SetFlagErrorFunc(func(*cobra.Command, error) error { return errBuilderMedia })
	pins.bind(cmd)
	return cmd
}
