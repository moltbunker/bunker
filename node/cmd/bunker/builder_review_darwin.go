package main

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"time"

	"bunker.local/node/internal/build"
	"bunker.local/node/internal/build/vmimage"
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

func (p builderMediaPins) parse(root string) (build.CompilerMedia, [32]byte, error) {
	m := build.CompilerMedia{Root: root}
	var pin [32]byte
	if !validBuildRoot(root) || !decodePin(p.kernel, &m.Kernel) || !decodePin(p.base, &m.Base) ||
		!decodePin(p.host, &m.Host) || !decodePin(p.inventory, &pin) {
		return build.CompilerMedia{}, [32]byte{}, errBuilderMedia
	}
	return m, pin, nil
}

func readToolInventory(ctx context.Context, root string, pin [32]byte) ([]vmimage.ToolFile, error) {
	raw, err := vmimage.ReadPinned(ctx, filepath.Join(root, "tools.list"), pin, 768<<10)
	if err != nil {
		return nil, errBuilderMedia
	}
	return parseToolInventory(raw)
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
			m, inventory, err := pins.parse(args[0])
			if err != nil {
				return err
			}
			files, err := readToolInventory(ctx, m.Root, inventory)
			if err != nil {
				return err
			}
			image, tools, err := build.ReviewCompilerMedia(ctx, m.Root, m.Kernel, m.Base, m.Host, files)
			if err != nil || ctx.Err() != nil {
				return errBuilderMedia
			}
			return writeBuildOutput(cmd, struct {
				Profile   int    `json:"profile"`
				Image     string `json:"image_sha256"`
				Toolchain string `json:"toolchain_sha256"`
				Files     int    `json:"tool_files"`
			}{4, buildHex(image), buildHex(tools), len(files)})
		},
	}
	cmd.SetFlagErrorFunc(func(*cobra.Command, error) error { return errBuilderMedia })
	pins.bind(cmd)
	return cmd
}

func parseToolInventory(raw []byte) ([]vmimage.ToolFile, error) {
	if len(raw) == 0 || len(raw) > 768<<10 || raw[len(raw)-1] != '\n' || bytes.Count(raw, []byte{'\n'}) > 2048 {
		return nil, errBuilderMedia
	}
	var files []vmimage.ToolFile
	previous := ""
	for _, line := range strings.Split(string(raw[:len(raw)-1]), "\n") {
		fields := strings.SplitN(line, " ", 4)
		var pin [32]byte
		if len(fields) != 4 || !decodePin(fields[0], &pin) || (fields[2] != "x" && fields[2] != "r") ||
			fields[3] <= previous || len(fields[3]) > 240 || strings.ContainsAny(fields[3], " \t\r\x00") {
			return nil, errBuilderMedia
		}
		n, ok := decimalCounter(fields[1])
		if !ok || n == 0 || n > 256<<20 {
			return nil, errBuilderMedia
		}
		files = append(files, vmimage.ToolFile{Name: fields[3], Bytes: int64(n), Digest: pin, Executable: fields[2] == "x"})
		previous = fields[3]
	}
	return files, nil
}
