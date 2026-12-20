package main

import (
	"context"
	"os"
	"os/exec"
)

func init() {
	storageSigner = func(ctx context.Context, args []string) (*exec.Cmd, error) {
		f, err := linuxPinnedTool(ctx, "bunker-authority", linuxAuthorityPin)
		if err != nil {
			return nil, err
		}
		child := exec.CommandContext(ctx, "/proc/self/fd/3", args...)
		child.ExtraFiles = []*os.File{f}
		return child, nil
	}
}
