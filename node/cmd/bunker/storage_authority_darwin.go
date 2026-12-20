//go:build darwin && arm64 && cgo && builder_vm

package main

import (
	"context"
	"os/exec"
)

// Set by the app packager after signing the Rust authority.
var macStorageAuthorityPin string

func init() {
	storageSigner = func(ctx context.Context, args []string) (*exec.Cmd, error) {
		path, err := bundledTool("bunker-authority")
		var pin [32]byte
		if err != nil || !decodePin(macStorageAuthorityPin, &pin) || !harnessPinned(ctx, path, macStorageAuthorityPin) {
			return nil, errStorageSigner
		}
		return exec.CommandContext(ctx, path, args...), nil
	}
}
