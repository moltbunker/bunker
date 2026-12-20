//go:build darwin && !arm64 && cgo

package main

import (
	"bunker.local/node/internal/api"
	"context"
)

func storageRunner(*api.Config, string) func(context.Context, []byte, [32]byte, []byte, string) ([]byte, error) {
	return nil
}
