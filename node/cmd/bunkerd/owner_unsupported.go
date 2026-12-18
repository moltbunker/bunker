//go:build !darwin || !arm64 || !cgo

package main

import "bunker.local/node/internal/api"

// A headless provider does not require the owner's vault or signing tools.
func newOwnerService(string) api.OwnerService { return nil }
