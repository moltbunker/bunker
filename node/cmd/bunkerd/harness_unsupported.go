//go:build !darwin || !arm64 || !cgo || !builder_vm

package main

import "bunker.local/node/internal/api"

func localHarness(string) *api.HarnessConfig { return nil }
