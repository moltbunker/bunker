//go:build !darwin || !arm64 || !cgo || !builder_vm

package main

import "bunker.local/node/internal/api"

func localBuilder() api.Builder { return nil }
