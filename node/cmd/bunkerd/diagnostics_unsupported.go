//go:build !linux && (!darwin || !arm64 || !cgo || !builder_vm)

package main

import (
	"context"

	"bunker.local/node/internal/api"
	v1 "bunker.local/node/internal/rpc/controlv1"
)

func platformDiagnostics(context.Context, api.Builder, *v1.DiagnosticsReply) {}
