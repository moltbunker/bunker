//go:build !darwin || !arm64 || !cgo || !builder_vm

package api

import (
	"context"

	"bunker.local/node/internal/harness"
)

func (*control) runHarness(_ context.Context, _ string, req harness.Request) harness.Result {
	return harness.Result{Version: 1, Operation: req.Operation, ID: req.ID, State: "denied", Phase: "input", Reason: "node_unavailable"}
}
