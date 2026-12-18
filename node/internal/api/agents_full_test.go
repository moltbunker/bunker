package api

import (
	"fmt"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Full and busy share a code but not a message, so that a client can tell
// "wait a moment" from "make room first".
func TestAgentFullIsNotBusy(t *testing.T) {
	full := agentError(t.Context(), fmt.Errorf("prepare: %w", ErrAgentFull))
	busy := agentError(t.Context(), ErrAgentBusy)
	if status.Code(full) != codes.ResourceExhausted || status.Convert(full).Message() != ErrAgentFull.Error() {
		t.Fatal("full became", full)
	}
	if status.Code(busy) != codes.ResourceExhausted || status.Convert(busy).Message() != ErrAgentBusy.Error() {
		t.Fatal("busy became", busy)
	}
	if status.Convert(full).Message() == status.Convert(busy).Message() {
		t.Fatal("full and busy look the same")
	}
}
