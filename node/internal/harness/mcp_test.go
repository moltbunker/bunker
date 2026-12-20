package harness

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"
)

func TestMCPDisconnectCancelsPendingCall(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	input := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"bunker_capabilities","arguments":{}}}
`)
	stopped := make(chan error, 1)
	err := Serve(ctx, input, io.Discard, func(call context.Context, _ Request) Result {
		<-call.Done()
		stopped <- call.Err()
		return Result{State: "cancelled"}
	})
	if err != nil || ctx.Err() != nil {
		t.Fatal("disconnect did not complete", err, ctx.Err())
	}
	select {
	case err := <-stopped:
		if err != context.Canceled {
			t.Fatal(err)
		}
	default:
		t.Fatal("disconnect returned before cancellation")
	}
}
