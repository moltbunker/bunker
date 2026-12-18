//go:build integration

package rpc

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	wire "bunker.local/node/internal/rpc/workerv1"
)

// This test starts the Rust binary with deliberately invalid component bytes.
// It exercises only the transport and refusal path, never a guest.
func TestRustWorkerExchange(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	path, err := filepath.Abs("../../../target/debug/bunker-worker")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, path, "--stdio")
	cmd.Env = []string{}
	cmd.Dir = t.TempDir()
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			cancel()
			_ = cmd.Wait()
		}
	}()
	nonce := make([]byte, 32)
	rand.Read(nonce)
	hello := &wire.Frame{Major: Major, Generation: generation, Body: &wire.Frame_Hello{Hello: &wire.Hello{Nonce: nonce}}}
	if err := WriteFrame(input, hello); err != nil {
		t.Fatal(err)
	}
	ready, err := ReadFrame(output, generation)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ready.GetReady().GetNonce(), nonce) {
		t.Fatal("worker nonce mismatch")
	}
	component := []byte("invalid component")
	digest := sha256.Sum256(component)
	request := &wire.Invoke{
		RequestId: "invalid-1", Component: component, ComponentSha256: digest[:],
		Event:  &wire.Event{Id: "evt-1", Kind: wire.Event_KIND_REQUEST, Route: "search"},
		Limits: &wire.Limits{WasmMemoryBytes: 67108864, Fuel: 10000000, WallMs: 1000, ReplyBytes: 65536},
	}
	if err := WriteFrame(input, &wire.Frame{Major: Major, Generation: generation, Body: &wire.Frame_Invoke{Invoke: request}}); err != nil {
		t.Fatal(err)
	}
	if err := input.Close(); err != nil {
		t.Fatal(err)
	}
	result, err := ReadFrame(output, generation)
	if err != nil {
		t.Fatal(err)
	}
	if result.GetResult().GetRequestId() != request.RequestId {
		t.Fatal("lost worker correlation")
	}
	if result.GetResult().GetFailure() != wire.Failure_FAILURE_INVALID_ARTIFACT {
		t.Fatal("worker accepted invalid component or gave an unexpected outcome")
	}
	if _, err := ReadFrame(output, generation); !errors.Is(err, io.EOF) {
		t.Fatalf("expected end of stream after result: %v", err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
}
