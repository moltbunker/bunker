//go:build integration && cgo

package runtime

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"bunker.local/node/internal/rpc"
	wire "bunker.local/node/internal/rpc/workerv1"
)

// Shut down only our own isolated process. Exercise a fragmented real handshake
// and a process dying with an outstanding invocation. No late result survives.
func TestPaperForcedWorkerExit(t *testing.T) {
	worker, capacity := testWorker(t), testCapacity(t)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	p, err := worker.image.prepare(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer p.cleanup()
	input, err := p.cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := p.cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if p.cmd.ProcessState == nil {
			_ = p.cmd.Process.Kill()
			_ = p.cmd.Wait()
		}
	}()
	const generation = 1<<53 + 1
	nonce := make([]byte, 32)
	rand.Read(nonce)
	var hello bytes.Buffer
	if err := rpc.WriteFrame(&hello, &wire.Frame{Major: rpc.Major, Generation: generation, Body: &wire.Frame_Hello{Hello: &wire.Hello{Nonce: nonce}}}); err != nil {
		t.Fatal(err)
	}
	for _, b := range hello.Bytes() {
		if _, err := input.Write([]byte{b}); err != nil {
			t.Fatal(err)
		}
	}
	ready, err := rpc.ReadFrame(output, generation)
	if err != nil || !bytes.Equal(ready.GetReady().GetNonce(), nonce) {
		t.Fatal("worker handshake failed", err)
	}
	req := fixture(t, "runtime-probe", "loop", "interrupted")
	req.Limits.Fuel = 1_000_000_000
	if err := rpc.WriteFrame(input, &wire.Frame{Major: rpc.Major, Generation: generation, Body: &wire.Frame_Invoke{Invoke: req}}); err != nil {
		t.Fatal(err)
	}
	if err := input.Close(); err != nil {
		t.Fatal(err)
	}
	if err := p.cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if reply, err := io.ReadAll(io.LimitReader(output, 1)); err != nil || len(reply) != 0 {
		t.Fatal("forced exit produced a response")
	}
	var exit *exec.ExitError
	if err := p.cmd.Wait(); !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatal("unexpected exit", err)
	}
	if p.cleanup() != nil || p.usage.PeakRSSBytes == 0 {
		t.Fatal("failed exit accounting")
	}
	verifyReaped(t, worker, capacity)
	req = fixture(t, "paper-index", "search", "replacement")
	req.Event.Payload = []byte("search")
	result, err := worker.supervise(ctx, capacity, testGrant(req), req)
	if err != nil || string(result.GetDecision().GetReply()) != "p002\np003" {
		t.Fatal("clean replacement did not run", err)
	}
	verifyReaped(t, worker, capacity)
}
