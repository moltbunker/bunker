//go:build darwin && arm64 && cgo

package runtime

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"

	"bunker.local/node/internal/scheduler"
)

func TestLocalAgentAdmission(t *testing.T) {
	// No worker is installed. Only a well-formed, pinned request may reach
	// the executable check. None of these calls should reserve resources.
	capacity := new(scheduler.Scheduler)
	header := []byte("\x00asm\x0d\x00\x01\x00")
	core := []byte("\x00asm\x01\x00\x00\x00")
	pin := sha256.Sum256(header)
	check := func(ctx context.Context, data []byte, expected [32]byte, route string, n int, want error) {
		t.Helper()
		out, err := RunLocalAgent(ctx, capacity, "", [32]byte{}, "", data, expected, route, make([]byte, n))
		if !errors.Is(err, want) || out != nil {
			t.Fatalf("got %v, want %v and no output", err, want)
		}
	}
	ctx := t.Context()
	check(ctx, header, pin, "reverse", 256<<10, ErrExecutable)
	check(ctx, header, sha256.Sum256(core), "reverse", 0, ErrInvocation)
	check(ctx, core, sha256.Sum256(core), "reverse", 0, ErrInvocation)
	check(ctx, header, pin, "reverse", 256<<10+1, ErrInvocation)
	for _, invalid := range []string{"", "\xff", strings.Repeat("x", 257)} {
		check(ctx, header, pin, invalid, 0, ErrInvocation)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	check(canceled, header, pin, "reverse", 0, context.Canceled)
}
