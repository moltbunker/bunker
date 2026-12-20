//go:build (darwin && arm64 && cgo) || linux

package runtime

import (
	"context"
	"crypto/sha256"
	"strings"
	"testing"

	wire "bunker.local/node/internal/rpc/workerv1"
	"bunker.local/node/internal/scheduler"
)

func TestPrivateAgentAdmission(t *testing.T) {
	r := new(LocalRunner)
	capacity := new(scheduler.Scheduler)
	header := []byte("\x00asm\x0d\x00\x01\x00")
	pin := sha256.Sum256(header)
	check := func(ctx context.Context, data []byte, expected [32]byte, state []byte, binding string, want error) {
		t.Helper()
		out, err := r.RunPrivate(ctx, capacity, data, expected, state, binding)
		if err != want || out != nil {
			t.Fatal("unexpected admission result", err)
		}
	}
	ctx := t.Context()
	check(ctx, header, pin, make([]byte, maxPrivateState), "", ErrExecutable)
	check(ctx, header, pin, nil, "search", ErrExecutable)
	check(ctx, header, pin, make([]byte, maxPrivateState+1), "", ErrInvocation)
	check(ctx, header, pin, []byte{1}, "search", ErrInvocation)
	check(ctx, header, sha256.Sum256(nil), nil, "", ErrInvocation)
	check(ctx, []byte("not a component"), pin, nil, "", ErrInvocation)
	for _, bad := range []string{"Search", "a/b", "https://invalid.invalid", "1", "a\n", strings.Repeat("x", 64)} {
		check(ctx, header, pin, nil, bad, ErrInvocation)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	check(canceled, header, pin, nil, "", context.Canceled)
}

func TestPrivateAgentProposal(t *testing.T) {
	tool := &wire.Effect{Kind: wire.Effect_KIND_TOOL, Binding: "search"}
	for _, state := range [][]byte{{}, {0, 1, 2}, make([]byte, maxPrivateState)} {
		got, err := privateProposal(&wire.Decision{NextState: state}, "")
		if err != nil || got == nil || len(got) != len(state) {
			t.Fatal("lost snapshot presence")
		}
	}
	if out, err := privateProposal(&wire.Decision{Effects: []*wire.Effect{tool}}, "search"); err != nil || out != nil {
		t.Fatal("expected tool proposal")
	}
	for _, d := range []*wire.Decision{
		nil, {}, {Reply: []byte{}}, {Reply: []byte{}, NextState: []byte{}}, {NextState: make([]byte, maxPrivateState+1)},
		{NextState: []byte{}, Effects: []*wire.Effect{tool}},
		{Reply: []byte{}, Effects: []*wire.Effect{tool}},
		{Effects: []*wire.Effect{nil}}, {Effects: []*wire.Effect{tool, tool}},
		{Effects: []*wire.Effect{{Kind: wire.Effect_KIND_SEND, Binding: "search"}}},
		{Effects: []*wire.Effect{{Kind: wire.Effect_KIND_TOOL, Binding: "other"}}},
		{Effects: []*wire.Effect{{Kind: wire.Effect_KIND_TOOL, Binding: "search", Payload: []byte{1}}}},
	} {
		for _, binding := range []string{"", "search"} {
			if out, err := privateProposal(d, binding); err == nil || out != nil {
				t.Fatal("unexpected output accepted")
			}
		}
	}
}
