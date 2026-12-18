//go:build darwin && arm64 && cgo && builder_vm

package main

import (
	"context"
	"strconv"
	"sync"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/artifacts"
	"bunker.local/node/internal/authoring"
	"bunker.local/node/internal/build"
	"bunker.local/node/internal/build/vmimage"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// The VM guard re-executes its parent, with a private argument and inherited pipes.
func init() { build.EnterBuilderChild() }

var macWasmPins, macRustImage, macTSImage, macJSImage, macPythonImage, macGoImage string

// Only one VM pair or local test runs at a time across all clients.
type macBuilder struct {
	kit  authoring.Kit
	busy sync.Mutex
}

func localBuilder() api.Builder {
	if macWasmPins == "" {
		return nil
	}
	return &macBuilder{kit: authoring.Kit{Pins: macWasmPins, Rust: macRustImage, TS: macTSImage, JS: macJSImage, Python: macPythonImage, Go: macGoImage}}
}

func (b *macBuilder) Inspect(ctx context.Context, q *v1.InspectBuildRequest) (*v1.BuildReview, error) {
	raw, n, err := b.kit.Inspect(ctx, q.Directory)
	if n > artifacts.MaxSize {
		return nil, status.Error(codes.OutOfRange, strconv.FormatUint(n, 10))
	}
	if err != nil {
		return nil, status.Error(codes.FailedPrecondition, "invalid build")
	}
	return &v1.BuildReview{RequestId: q.Header.RequestId, Receipt: raw, ComponentBytes: n}, nil
}

func (b *macBuilder) Build(ctx context.Context, q *v1.BuildAgentRequest) (*v1.BuildAgentReply, error) {
	if !b.busy.TryLock() {
		return nil, status.Error(codes.ResourceExhausted, "wasm_create_capacity")
	}
	defer b.busy.Unlock()
	op := authoring.Operation{Directory: q.Directory, Language: q.Language, Route: q.Route, SaveSource: q.SaveSource}
	if err := b.kit.Process(ctx, &op, q.Source, q.Input, [32]byte(q.SourceSha256), [32]byte(q.ExpectedSha256), true); err != nil {
		// Process emits only a fixed stage code.
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	}
	return &v1.BuildAgentReply{RequestId: q.Header.RequestId, Receipt: op.Receipt, Reply: op.Reply}, nil
}

func (b *macBuilder) Test(ctx context.Context, q *v1.TestBuildRequest) (*v1.TestBuildReply, error) {
	if !b.busy.TryLock() {
		return nil, status.Error(codes.ResourceExhausted, "wasm_create_capacity")
	}
	defer b.busy.Unlock()
	pin := [32]byte(q.ComponentSha256)
	raw, err := vmimage.ReadPinned(ctx, q.Component, pin, artifacts.MaxSize)
	if err != nil {
		return nil, status.Error(codes.FailedPrecondition, "invalid component")
	}
	op := authoring.Operation{Directory: q.ProposalDirectory, Route: q.Route}
	if err = b.kit.Process(ctx, &op, raw, q.Input, pin, [32]byte{}, false); err != nil {
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	}
	return &v1.TestBuildReply{RequestId: q.Header.RequestId, ComponentSha256: q.ComponentSha256, Reply: op.Reply}, nil
}
