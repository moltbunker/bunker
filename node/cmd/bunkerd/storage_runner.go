//go:build (darwin && arm64 && cgo) || linux

package main

import (
	"context"
	"errors"

	"bunker.local/node/internal/agentstore"
	"bunker.local/node/internal/api"
	worker "bunker.local/node/internal/runtime"
	"bunker.local/node/internal/scheduler"
)

func storageRunner(cfg *api.Config, profile string) func(context.Context, []byte, [32]byte, []byte, string) ([]byte, error) {
	// Storage commands for one owner are serialized. Require the exact same
	// worker pin, namespace checks and capacity limits as other local guests.
	var runner *worker.LocalRunner
	capacity := cfg.Capacity
	return func(ctx context.Context, component []byte, digest [32]byte, state []byte, binding string) ([]byte, error) {
		if runner == nil {
			var err error
			runner, err = wasmRunner(ctx, profile)
			if err != nil {
				return nil, agentstore.ErrSandbox
			}
		}
		next, err := runner.RunPrivate(ctx, capacity, component, digest, state, binding)
		if errors.Is(err, scheduler.ErrCapacity) || errors.Is(err, scheduler.ErrSample) || errors.Is(err, scheduler.ErrPaused) || errors.Is(err, worker.ErrIsolation) || errors.Is(err, worker.ErrExecutable) {
			return nil, agentstore.ErrSandbox
		}
		return next, err
	}
}
