package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"sync/atomic"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/profile"
	"bunker.local/node/internal/storage"
)

// Each stopped-profile operation gets a temporary control socket. Only the
// selected method is authorized, even for an authenticated CLI connection.
func serveMaintenance(ctx context.Context, ready io.Writer, cfg api.Config) (result error) {
	done := make(chan struct{})
	var prefix string
	switch {
	case cfg.ApplyPaperBuild != nil && cfg.WasmReader == nil && cfg.ProviderControl == nil:
		prefix = "bunker-paper-"
		cfg.ApplyPaperBuild = singleControlCall(ctx, done, cfg.ApplyPaperBuild)
	case cfg.ProviderControl != nil && cfg.WasmReader == nil && cfg.ApplyPaperBuild == nil:
		prefix = "bunker-maint-"
		cfg.DesktopLifecycle, cfg.ProviderControlOnly = true, true
		cfg.ProviderControl = singleControlCall(ctx, done, cfg.ProviderControl)
	case cfg.WasmReader != nil && cfg.ProviderControl == nil && cfg.ApplyPaperBuild == nil:
		prefix = "bunker-reader-"
		cfg.WasmReader = singleControlCall(ctx, done, cfg.WasmReader)
	default:
		return api.ErrLocal
	}
	dir, err := os.MkdirTemp("/tmp", prefix)
	if err != nil {
		return errProfile
	}
	initial, err := os.Lstat(dir)
	if err != nil {
		return errProfile
	}
	defer func() {
		if current, err := os.Lstat(dir); err != nil || !os.SameFile(initial, current) || os.RemoveAll(dir) != nil {
			result = errShutdown
		}
	}()
	temp, err := profile.OpenExisting(dir)
	if err != nil {
		return errProfile
	}
	defer temp.Close()
	state, err := storage.Open(ctx, temp.Dir())
	if err != nil {
		return errStorage
	}
	defer state.Close()
	cfg.Dir, cfg.State = temp.Dir(), state
	server, err := api.Start(cfg)
	if err != nil {
		return err
	}
	defer func() {
		stop, end := context.WithTimeout(context.Background(), 2*time.Second)
		defer end()
		if server.Shutdown(stop) != nil {
			result = errShutdown
		}
	}()
	// Only the fresh endpoint travels over the parent pipe. Decisions and
	// results always use the authenticated socket, even for an initial read.
	if _, err := fmt.Fprintln(ready, temp.Dir()); err != nil {
		return api.ErrLocal
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func singleControlCall[Request, Reply any](ctx context.Context, done chan<- struct{},
	apply func(context.Context, *Request) (*Reply, error)) func(context.Context, *Request) (*Reply, error) {
	var used atomic.Bool
	return func(call context.Context, req *Request) (*Reply, error) {
		if !used.CompareAndSwap(false, true) {
			return nil, api.ErrLocal
		}
		defer close(done)
		call, finish := context.WithCancel(call)
		stop := context.AfterFunc(ctx, finish)
		defer stop()
		defer finish()
		return apply(call, req)
	}
}
