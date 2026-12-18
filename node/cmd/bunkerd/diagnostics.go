package main

import (
	"context"
	"sync"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/monitor"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/protobuf/proto"
)

// Share one short-lived measurement between concurrent readers and terminal
// refreshes. The caller cannot select a path or supply a probe command.
func hostDiagnostics(dir string, builder api.Builder) func(context.Context) (*v1.DiagnosticsReply, error) {
	var last *v1.DiagnosticsReply
	var measured time.Time
	var lock sync.Mutex
	return func(ctx context.Context) (*v1.DiagnosticsReply, error) {
		if !lock.TryLock() {
			return nil, api.ErrAgentBusy
		}
		defer lock.Unlock()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if last != nil && time.Since(measured) < 5*time.Second {
			return proto.Clone(last).(*v1.DiagnosticsReply), nil
		}
		ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		r := &v1.DiagnosticsReply{}
		r.MemoryFree, r.MemoryKnown = monitor.AvailableMemory(ctx)
		r.DiskFree, r.DiskKnown = monitor.AvailableDisk(dir)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		platformDiagnostics(ctx, builder, r)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		last, measured = proto.Clone(r).(*v1.DiagnosticsReply), time.Now()
		return r, nil
	}
}
