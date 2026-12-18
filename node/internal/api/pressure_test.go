package api

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/settings"
	"google.golang.org/grpc"
)

type stalled struct {
	grpc.ServerStreamingServer[v1.Status]
	ctx     context.Context
	waiting chan struct{}
	sent    atomic.Uint32
}

func (s *stalled) Context() context.Context { return s.ctx }
func (s *stalled) Send(_ *v1.Status) error {
	if s.sent.Add(1) == 1 {
		close(s.waiting)
	}
	<-s.ctx.Done()
	return s.ctx.Err()
}

func TestStalledWatcherDoesNotHoldNodeCapacity(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	f := authSetup(t)
	budget, err := scheduler.New(settings.Limits{MaxJobs: 1, MemoryBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	if err := budget.Update(scheduler.Sample{ObservedAt: time.Now(), PowerKnown: true, SleepKnown: true, PressureKnown: true, FreeMemoryBytes: 1 << 30, FreeDiskBytes: 1 << 30}); err != nil {
		t.Fatal(err)
	}
	r, err := budget.Reserve(ctx, scheduler.Job{ID: "one", MemoryBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Release()
	c := &control{auth: f.server, cfg: Config{Capacity: budget}, watches: make(chan struct{}, 1), commits: make(chan struct{}, 1), changed: make(chan struct{}), halt: make(chan struct{}), cursor: 1}
	response := f.issue(t, "desktop")
	request := &v1.WatchRequest{Header: f.header()}
	request.Header.Nonce = response.Nonce
	request.Header.Proof, err = requestMAC(f.server.keys["desktop"], response.ServerProof, v1.Control_Watch_FullMethodName, request)
	if err != nil {
		t.Fatal(err)
	}
	watchCtx, stop := context.WithCancel(f.ctx)
	defer stop()
	slow := &stalled{ctx: watchCtx, waiting: make(chan struct{})}
	done := make(chan error, 1)
	go func() { done <- c.Watch(request, slow) }()
	select {
	case <-slow.waiting:
	case <-ctx.Done():
		t.Fatal("watch did not reach stream")
	case err := <-done:
		t.Fatal(err)
	}
	refreshed := make(chan bool, 1)
	go func() {
		snap, _ := c.snapshot()
		if snap.ActiveJobs != 1 || c.drain(ctx) != nil {
			refreshed <- false
			return
		}
		r.Release()
		for range 500 {
			c.mu.Lock()
			c.notifyLocked()
			c.mu.Unlock()
		}
		snap, _ = c.snapshot()
		refreshed <- snap.ActiveJobs == 0 && snap.State == v1.Status_STATE_DRAINING && budget.Stats().Draining
	}()
	select {
	case ok := <-refreshed:
		if !ok {
			t.Fatal("control state unavailable")
		}
	case <-ctx.Done():
		t.Fatal("stalled watcher blocked control")
	}
	stop()
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("stalled watcher retained")
	}
	if slow.sent.Load() != 1 || len(c.watches) != 0 {
		t.Fatal("unbounded event accumulation")
	}
}
