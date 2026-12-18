package api

import (
	"context"
	"encoding/binary"
	"errors"
	"sync"
	"testing"
	"time"

	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
)

func TestInvocationBookScopeAndCancellation(t *testing.T) {
	var b invocationBook
	id := invocationKey("cli-a", "q")
	other := invocationKey("cli-b", "q")
	cancelID := invocationKey("cli-a", "stop")
	ctx, deadline := context.WithTimeout(t.Context(), 2*time.Second)
	defer deadline()
	job, cancel := context.WithCancel(ctx)
	defer cancel()
	if err := b.cancel(ctx, cancelID, id); err != missingInvocation {
		t.Fatal(err)
	}
	if err := b.begin(id, cancel); err != nil {
		t.Fatal(err)
	}
	if b.begin(id, cancel) != duplicateInvocation || b.cancel(ctx, cancelID, id) != duplicateInvocation ||
		b.cancel(ctx, invocationKey("cli-b", "stop"), other) != missingInvocation || job.Err() != nil {
		t.Fatal("wrong owner or replay accepted")
	}
	stopped, abort := context.WithCancel(ctx)
	abort()
	if !errors.Is(b.cancel(stopped, invocationKey("cli-a", "abort"), id), context.Canceled) || job.Err() != nil {
		t.Fatal("pre-canceled request affected active invocation")
	}
	cancelID = invocationKey("cli-a", "stop2")
	result := make(chan error, 1)
	go func() { result <- b.cancel(ctx, cancelID, id) }()
	<-job.Done()
	if ctx.Err() != nil || b.cancel(ctx, cancelID, id) != duplicateInvocation || b.cancel(ctx, invocationKey("cli-a", "other"), id) != missingInvocation {
		t.Fatal("cancellation did not own the active invocation")
	}
	select {
	case <-result:
		t.Fatal("acknowledged cancel before cleanup")
	default:
	}
	if !b.finish(id) || <-result != nil || b.active != 0 {
		t.Fatal("cancel acknowledgment or cleanup failed")
	}
	if b.begin(id, cancel) != duplicateInvocation || b.begin(cancelID, cancel) != duplicateInvocation {
		t.Fatal("terminal ID reused")
	}
	if b.begin(other, cancel) != nil || b.finish(other) {
		t.Fatal("cross caller alias")
	}
}

func TestInvocationBookCompletionRace(t *testing.T) {
	ctx, done := context.WithTimeout(t.Context(), 3*time.Second)
	defer done()
	target, stop := invocationKey("cli", "q"), invocationKey("cli", "cancel")
	for range 200 {
		var b invocationBook
		job, cancel := context.WithCancel(ctx)
		if b.begin(target, cancel) != nil {
			t.Fatal("begin")
		}
		result := make(chan error, 1)
		go func() { result <- b.cancel(ctx, stop, target) }()
		canceled := b.finish(target)
		err := <-result
		if canceled && (err != nil || job.Err() != context.Canceled) || !canceled && (err != missingInvocation || job.Err() != nil) {
			t.Fatalf("inconsistent terminal outcome, canceled=%t, err=%v", canceled, err)
		}
		cancel()
	}
}

func TestInvocationBookShutdownAndTimeout(t *testing.T) {
	var b invocationBook
	ctx, done := context.WithTimeout(t.Context(), 3*time.Second)
	defer done()
	target, stop := invocationKey("cli", "q"), invocationKey("cli", "cancel")
	job, cancel := context.WithCancel(ctx)
	defer cancel()
	if b.begin(target, cancel) != nil {
		t.Fatal("begin")
	}
	waiting, abort := context.WithCancel(ctx)
	defer abort()
	result := make(chan error, 1)
	go func() { result <- b.cancel(waiting, stop, target) }()
	<-job.Done()
	abort()
	if !errors.Is(<-result, context.Canceled) || b.begin(target, cancel) != duplicateInvocation || !b.finish(target) {
		t.Fatal("request timeout lost cancellation claim")
	}
	var workers sync.WaitGroup
	for i := range 32 {
		key := [32]byte{byte(i)}
		job, cancel := context.WithCancel(ctx)
		if b.begin(key, cancel) != nil {
			cancel()
			t.Fatal("begin")
		}
		workers.Go(func() {
			defer cancel()
			<-job.Done()
			if !b.finish(key) {
				t.Error("uncanceled job on shutdown")
			}
		})
	}
	b.stop()
	b.stop()
	workers.Wait()
	if ctx.Err() != nil || b.active != 0 || b.begin([32]byte{34}, cancel) != unavailable {
		t.Fatal("shutdown left admission open")
	}
}

func TestInvocationBookCapacity(t *testing.T) {
	var b invocationBook
	ctx, done := context.WithTimeout(t.Context(), 5*time.Second)
	defer done()
	target := invocationKey("cli", "active")
	job, cancel := context.WithCancel(ctx)
	defer cancel()
	if b.begin(target, cancel) != nil {
		t.Fatal("begin")
	}
	for i := range maxInvocationIDs - 2 {
		var id [32]byte
		binary.BigEndian.PutUint64(id[:], uint64(i))
		if b.cancel(ctx, id, invocationKey("cli", "missing")) != missingInvocation {
			t.Fatal("premature exhaustion")
		}
	}
	spare := invocationKey("cli", "spare")
	if b.begin(spare, cancel) != full || b.cancel(ctx, spare, invocationKey("cli", "missing")) != full {
		t.Fatal("cancellation reserve consumed")
	}
	result := make(chan error, 1)
	go func() { result <- b.cancel(ctx, spare, target) }()
	<-job.Done()
	if !b.finish(target) || <-result != nil || len(b.entries) != maxInvocationIDs || b.active != 0 {
		t.Fatal("live job could not be canceled at capacity")
	}
}

func TestInvocationHandlerRefusesMissingAuthority(t *testing.T) {
	c := control{auth: &auth{generation: 3}}
	req := &v1.InvokeRequest{Header: &v1.Header{Major: rpc.Major, Profile: "p", RequestId: "q"}, Generation: 3, Route: v1.InvokeRequest_ROUTE_SEARCH}
	ctx := context.WithValue(t.Context(), callerKey{}, "cli-a")
	for _, role := range []string{"", "desktop", "lifecycle"} {
		if _, err := c.Invoke(context.WithValue(ctx, roleKey{}, role), req); err != denied {
			t.Fatal("unauthorized invocation")
		}
	}
	ctx = context.WithValue(ctx, roleKey{}, "cli")
	if _, err := c.Invoke(ctx, nil); err != invalid {
		t.Fatal("nil invocation accepted")
	}
	if _, err := c.CancelInvocation(ctx, nil); err != invalid {
		t.Fatal("nil cancellation accepted")
	}
	if _, err := c.Invoke(ctx, req); err != unavailable {
		t.Fatal("missing service accepted")
	}
	req.Generation = 0
	if _, err := c.Invoke(ctx, req); err != invalid || len(c.invocations.entries) != 0 {
		t.Fatal("unspecified generation accepted")
	}
}
