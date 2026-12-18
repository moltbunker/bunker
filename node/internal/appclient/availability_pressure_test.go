//go:build darwin || linux

package appclient

import (
	"context"
	"fmt"
	"reflect"
	"sync"
	"testing"
	"time"

	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/runtime/paper"
)

func TestReaderAvailabilityPressure(t *testing.T) {
	// D is the only seed. End the test before D becomes eligible, so a
	// completed lookup has a deterministic result without any peer traffic.
	const skew = 8 * time.Second
	g, cfg := signedReaderSchedule(t, skew, true)
	cfg.Seeds = cfg.Seeds[3:]
	h, db := readerTestHost(t, cfg)
	end := time.UnixMilli(g.Members()[3].Slot.StartsMS).Add(skew - time.Second)
	ctx, cancel := context.WithDeadline(t.Context(), end)
	var workers sync.WaitGroup
	defer func() {
		cancel()
		workers.Wait()
	}()
	r, err := OpenReaderWithSkew(ctx, h, db, cfg, skew)
	if err != nil {
		t.Fatal(err)
	}
	before := h.Stats()

	// Stall one transaction inside BEGIN IMMEDIATE. The disposable store
	// has a single connection, so actual reader checkpoint checks must wait.
	held, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	workers.Go(func() {
		_, err := db.HeldLeasesObserved(ctx, func() int64 {
			close(held)
			select {
			case <-release:
				return time.Now().UnixMilli()
			case <-ctx.Done():
				return 0
			}
		})
		done <- err
	})
	select {
	case <-held:
	case err := <-done:
		t.Fatal("transaction did not acquire the connection", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}

	uri := fmt.Sprintf("bunker://%x/paper-index@%x", cfg.Pin.Agent, cfg.Pin.Digest)
	start := func(parent context.Context) <-chan error {
		out := make(chan error, 1)
		workers.Go(func() {
			reply, err := r.Query(parent, uri, "search", []byte("pressure-test-canary"), cfg.Activation)
			if reply != nil {
				err = fmt.Errorf("unexpected application reply")
			}
			out <- err
		})
		return out
	}
	expect := func(result <-chan error, want error) {
		t.Helper()
		select {
		case got := <-result:
			if got != want {
				t.Fatalf("got %v, want %v", got, want)
			}
		case <-time.After(time.Second):
			t.Fatal("blocked waiting for", want)
		}
	}
	full := func() {
		t.Helper()
		deadline := time.Now().Add(time.Second)
		for len(r.slots) != 4 {
			if time.Now().After(deadline) {
				t.Fatal("did not admit four reads", len(r.slots))
			}
			time.Sleep(time.Millisecond)
		}
	}

	first, stopFirst := context.WithCancel(ctx)
	defer stopFirst()
	others, stopOthers := context.WithCancel(ctx)
	defer stopOthers()
	one := start(first)
	three := []<-chan error{start(others), start(others), start(others)}
	full()
	expect(start(ctx), paper.ErrBusy)
	if len(r.slots) != 4 || r.snapshot().Reader.Last != nil {
		t.Fatal("busy read displaced active work or recorded a completion")
	}

	// Cancellation must free a slot while the database is still blocked.
	stopFirst()
	expect(one, context.Canceled)
	if last := r.snapshot().Reader.Last; len(r.slots) != 3 || last == nil || last.Outcome != routing.ReadCanceled {
		t.Fatal("cancellation did not finish in the occupied store")
	}
	next := start(ctx)
	full()
	stopOthers()
	for _, result := range three {
		expect(result, context.Canceled)
	}
	if len(r.slots) != 1 {
		t.Fatal("replacement did not retain its admission")
	}
	close(release)
	expect(done, nil)
	expect(next, ErrUnavailable)

	status, err := r.Availability(ctx)
	if err != nil || status.Reader == nil || status.Reader.Last == nil || status.Reader.Last.CompletedMS <= 0 ||
		len(r.slots) != 0 || h.Stats() != before {
		t.Fatal("replacement failed to finish locally", err)
	}
	// Compare every field so no query bytes, peer identity, endpoint or
	// unearned attempt can survive in the operator's last observation.
	want := routing.DescribeAvailability(g, time.UnixMilli(status.ObservedMS), time.UnixMilli(status.EstimateMS), true)
	want.Reader = &routing.ReaderStatus{Seeds: 8, Last: &routing.ReadObservation{
		CompletedMS: status.Reader.Last.CompletedMS, Outcome: routing.ReadUnavailable,
	}}
	if !reflect.DeepEqual(status, want) {
		t.Fatal("reader exposed unexpected data or stale evidence after pressure")
	}
}
