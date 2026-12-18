package scheduler

import (
	"context"
	"errors"
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func trafficBatch(t *testing.T, s *Scheduler, lifetime context.Context, jobs ...Job) *Batch {
	t.Helper()
	b, err := s.ReserveBatch(lifetime, jobs)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Release)
	return b
}

func checkBatchCharge(t *testing.T, b *Batch, ctx context.Context, n uint64, want error) {
	t.Helper()
	if err := b.ConsumeTraffic(ctx, n); !errors.Is(err, want) {
		t.Fatalf("charge %d returned %v, want %v", n, err, want)
	}
}

func TestBatchTrafficUsesOnlyFirstJob(t *testing.T) {
	ctx := t.Context()
	s, c := ready(t, limits())
	control, worker := job("transfer"), job("worker")
	control.TrafficBytesPerSecond = 3
	worker.TrafficBytesPerSecond = 40
	b := trafficBatch(t, s, ctx, control, worker)
	before := s.Stats()
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	checkBatchCharge(t, b, canceled, 1, context.Canceled)
	checkBatchCharge(t, b, nil, 1, ErrTraffic)
	for _, n := range []uint64{0, 4, math.MaxUint64} {
		checkBatchCharge(t, b, ctx, n, ErrTraffic)
	}
	checkBatchCharge(t, b, ctx, 2, nil)
	checkBatchCharge(t, b, ctx, 2, ErrTraffic)
	checkBatchCharge(t, b, ctx, 1, nil)
	checkBatchCharge(t, b, ctx, 1, ErrTraffic)
	if s.Stats() != before {
		t.Fatal("charging changed reserved capacity")
	}
	c.Advance(time.Second - time.Nanosecond)
	checkBatchCharge(t, b, ctx, 1, ErrTraffic)
	c.Advance(time.Nanosecond)
	checkBatchCharge(t, b, ctx, 3, nil)
	b.Release()
	control.TrafficBytesPerSecond = 0
	b = trafficBatch(t, s, ctx, control, worker)
	checkBatchCharge(t, b, ctx, 1, ErrTraffic)
}

func TestBatchTrafficSurvivesLeaseReplacement(t *testing.T) {
	ctx := t.Context()
	l := limits()
	l.TrafficBytesPerSecond = 8
	s, c := ready(t, l)
	for _, empty := range []*Batch{nil, {}, {s: s}} {
		checkBatchCharge(t, empty, ctx, 1, ErrReleased)
	}
	life, cancel := context.WithCancel(ctx)
	defer cancel()
	b := trafficBatch(t, s, life, job("same"))
	checkBatchCharge(t, b, ctx, 6, nil)
	cancel()
	checkBatchCharge(t, b, ctx, 1, ErrReleased)
	b.Release()
	next := trafficBatch(t, s, ctx, job("same"))
	checkBatchCharge(t, b, ctx, 1, ErrReleased)
	checkBatchCharge(t, next, ctx, 3, ErrTraffic)
	checkBatchCharge(t, next, ctx, 2, nil)
	next.Release()
	// A conventional reservation shares the node window with both leases.
	r := reserve(t, s, job("same"))
	if err := r.ConsumeTraffic(ctx, 1); !errors.Is(err, ErrTraffic) {
		t.Fatalf("released batch refunded traffic: %v", err)
	}
	c.Advance(time.Second)
	if err := r.ConsumeTraffic(ctx, 7); err != nil {
		t.Fatal(err)
	}
	r.Release()
	last := trafficBatch(t, s, ctx, job("same"))
	checkBatchCharge(t, last, ctx, 2, ErrTraffic)
	checkBatchCharge(t, last, ctx, 1, nil)
}

func TestBatchTrafficRechecksHealth(t *testing.T) {
	ctx := t.Context()
	s, c := ready(t, limits())
	b := trafficBatch(t, s, ctx, job("transfer"), job("worker"))
	c.Advance(SampleTTL)
	checkBatchCharge(t, b, ctx, 1, ErrSample)
	for _, adjust := range []func(*Sample){
		func(p *Sample) { p.Sleeping = true },
		func(p *Sample) { p.MemoryPressure = true },
		func(p *Sample) { p.FreeDiskBytes = ControlDiskBytes },
	} {
		c.Advance(time.Millisecond)
		p := sample(c)
		adjust(&p)
		if err := s.Update(p); err != nil {
			t.Fatal(err)
		}
		checkBatchCharge(t, b, ctx, 1, ErrPaused)
	}
	c.Advance(time.Millisecond)
	if err := s.Update(sample(c)); err != nil {
		t.Fatal(err)
	}
	checkBatchCharge(t, b, ctx, 8, nil)
}

func TestBatchTrafficConcurrentAccountingAndRelease(t *testing.T) {
	ctx := t.Context()
	life, cancel := context.WithCancel(ctx)
	defer cancel()
	l := limits()
	l.TrafficBytesPerSecond = 8
	s, c := ready(t, l)
	b := trafficBatch(t, s, life, job("lease"))
	var count atomic.Uint64
	var group sync.WaitGroup
	for range 64 {
		group.Go(func() {
			if err := b.ConsumeTraffic(ctx, 1); err == nil {
				count.Add(1)
			} else if !errors.Is(err, ErrTraffic) {
				t.Errorf("charge failed: %v", err)
			}
		})
	}
	group.Wait()
	if count.Load() != 8 {
		t.Fatalf("concurrent charges admitted %d bytes", count.Load())
	}
	c.Advance(time.Second)
	count.Store(0)
	start := make(chan struct{})
	for range 64 {
		group.Go(func() {
			<-start
			err := b.ConsumeTraffic(ctx, 1)
			if err == nil {
				count.Add(1)
			} else if !errors.Is(err, ErrReleased) && !errors.Is(err, ErrTraffic) {
				t.Errorf("unexpected charge result: %v", err)
			}
		})
	}
	group.Go(func() { <-start; cancel() })
	for range 4 {
		group.Go(func() { <-start; b.Release() })
	}
	close(start)
	group.Wait()
	if count.Load() > 8 || s.Stats().ActiveJobs != 0 {
		t.Fatal("released batch overspent or retained capacity")
	}
	replacement := trafficBatch(t, s, ctx, job("lease"))
	checkBatchCharge(t, b, ctx, 1, ErrReleased)
	if left := 8 - count.Load(); left > 0 {
		checkBatchCharge(t, replacement, ctx, left, nil)
	}
	checkBatchCharge(t, replacement, ctx, 1, ErrTraffic)
}
