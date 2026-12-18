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

func TestTrafficBudget(t *testing.T) {
	s, c := ready(t, limits())
	r := reserve(t, s, job("one"))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := r.ConsumeTraffic(ctx, 3); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled operation got %v", err)
	}
	for _, bytes := range []uint64{0, 9, math.MaxUint64} {
		if err := r.ConsumeTraffic(t.Context(), bytes); !errors.Is(err, ErrTraffic) {
			t.Fatalf("charge %d got %v", bytes, err)
		}
	}
	if err := r.ConsumeTraffic(t.Context(), 5); err != nil {
		t.Fatal(err)
	}
	c.Advance(10 * time.Millisecond)
	if err := r.ConsumeTraffic(t.Context(), 3); err != nil {
		t.Fatal(err)
	}
	if err := r.ConsumeTraffic(t.Context(), 1); !errors.Is(err, ErrTraffic) {
		t.Fatalf("exceeded job budget, got %v", err)
	}
	other := reserve(t, s, job("two"))
	if err := other.ConsumeTraffic(t.Context(), 8); err != nil {
		t.Fatalf("neighbor traffic got %v", err)
	}
	// All charges in a bucket expire at least one second after its last byte.
	c.Advance(time.Second - time.Nanosecond)
	if err := r.ConsumeTraffic(t.Context(), 6); !errors.Is(err, ErrTraffic) {
		t.Fatalf("early rollover got %v", err)
	}
	c.Advance(time.Nanosecond)
	if err := r.ConsumeTraffic(t.Context(), 8); err != nil {
		t.Fatal(err)
	}
}

func TestTrafficSurvivesReAdmission(t *testing.T) {
	l := limits()
	l.TrafficBytesPerSecond = 8
	s, c := ready(t, l)
	r := reserve(t, s, job("one"))
	if err := r.ConsumeTraffic(t.Context(), 6); err != nil {
		t.Fatal(err)
	}
	r.Release()
	c.Advance(time.Second - time.Nanosecond)
	next := reserve(t, s, job("two"))
	if err := next.ConsumeTraffic(t.Context(), 3); !errors.Is(err, ErrTraffic) {
		t.Fatalf("replacement job exceeded node budget, got %v", err)
	}
	if err := next.ConsumeTraffic(t.Context(), 2); err != nil {
		t.Fatalf("denied charge consumed budget, got %v", err)
	}
	c.Advance(time.Nanosecond)
	if err := next.ConsumeTraffic(t.Context(), 7); !errors.Is(err, ErrTraffic) {
		t.Fatalf("second boundary reset budget, got %v", err)
	}
	if err := next.ConsumeTraffic(t.Context(), 6); err != nil {
		t.Fatal(err)
	}
}

func TestTrafficRollingWindow(t *testing.T) {
	// Verify many bucket reuses against a precise one-second event history.
	l := limits()
	l.TrafficBytesPerSecond = 97
	s, c := ready(t, l)
	j := job("stream")
	j.TrafficBytesPerSecond = l.TrafficBytesPerSecond
	r := reserve(t, s, j)
	var accepted []time.Time
	cycles := 0
	for range 6000 {
		c.Advance(2 * time.Millisecond)
		now := c.Now()
		for len(accepted) > 0 && now.Sub(accepted[0]) >= time.Second {
			accepted = accepted[1:]
		}
		if err := r.ConsumeTraffic(t.Context(), 1); errors.Is(err, ErrTraffic) {
			continue
		} else if err != nil {
			t.Fatal(err)
		}
		accepted = append(accepted, now)
		cycles++
		if uint64(len(accepted)) > j.TrafficBytesPerSecond {
			t.Fatalf("charged %d bytes in a second", len(accepted))
		}
	}
	if cycles < 11*97 {
		t.Fatalf("allowed only %d bytes over 12 seconds", cycles)
	}
}

func TestConcurrentTraffic(t *testing.T) {
	s, _ := ready(t, limits())
	r := reserve(t, s, job("active"))
	var accepted atomic.Uint64
	var wg sync.WaitGroup
	for range 64 {
		wg.Go(func() {
			if err := r.ConsumeTraffic(t.Context(), 1); err == nil {
				accepted.Add(1)
			} else if !errors.Is(err, ErrTraffic) {
				t.Errorf("unexpected charge error %v", err)
			}
		})
	}
	wg.Wait()
	if got := accepted.Load(); got != 8 {
		t.Fatalf("accepted %d concurrent charges", got)
	}
}
