package scheduler

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"bunker.local/node/internal/settings"
	"bunker.local/node/internal/testkit"
)

func limits() settings.Limits {
	return settings.Limits{MaxJobs: 8, MemoryBytes: 16 << 20, StorageBytes: 24 << 20, TrafficBytesPerSecond: 64}
}

func job(id string) Job {
	return Job{ID: id, MemoryBytes: 2 << 20, StorageBytes: 3 << 20, TrafficBytesPerSecond: 8}
}

func sample(c *testkit.Clock) Sample {
	return Sample{
		ObservedAt: c.Now(), PowerKnown: true, PressureKnown: true, SleepKnown: true,
		FreeMemoryBytes: ControlMemoryBytes + 1<<30, FreeDiskBytes: ControlDiskBytes + 1<<30,
	}
}

func ready(t *testing.T, l settings.Limits) (*Scheduler, *testkit.Clock) {
	t.Helper()
	c := testkit.NewClock(time.Unix(1_800_000_000, 0))
	s, err := newScheduler(l, c.Now)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Update(sample(c)); err != nil {
		t.Fatal(err)
	}
	return s, c
}

func reserve(t *testing.T, s *Scheduler, j Job) *Reservation {
	t.Helper()
	r, err := s.Reserve(t.Context(), j)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Release)
	return r
}

func denied(t *testing.T, s *Scheduler, j Job, want error) {
	t.Helper()
	before := s.Stats()
	if r, err := s.Reserve(t.Context(), j); !errors.Is(err, want) || r != nil {
		t.Fatalf("reservation %v got (%v, %v), want (nil, %v)", j, r, err, want)
	}
	if got := s.Stats(); got != before {
		t.Fatalf("denial changed usage from %+v to %+v", before, got)
	}
}

func TestLimits(t *testing.T) {
	for _, invalid := range []settings.Limits{
		{MaxJobs: 257}, {MemoryBytes: 1<<40 + 1}, {StorageBytes: 1<<50 + 1}, {TrafficBytesPerSecond: 1<<40 + 1},
	} {
		if _, err := New(invalid); !errors.Is(err, ErrLimits) {
			t.Fatalf("invalid limits %+v got %v", invalid, err)
		}
	}
	s, err := New(settings.Limits{MaxJobs: 256, MemoryBytes: 1 << 40, StorageBytes: 1 << 50, TrafficBytesPerSecond: 1 << 40})
	if err != nil {
		t.Fatal(err)
	}
	denied(t, s, job("no-sample"), ErrSample)
	for _, l := range []settings.Limits{{}, {MaxJobs: 1}, {MemoryBytes: 1}} {
		s, _ := ready(t, l)
		denied(t, s, Job{ID: "disabled", MemoryBytes: 1}, ErrCapacity)
		if stats := s.Stats(); stats.Available || stats.Reason != "disabled" {
			t.Fatalf("disabled provider reports %+v", stats)
		}
	}
	s, _ = ready(t, settings.Limits{MaxJobs: 1, MemoryBytes: 1})
	denied(t, s, Job{ID: "disk", MemoryBytes: 1, StorageBytes: 1}, ErrCapacity)
	denied(t, s, Job{ID: "traffic", MemoryBytes: 1, TrafficBytesPerSecond: 1}, ErrCapacity)
	r := reserve(t, s, Job{ID: "compute", MemoryBytes: 1})
	if err := r.ConsumeTraffic(t.Context(), 1); !errors.Is(err, ErrTraffic) {
		t.Fatalf("zero traffic limit got %v", err)
	}
}

func TestHostEvents(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Sample)
		reason string
	}{
		{"unknown power", func(p *Sample) { p.PowerKnown = false }, "telemetry"},
		{"unknown sleep", func(p *Sample) { p.SleepKnown = false }, "telemetry"},
		{"unknown pressure", func(p *Sample) { p.PressureKnown = false }, "telemetry"},
		{"missing disk", func(p *Sample) { p.FreeDiskBytes = 0 }, "telemetry"},
		{"missing memory", func(p *Sample) { p.FreeMemoryBytes = 0 }, "telemetry"},
		{"battery", func(p *Sample) { p.OnBattery = true }, "battery"},
		{"sleep", func(p *Sample) { p.Sleeping = true }, "sleep"},
		{"memory pressure", func(p *Sample) { p.MemoryPressure = true }, "memory"},
		{"disk pressure", func(p *Sample) { p.DiskPressure = true }, "disk"},
		{"control memory", func(p *Sample) { p.FreeMemoryBytes = ControlMemoryBytes }, "memory"},
		{"control disk", func(p *Sample) { p.FreeDiskBytes = ControlDiskBytes - 1 }, "disk"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, c := ready(t, limits())
			r := reserve(t, s, job("active"))
			c.Advance(time.Second)
			p := sample(c)
			tc.change(&p)
			var updateErr error
			denyErr, trafficErr := ErrPaused, ErrPaused
			switch tc.reason {
			case "telemetry":
				updateErr, denyErr, trafficErr = ErrSample, ErrSample, ErrSample
			case "battery":
				trafficErr = nil // Existing jobs may finish on battery.
			}
			if err := s.Update(p); !errors.Is(err, updateErr) {
				t.Fatalf("update got %v, want %v", err, updateErr)
			}
			if stats := s.Stats(); stats.Available || stats.Reason != tc.reason || stats.ActiveJobs != 1 {
				t.Fatalf("unexpected status %+v", stats)
			}
			denied(t, s, job("second"), denyErr)
			if err := r.ConsumeTraffic(t.Context(), 1); !errors.Is(err, trafficErr) {
				t.Fatalf("traffic got %v, want %v", err, trafficErr)
			}
			c.Advance(time.Second)
			if err := s.Update(sample(c)); err != nil {
				t.Fatal(err)
			}
			reserve(t, s, job("second"))
		})
	}
}

func TestTelemetryAgesBeforeWakePoll(t *testing.T) {
	// No OS clock manipulation. Model the two readings of one sample.
	for _, tc := range []struct {
		active, wall time.Duration
		fresh        bool
	}{
		{0, 0, true},
		{time.Second, time.Second + WakeThreshold, true},
		{time.Second, time.Second + WakeThreshold + time.Nanosecond, false},
		{time.Second, 6 * time.Second, false},
		{SampleTTL - time.Nanosecond, SampleTTL - time.Nanosecond, true},
		{SampleTTL, SampleTTL - time.Nanosecond, false},
		{SampleTTL - time.Nanosecond, SampleTTL, false},
		{-time.Nanosecond, 0, false},
		{0, -time.Nanosecond, false},
	} {
		if got := recentAges(tc.active, tc.wall); got != tc.fresh {
			t.Errorf("active age %v, wall age %v: got fresh=%v", tc.active, tc.wall, got)
		}
	}
}

func TestTelemetryTime(t *testing.T) {
	s, c := ready(t, limits())
	for _, adjust := range []time.Duration{0, time.Hour, -time.Hour} {
		p := sample(c)
		p.ObservedAt = p.ObservedAt.Add(adjust)
		if err := s.Update(p); !errors.Is(err, ErrSample) {
			t.Fatalf("invalid sample offset %s got %v", adjust, err)
		}
		denied(t, s, job("stale"), ErrSample)
		c.Advance(time.Second)
		if err := s.Update(sample(c)); err != nil {
			t.Fatal(err)
		}
	}
	c.Advance(SampleTTL - time.Nanosecond)
	if !s.Stats().Available {
		t.Fatal("sample expired early")
	}
	c.Advance(time.Nanosecond)
	denied(t, s, job("expired"), ErrSample)
	c.Advance(8 * time.Hour)
	denied(t, s, job("wake"), ErrSample)
	if err := s.Update(sample(c)); err != nil {
		t.Fatal(err)
	}
	c.Advance(2 * time.Second)
	reserve(t, s, job("valid")).Release()
	c.Advance(-time.Second)
	denied(t, s, job("rollback"), ErrSample)
	if err := s.Update(sample(c)); !errors.Is(err, ErrSample) {
		t.Fatalf("premature recovery got %v", err)
	}
	c.Advance(2 * time.Second)
	denied(t, s, job("no-fresh-sample"), ErrSample)
	if err := s.Update(sample(c)); err != nil {
		t.Fatal(err)
	}
	reserve(t, s, job("recovered"))
}

func TestActiveHealthDuringDrain(t *testing.T) {
	s, c := ready(t, limits())
	r := reserve(t, s, job("existing"))
	s.Drain()
	check := func(want HostHealth) {
		t.Helper()
		if got := s.ActiveHealth(); got != want {
			t.Fatalf("active health %+v, want %+v", got, want)
		}
		if stats := s.Stats(); stats.Reason != "draining" || stats.ActiveJobs != 1 || stats.Available {
			t.Fatalf("drain state changed %+v", stats)
		}
	}
	update := func(p Sample) {
		t.Helper()
		c.Advance(time.Second)
		p.ObservedAt = c.Now()
		if err := s.Update(p); err != nil {
			t.Fatal(err)
		}
	}
	healthy := HostHealth{Fresh: true}
	check(healthy)
	p := sample(c)
	p.OnBattery = true
	update(p)
	check(healthy)
	p.Sleeping = true
	update(p)
	check(HostHealth{Fresh: true, Sleeping: true})
	p.MemoryPressure = true
	update(p)
	check(HostHealth{Fresh: true, Sleeping: true, MemoryPressure: true})
	p = sample(c)
	p.FreeMemoryBytes, p.FreeDiskBytes = ControlMemoryBytes, ControlDiskBytes
	update(p)
	check(HostHealth{Fresh: true, MemoryPressure: true, DiskPressure: true})
	update(sample(c))
	check(healthy)
	c.Advance(SampleTTL)
	check(HostHealth{})
	update(sample(c))
	check(healthy)
	c.Advance(-time.Millisecond)
	check(HostHealth{})
	r.Release()
	denied(t, s, job("replacement"), ErrPaused)
}

func TestReserveHostHeadroom(t *testing.T) {
	s, c := ready(t, limits())
	j := job("uses-all")
	c.Advance(time.Second)
	p := sample(c)
	p.FreeMemoryBytes = ControlMemoryBytes + j.MemoryBytes
	p.FreeDiskBytes = ControlDiskBytes + j.StorageBytes
	if err := s.Update(p); err != nil {
		t.Fatal(err)
	}
	denied(t, s, Job{ID: "disk", MemoryBytes: 1, StorageBytes: j.StorageBytes + 1}, ErrCapacity)
	denied(t, s, Job{ID: "memory", MemoryBytes: j.MemoryBytes + 1}, ErrCapacity)
	r := reserve(t, s, j)
	denied(t, s, Job{ID: "extra", MemoryBytes: 1}, ErrCapacity)
	// A new observation can report less free space than existing commitments.
	c.Advance(time.Second)
	p.ObservedAt = c.Now()
	p.FreeMemoryBytes++
	p.FreeDiskBytes--
	if err := s.Update(p); err != nil {
		t.Fatal(err)
	}
	denied(t, s, Job{ID: "underflow", MemoryBytes: 1, StorageBytes: 1}, ErrCapacity)
	r.Release()
	reserve(t, s, Job{ID: "recovered", MemoryBytes: 1})
}

func TestRepeatedRequestsAndFailure(t *testing.T) {
	s, _ := ready(t, limits())
	for _, id := range []string{"", "../", "bad id", "x\x00", strings.Repeat("a", 129)} {
		denied(t, s, job(id), ErrJob)
	}
	denied(t, s, Job{ID: "missing-memory"}, ErrJob)
	start := s.Stats()
	r := reserve(t, s, job("same"))
	denied(t, s, job("same"), ErrDuplicate)
	denied(t, s, Job{ID: "same", MemoryBytes: 1}, ErrDuplicate)
	denied(t, s, Job{ID: "memory", MemoryBytes: math.MaxUint64}, ErrCapacity)
	denied(t, s, Job{ID: "disk", MemoryBytes: 1, StorageBytes: math.MaxUint64}, ErrCapacity)
	denied(t, s, Job{ID: "rate", MemoryBytes: 1, TrafficBytesPerSecond: math.MaxUint64}, ErrCapacity)
	r.Release()
	r.Release()
	launchErr := errors.New("launch failed")
	run := func() error {
		next, err := s.Reserve(t.Context(), job("same"))
		if err != nil {
			return err
		}
		defer next.Release()
		r.Release()
		if err = r.ConsumeTraffic(t.Context(), 1); !errors.Is(err, ErrReleased) || s.Stats().ActiveJobs != 1 {
			t.Fatalf("obsolete handle interfered with replacement, got %v", err)
		}
		return launchErr
	}
	if err := run(); !errors.Is(err, launchErr) || s.Stats() != start {
		t.Fatalf("failure cleanup got %v, %+v", err, s.Stats())
	}
}

func TestCancellationAndDrain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := ready(t, limits())
		ctx, cancel := context.WithCancel(t.Context())
		r, err := s.Reserve(ctx, job("active"))
		if err != nil {
			t.Fatal(err)
		}
		cancel()
		if err := r.ConsumeTraffic(t.Context(), 1); !errors.Is(err, ErrReleased) {
			t.Fatalf("canceled job traffic got %v", err)
		}
		synctest.Wait()
		if got, err := s.Reserve(ctx, job("inactive")); !errors.Is(err, context.Canceled) || got != nil {
			t.Fatalf("canceled reservation got %v", err)
		}
		if stats := s.Stats(); stats != (Stats{Available: true, Reason: "ready"}) {
			t.Fatalf("usage after cancellation %+v", stats)
		}
		current := reserve(t, s, job("active"))
		s.Drain()
		s.Drain()
		denied(t, s, job("new"), ErrPaused)
		if err := current.ConsumeTraffic(t.Context(), 1); err != nil {
			t.Fatal(err)
		}
		current.Release()
		if stats := s.Stats(); stats != (Stats{Draining: true, Reason: "draining"}) {
			t.Fatalf("usage after drain %+v", stats)
		}
	})
}

func TestConcurrentReservations(t *testing.T) {
	for _, dimension := range []string{"jobs", "memory", "disk", "traffic"} {
		t.Run(dimension, func(t *testing.T) {
			l := limits()
			switch dimension {
			case "jobs":
				l.MaxJobs /= 2
			case "memory":
				l.MemoryBytes /= 2
			case "disk":
				l.StorageBytes /= 2
			case "traffic":
				l.TrafficBytesPerSecond /= 2
			}
			s, _ := ready(t, l)
			start := s.Stats()
			var wg sync.WaitGroup
			var accepted [64]*Reservation
			for i := range accepted {
				wg.Go(func() {
					r, err := s.Reserve(t.Context(), job(fmt.Sprintf("job-%d", i)))
					if err != nil && !errors.Is(err, ErrCapacity) {
						t.Errorf("unexpected admission error %v", err)
					}
					accepted[i] = r
				})
			}
			wg.Wait()
			got := s.Stats()
			if got.ActiveJobs != 4 || got.MemoryBytes != 8<<20 || got.StorageBytes != 12<<20 || got.TrafficBytesPerSecond != 32 {
				t.Fatalf("wrong usage %+v", got)
			}
			n := 0
			for _, r := range accepted {
				if r != nil {
					n++
					wg.Go(r.Release)
					wg.Go(r.Release)
				}
			}
			wg.Wait()
			if n != 4 || s.Stats() != start {
				t.Fatalf("accepted %d jobs, final usage %+v", n, s.Stats())
			}
		})
	}
}

func TestConcurrentRetriesAndCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := ready(t, limits())
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var wg sync.WaitGroup
		const retries = 32
		acquired := make(chan *Reservation, retries)
		for range retries {
			wg.Go(func() {
				r, err := s.Reserve(ctx, job("single"))
				if err == nil {
					acquired <- r
				} else if !errors.Is(err, ErrDuplicate) {
					t.Errorf("duplicate returned %v", err)
				}
			})
		}
		wg.Wait()
		if len(acquired) != 1 || s.Stats().ActiveJobs != 1 {
			t.Fatalf("acquired %d handles on retries", len(acquired))
		}
		r := <-acquired
		wg.Go(cancel)
		wg.Go(r.Release)
		wg.Go(s.Drain)
		wg.Go(func() {
			if err := r.ConsumeTraffic(t.Context(), 1); err != nil && !errors.Is(err, ErrReleased) {
				t.Errorf("traffic during cancellation got %v", err)
			}
		})
		wg.Wait()
		synctest.Wait()
		if stats := s.Stats(); stats != (Stats{Draining: true, Reason: "draining"}) {
			t.Fatalf("unexpected usage after concurrent shutdown %+v", stats)
		}
	})
}
