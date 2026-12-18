package scheduler

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"bunker.local/node/internal/settings"
)

func TestBatchHeadroomExactAndOverflow(t *testing.T) {
	s, _ := ready(t, limits())
	reserve(t, s, job("existing"))
	before := s.Stats()
	jobs := []Job{job("lease-1"), job("lease-2")}
	exact := settings.Limits{MaxJobs: 5, MemoryBytes: 10 << 20, StorageBytes: 15 << 20, TrafficBytesPerSecond: 40}
	for _, spare := range []settings.Limits{
		{MaxJobs: exact.MaxJobs + 1}, {MemoryBytes: exact.MemoryBytes + 1},
		{StorageBytes: exact.StorageBytes + 1}, {TrafficBytesPerSecond: exact.TrafficBytesPerSecond + 1},
		{MaxJobs: math.MaxUint32}, {MemoryBytes: math.MaxUint64},
		{StorageBytes: math.MaxUint64}, {TrafficBytesPerSecond: math.MaxUint64},
	} {
		b, err := s.ReserveBatchWithHeadroom(t.Context(), jobs, spare)
		if !errors.Is(err, ErrCapacity) || b != nil || s.Stats() != before {
			t.Fatalf("spare %+v changed capacity or returned %v", spare, err)
		}
	}
	for _, value := range []uint32{1, 5000, math.MaxUint32} {
		b, err := s.ReserveBatchWithHeadroom(t.Context(), jobs, settings.Limits{ShutdownMS: value})
		if !errors.Is(err, ErrLimits) || b != nil || s.Stats() != before {
			t.Fatal("invalid spare shutdown budget", err)
		}
	}
	b, err := s.ReserveBatchWithHeadroom(t.Context(), jobs, exact)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Release()
	if got, _ := s.Remaining(); got != exact {
		t.Fatalf("headroom charged to batch: %+v", got)
	}
	if got, err := b.Ceiling(); err != nil || got != limits() {
		t.Fatal("headroom altered provider ceiling", got, err)
	}
	b.Release()
	if s.Stats() != before {
		t.Fatal("release changed existing reservations")
	}
}

func TestBatchHeadroomUsesHostCapacity(t *testing.T) {
	s, c := ready(t, limits())
	spare := settings.Limits{MaxJobs: 1, MemoryBytes: 2 << 20, StorageBytes: 3 << 20}
	jobs := []Job{job("lease")}
	for _, less := range []string{"memory", "disk", "neither"} {
		c.Advance(time.Second)
		p := sample(c)
		p.FreeMemoryBytes = ControlMemoryBytes + 4<<20
		p.FreeDiskBytes = ControlDiskBytes + 6<<20
		switch less {
		case "memory":
			p.FreeMemoryBytes--
		case "disk":
			p.FreeDiskBytes--
		}
		if err := s.Update(p); err != nil {
			t.Fatal(err)
		}
		b, err := s.ReserveBatchWithHeadroom(t.Context(), jobs, spare)
		if less != "neither" {
			if b != nil || !errors.Is(err, ErrCapacity) || s.Stats().ActiveJobs != 0 {
				t.Fatal("spent control reserve", less, err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		defer b.Release()
		reserve(t, s, job("worker"))
	}
}

func TestBatchHeadroomConcurrentAndCanceled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := ready(t, limits())
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		spare := settings.Limits{MaxJobs: 2, MemoryBytes: 4 << 20, StorageBytes: 6 << 20, TrafficBytesPerSecond: 16}
		const candidates = 32
		start := make(chan struct{})
		winners := make(chan *Batch, candidates)
		var group sync.WaitGroup
		for i := range candidates {
			group.Go(func() {
				jobs := []Job{job(fmt.Sprintf("a-%d", i)), job(fmt.Sprintf("b-%d", i))}
				<-start
				b, err := s.ReserveBatchWithHeadroom(ctx, jobs, spare)
				if err == nil && b != nil {
					winners <- b
				} else if !errors.Is(err, ErrCapacity) || b != nil {
					t.Errorf("unexpected admission outcome %v", err)
				}
			})
		}
		close(start)
		group.Wait()
		close(winners)
		if got, _ := s.Remaining(); got != spare || len(winners) != 3 {
			t.Fatalf("admitted %d batches, remaining %+v", len(winners), got)
		}
		if got := s.Stats(); got.ActiveJobs != 6 || got.ReservedSlots != 6 {
			t.Fatal("charged headroom or missing slots", got)
		}
		// Workers claim the previously free margin separately. Canceling the
		// leases must leave those independent worker reservations untouched.
		reserve(t, s, job("worker-1"))
		reserve(t, s, job("worker-2"))
		denied(t, s, job("overflow"), ErrCapacity)
		if got := s.Stats(); got.ActiveJobs != 8 || got.ReservedSlots != 6 {
			t.Fatal("worker counted as a lease", got)
		}
		cancel()
		synctest.Wait()
		if got := s.Stats(); got.ActiveJobs != 2 || got.ReservedSlots != 0 {
			t.Fatal("leaked lease or lost worker after cancellation")
		}
		for b := range winners {
			if _, err := b.Ceiling(); !errors.Is(err, ErrReleased) {
				t.Fatal("canceled lease retained", err)
			}
			b.Release()
		}
		if b, err := s.ReserveBatchWithHeadroom(ctx, []Job{job("retry")}, spare); !errors.Is(err, context.Canceled) || b != nil {
			t.Fatal("admitted canceled batch", err)
		}
		if got := s.Stats(); got.ActiveJobs != 2 || got.ReservedSlots != 0 {
			t.Fatal("repeat release or canceled retry altered occupancy", got)
		}
	})
}
