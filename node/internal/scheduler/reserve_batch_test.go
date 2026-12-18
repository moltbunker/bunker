package scheduler

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sync"
	"testing"
)

func TestBatchAllOrNothing(t *testing.T) {
	s, _ := ready(t, limits())
	before := s.Stats()
	for _, jobs := range [][]Job{nil, make([]Job, 65), {job("a"), job("a")}, {job("a"), job("bad id")},
		{job("a"), {ID: "b", MemoryBytes: math.MaxUint64}}, {job("a"), {ID: "b", MemoryBytes: 1, StorageBytes: math.MaxUint64}},
		{job("a"), {ID: "b", MemoryBytes: 1, TrafficBytesPerSecond: math.MaxUint64}}} {
		if _, err := s.ReserveBatch(t.Context(), jobs); err == nil || s.Stats() != before {
			t.Fatal("partial batch", err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	b, err := s.ReserveBatch(ctx, []Job{job("a"), job("b")})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if got, err := b.Ceiling(); err != nil || got != limits() || s.Stats().ActiveJobs != 2 || s.Stats().ReservedSlots != 2 {
		cancel()
		t.Fatal(got, err)
	}
	denied(t, s, job("a"), ErrDuplicate)
	var group sync.WaitGroup
	group.Go(cancel)
	for range 8 {
		group.Go(b.Release)
	}
	group.Wait()
	if s.Stats() != before {
		t.Fatal("unreleased batch")
	}
	replacement := reserve(t, s, job("a"))
	b.Release()
	if got := s.Stats(); got.ActiveJobs != 1 || got.ReservedSlots != 0 {
		t.Fatal("stale handle")
	}
	replacement.Release()
	if _, err := b.Ceiling(); !errors.Is(err, ErrReleased) {
		t.Fatal(err)
	}
	if _, err := s.ReserveBatch(ctx, []Job{job("x")}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestBatchPressureAndDrain(t *testing.T) {
	s, c := ready(t, limits())
	b, err := s.ReserveBatch(t.Context(), []Job{job("a"), job("b")})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Release()
	c.Advance(SampleTTL)
	if _, err := b.Ceiling(); !errors.Is(err, ErrPaused) {
		t.Fatal(err)
	}
	p := sample(c)
	p.FreeMemoryBytes = ControlMemoryBytes + 1
	if err := s.Update(p); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Ceiling(); !errors.Is(err, ErrCapacity) {
		t.Fatal(err)
	}
	s.Drain()
	if _, err := b.Ceiling(); !errors.Is(err, ErrPaused) {
		t.Fatal(err)
	}
	if got := s.Stats(); got.ActiveJobs != 2 || got.ReservedSlots != 2 {
		t.Fatal("lost commitment")
	}
}

func TestBatchSlotSnapshotsAtLimit(t *testing.T) {
	l := limits()
	l.MaxJobs = 256
	s, _ := ready(t, l)
	var group sync.WaitGroup
	var batches [4]*Batch
	for i := range batches {
		group.Go(func() {
			jobs := make([]Job, 64)
			for j := range jobs {
				jobs[j] = Job{ID: fmt.Sprintf("slot-%d-%d", i, j), MemoryBytes: 1}
			}
			b, err := s.ReserveBatch(t.Context(), jobs)
			if err != nil {
				t.Error(err)
				return
			}
			batches[i] = b
			if got := s.Stats(); got.ActiveJobs != got.ReservedSlots || got.ReservedSlots%64 != 0 {
				t.Errorf("partial admission %+v", got)
			}
		})
	}
	group.Wait()
	before := s.Stats()
	if before.ActiveJobs != 256 || before.ReservedSlots != 256 {
		t.Fatal("incorrect occupancy at maximum capacity", before)
	}
	if _, err := s.ReserveBatch(t.Context(), []Job{job("over")}); !errors.Is(err, ErrCapacity) || s.Stats() != before {
		t.Fatal("failed admission altered slots", err)
	}
	for _, b := range batches {
		for range 4 {
			group.Go(func() {
				b.Release()
				if got := s.Stats(); got.ActiveJobs != got.ReservedSlots || got.ReservedSlots%64 != 0 {
					t.Errorf("partial release %+v", got)
				}
			})
		}
	}
	group.Wait()
	if got := s.Stats(); got.ActiveJobs != 0 || got.ReservedSlots != 0 {
		t.Fatal("slot leak", got)
	}
}
