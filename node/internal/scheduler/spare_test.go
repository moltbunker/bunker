package scheduler

import (
	"errors"
	"testing"
	"time"

	"bunker.local/node/internal/settings"
)

const mib = 1 << 20

// planned is a job that plans on plan MiB and may reach limit MiB.
func planned(id string, plan, limit uint64) Job {
	return Job{ID: id, MemoryBytes: plan * mib, LimitBytes: limit * mib}
}

func held(t *testing.T, s *Scheduler, memory, spare uint64) {
	t.Helper()
	if got := s.Stats(); got.MemoryBytes != memory*mib || got.SpareBytes != spare*mib {
		t.Fatalf("holding %d MiB and a %d MiB spare, want %d and %d", got.MemoryBytes/mib, got.SpareBytes/mib, memory, spare)
	}
}

// Every job holds its plan. One spare, the largest gap between a plan and
// its limit, is shared by all of them.
func TestSpareIsTheLargestGap(t *testing.T) {
	s, _ := ready(t, limits())
	a := reserve(t, s, planned("a", 2, 6))
	held(t, s, 2, 4)
	b := reserve(t, s, planned("b", 2, 5))
	held(t, s, 4, 4)
	c := reserve(t, s, planned("c", 1, 8))
	held(t, s, 5, 7)
	// A job without a limit, or at its limit, adds no spare.
	d := reserve(t, s, planned("d", 1, 0))
	e := reserve(t, s, planned("e", 1, 1))
	held(t, s, 7, 7)
	d.Release()
	e.Release()
	held(t, s, 5, 7)
	c.Release()
	held(t, s, 4, 4)
	c.Release()
	held(t, s, 4, 4)
	a.Release()
	held(t, s, 2, 3)
	b.Release()
	held(t, s, 0, 0)
	if got := s.Stats(); got.ActiveJobs != 0 || !got.Available {
		t.Fatal("not empty after release", got)
	}
}

// A limit below the plan is a malformed job.
func TestLimitBelowPlan(t *testing.T) {
	s, _ := ready(t, limits())
	denied(t, s, planned("low", 4, 3), ErrJob)
	reserve(t, s, planned("equal", 4, 4))
	held(t, s, 4, 0)
}

// The spare stays free: a job that fits by its plan alone is refused when
// it would eat into the spare, and the running jobs keep what they hold.
func TestSpareRefusesWhatFitsByPlanAlone(t *testing.T) {
	s, _ := ready(t, limits())
	reserve(t, s, planned("big", 2, 10))
	held(t, s, 2, 8)
	denied(t, s, planned("plain", 7, 0), ErrCapacity)
	denied(t, s, planned("gap", 1, 15), ErrCapacity)
	held(t, s, 2, 8)

	// Exactly full by plan and spare: admitted, then nothing else.
	r := reserve(t, s, planned("fills", 6, 0))
	held(t, s, 8, 8)
	if got := s.Stats(); got.Available || got.Reason != "capacity" {
		t.Fatal("a full budget is still offered", got)
	}
	denied(t, s, planned("one-more", 1, 0), ErrCapacity)
	r.Release()

	// A wider gap may take over the spare if the budget holds it.
	wide := reserve(t, s, planned("wide", 1, 14))
	held(t, s, 3, 13)
	if got := s.Stats(); got.Available || got.Reason != "capacity" {
		t.Fatal("a full budget is still offered", got)
	}
	wide.Release()
	held(t, s, 2, 8)
	if got := s.Stats(); !got.Available || got.ActiveJobs != 1 {
		t.Fatal("running job lost its reservation", got)
	}
}

// Remaining and lease batches see the spare too, and a batch refuses a job
// with a limit: leased slots are planned at what they may use.
func TestRemainingAndBatchSeeTheSpare(t *testing.T) {
	s, _ := ready(t, limits())
	reserve(t, s, planned("big", 2, 10))
	got, _ := s.Remaining()
	if got.MemoryBytes != 6*mib || got.MaxJobs != 7 {
		t.Fatal("remaining ignores the spare", got)
	}
	before := s.Stats()
	for _, c := range []struct {
		jobs []Job
		want error
	}{
		{[]Job{planned("too-much", 7, 0)}, ErrCapacity},
		{[]Job{planned("three", 3, 0), planned("four", 4, 0)}, ErrCapacity},
		{[]Job{planned("limited", 1, 2)}, ErrJob},
		{[]Job{planned("fine", 1, 0), planned("limited", 1, 1)}, ErrJob},
	} {
		if _, err := s.ReserveBatch(t.Context(), c.jobs); !errors.Is(err, c.want) || s.Stats() != before {
			t.Fatalf("batch %v: %v, want %v", c.jobs, err, c.want)
		}
	}
	b, err := s.ReserveBatch(t.Context(), []Job{planned("two", 2, 0), planned("four", 4, 0)})
	if err != nil {
		t.Fatal("batch that fits beside the spare", err)
	}
	t.Cleanup(b.Release)
	held(t, s, 8, 8)
	if got, _ := s.Remaining(); got != (settings.Limits{}) {
		t.Fatal("a full budget still remains", got)
	}
}

// The spare is part of the budget a host sample allows. A smaller sample
// stops admission and keeps the running jobs.
func TestSpareAgainstASmallerHost(t *testing.T) {
	s, c := ready(t, limits())
	reserve(t, s, planned("big", 2, 10))
	c.Advance(time.Second)
	p := sample(c)
	p.FreeMemoryBytes = ControlMemoryBytes + 10*mib
	if err := s.Update(p); err != nil {
		t.Fatal(err)
	}
	if got := s.Stats(); got.Available || got.Reason != "capacity" || got.ActiveJobs != 1 {
		t.Fatal("plan and spare over the host budget", got)
	}
	denied(t, s, planned("small", 1, 0), ErrCapacity)
	p.FreeMemoryBytes = ControlMemoryBytes + 8*mib
	c.Advance(time.Second)
	p.ObservedAt = c.Now()
	if err := s.Update(p); err != nil {
		t.Fatal(err)
	}
	if got := s.Stats(); got.Available || got.Reason != "capacity" {
		t.Fatal("spare as large as the host budget", got)
	}
	if got, _ := s.Remaining(); got != (settings.Limits{}) {
		t.Fatal(got)
	}
}

// Jobs without a limit work as before: no spare and the whole budget.
func TestNoLimitNoSpare(t *testing.T) {
	s, _ := ready(t, limits())
	for _, id := range []string{"a", "b", "c", "d", "e", "f", "g"} {
		reserve(t, s, planned(id, 2, 0))
	}
	held(t, s, 14, 0)
	if got, _ := s.Remaining(); got.MemoryBytes != 2*mib {
		t.Fatal(got)
	}
	reserve(t, s, planned("last", 2, 0))
	if got := s.Stats(); got.Available || got.Reason != "capacity" || got.SpareBytes != 0 {
		t.Fatal(got)
	}
}
