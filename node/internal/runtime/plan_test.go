package runtime

import (
	"crypto/sha256"
	"encoding/binary"
	"testing"
	"time"
)

func planKey(n uint32) workloadKey {
	return workloadKey{sha256.Sum256([]byte("plan-workload")), sha256.Sum256(binary.BigEndian.AppendUint32(nil, n))}
}

// A program is planned at 64 MiB until it has run here, then at a quarter
// more than the most its worker used, in whole MiB, at least 32 MiB and
// never more than its limit.
func TestPlanFollowsMeasuredPeak(t *testing.T) {
	var p planner
	k, other := planKey(1), planKey(2)
	const limit = 576 << 20
	for _, c := range []struct {
		record, limit, want uint64
	}{
		{0, limit, firstPlan},
		{0, 40 << 20, 40 << 20},
		{20 << 20, limit, leastPlan},
		{100 << 20, limit, 125 << 20},
		{50 << 20, limit, 125 << 20}, // the highest peak wins
		{0, limit, 125 << 20},        // a launch that never started
		{0, 100 << 20, 100 << 20},
		{100<<20 + 1, limit, 126 << 20},
		{600 << 20, limit, limit},
	} {
		p.record(k, c.record)
		if got := p.plan(k, c.limit); got != c.want {
			t.Fatalf("after %d bytes with a %d MiB limit: plan %d, want %d", c.record, c.limit>>20, got, c.want)
		}
	}
	if got := p.plan(other, limit); got != firstPlan {
		t.Fatal("a peak leaked to another program", got)
	}
	p.record(other, 0)
	if len(p.peaks) != 1 {
		t.Fatal("a launch that never started was remembered")
	}
}

// A full table keeps what it knows and plans an unknown program at its
// limit.
func TestPlanFullTable(t *testing.T) {
	var p planner
	const limit = 576 << 20
	for i := range uint32(trackedWorkloads) {
		p.record(planKey(i), 8<<20)
	}
	unknown := planKey(trackedWorkloads)
	if got := p.plan(unknown, limit); got != limit {
		t.Fatal("unknown program planned below its limit in a full table", got)
	}
	p.record(unknown, 8<<20)
	if got := p.plan(unknown, limit); got != limit || len(p.peaks) != trackedWorkloads {
		t.Fatal("a full table took another program", got, len(p.peaks))
	}
	if got := p.plan(planKey(7), limit); got != leastPlan {
		t.Fatal("a known program lost its plan", got)
	}
	p.record(planKey(7), 200<<20)
	if got := p.plan(planKey(7), limit); got != 250<<20 {
		t.Fatal("a known program in a full table stopped learning", got)
	}
}

// A request is the guest's fault only once it was with the worker for its
// whole deadline.
func TestHadItsTime(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	const wall = 1000
	for _, c := range []struct {
		handed time.Duration
		want   bool
	}{
		{-time.Second - 1, true},
		{-time.Second, true},
		{-time.Second + 1, false},
		{-time.Millisecond, false},
	} {
		if got := hadItsTime(now.Add(c.handed).UnixNano(), wall, now); got != c.want {
			t.Errorf("handed %v before the watchdog: %v", -c.handed, got)
		}
	}
	if hadItsTime(0, wall, now) || hadItsTime(0, 0, now) {
		t.Error("blamed a request that never reached the worker")
	}
}
