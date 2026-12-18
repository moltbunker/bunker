package runtime

import "sync"

const (
	// Planned for a program that has not run here yet: the worker and a
	// small guest. The scheduler's spare covers a program that needs more.
	firstPlan = 64 << 20
	// The least planned for any request. A worker with the smallest guest
	// was measured at 16 MiB on a Mac and 11 MiB on Linux.
	leastPlan = 32 << 20
)

// planner remembers the most memory each program's worker has used, so
// that the next request reserves what the program needs and not its limit.
// It forgets on restart. A full table plans an unknown program at its limit
// instead of dropping what it knows about another.
type planner struct {
	mu    sync.Mutex
	peaks map[workloadKey]uint64
}

// plan returns what to reserve for one request, never more than limit.
func (p *planner) plan(k workloadKey, limit uint64) uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	peak, known := p.peaks[k]
	switch {
	case known:
		// A quarter more than the highest use seen, in whole mebibytes.
		return min(limit, max(leastPlan, (peak+peak/4+1<<20-1)>>20<<20))
	case len(p.peaks) >= trackedWorkloads:
		return limit
	}
	return min(limit, firstPlan)
}

// record keeps the highest use seen. A launch that never started is 0.
func (p *planner) record(k workloadKey, peak uint64) {
	if peak == 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if old, known := p.peaks[k]; known || len(p.peaks) < trackedWorkloads {
		if p.peaks == nil {
			p.peaks = make(map[workloadKey]uint64)
		}
		p.peaks[k] = max(old, peak)
	}
}
