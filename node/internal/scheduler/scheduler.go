package scheduler

import (
	"context"
	"regexp"
	"sync"
	"time"

	"bunker.local/node/internal/settings"
)

var identifier = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)

type Scheduler struct {
	mu          sync.Mutex
	limits      settings.Limits
	now         func() time.Time
	epoch, last time.Time
	sample      Sample
	fresh       bool
	jobs        map[string]*Reservation
	used        Stats
	traffic     window
}

// Reservation belongs to a single live job. Keep its context alive through
// actual worker exit and cleanup. An old handle cannot release a reused ID.
type Reservation struct {
	s       *Scheduler
	ctx     context.Context
	job     Job
	stop    func() bool
	traffic window
}

func New(limits settings.Limits) (*Scheduler, error) {
	return newScheduler(limits, time.Now)
}

func newScheduler(limits settings.Limits, now func() time.Time) (*Scheduler, error) {
	// Mirror the provider caps in settings.Read. ShutdownMS is owned by the daemon.
	if limits.MaxJobs > 256 || limits.MemoryBytes > 1<<40 || limits.StorageBytes > 1<<50 || limits.TrafficBytesPerSecond > 1<<40 {
		return nil, ErrLimits
	}
	start := now()
	return &Scheduler{limits: limits, now: now, epoch: start, last: start, jobs: make(map[string]*Reservation)}, nil
}

// Go may pause the monotonic clock during suspend. Check both wall and
// monotonic time so that suspend or clock adjustment cannot renew capacity.
func before(a, b time.Time) bool {
	return a.Before(b) || a.Round(0).Before(b.Round(0))
}

func recent(now, observed time.Time) bool {
	return !observed.IsZero() && recentAges(now.Sub(observed), now.Round(0).Sub(observed.Round(0)))
}

// A short sleep may leave both ages inside the TTL. Reject pre-suspend
// readings even before the next monitor poll. The monitor retains Go's
// monotonic timestamp in ObservedAt. Round(0) reads the wall clock alone.
func recentAges(active, wall time.Duration) bool {
	return active >= 0 && wall >= 0 && active < SampleTTL && wall < SampleTTL &&
		wall-active <= WakeThreshold
}

func (s *Scheduler) tick() time.Time {
	now := s.now()
	if before(now, s.last) {
		s.fresh = false
		return now
	}
	s.last = now
	s.fresh = s.fresh && recent(now, s.sample.ObservedAt)
	return now
}

// Update accepts only a newer complete sample. Invalid input withdraws the
// last healthy reading immediately, even when its ordinary TTL has not elapsed.
func (s *Scheduler) Update(sample Sample) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.tick()
	s.fresh = false
	if before(now, s.last) || !recent(now, sample.ObservedAt) ||
		!sample.ObservedAt.After(s.sample.ObservedAt) || !sample.ObservedAt.Round(0).After(s.sample.ObservedAt.Round(0)) {
		return ErrSample
	}
	s.sample = sample
	if !sample.PowerKnown || !sample.SleepKnown || !sample.PressureKnown ||
		sample.FreeMemoryBytes == 0 || sample.FreeDiskBytes == 0 {
		return ErrSample
	}
	s.fresh = true
	return nil
}

func capacity(limit, free, control uint64) uint64 {
	if free <= control {
		return 0
	}
	return min(limit, free-control)
}

func (s *Scheduler) available() (uint64, uint64) {
	// Treat outstanding commitments as unspent. This may understate remaining
	// capacity when part of an active reservation already appears in host usage.
	return capacity(s.limits.MemoryBytes, s.sample.FreeMemoryBytes, ControlMemoryBytes),
		capacity(s.limits.StorageBytes, s.sample.FreeDiskBytes, ControlDiskBytes)
}

func (s *Scheduler) health() HostHealth {
	if !s.fresh {
		return HostHealth{}
	}
	return HostHealth{
		Fresh:          true,
		Sleeping:       s.sample.Sleeping,
		MemoryPressure: s.sample.MemoryPressure || s.sample.FreeMemoryBytes <= ControlMemoryBytes,
		DiskPressure:   s.sample.DiskPressure || s.sample.FreeDiskBytes <= ControlDiskBytes,
	}
}

// ActiveHealth keeps safety observations visible while the scheduler drains.
// Admission policy (including battery and slot limits) is reported by Stats.
func (s *Scheduler) ActiveHealth() HostHealth {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tick()
	return s.health()
}

func (s *Scheduler) pauseReason() string {
	h := s.health()
	switch {
	case !h.Fresh:
		return "telemetry"
	case h.Sleeping:
		return "sleep"
	case h.MemoryPressure:
		return "memory"
	case h.DiskPressure:
		return "disk"
	}
	return ""
}

func (s *Scheduler) status() Stats {
	out := s.used
	memory, disk := s.available()
	pause := s.pauseReason()
	switch {
	case out.Draining:
		out.Reason = "draining"
	case s.limits.MaxJobs == 0 || s.limits.MemoryBytes == 0:
		out.Reason = "disabled"
	case pause != "":
		out.Reason = pause
	case s.sample.OnBattery:
		out.Reason = "battery"
	case out.ActiveJobs >= s.limits.MaxJobs || out.SpareBytes >= memory || out.MemoryBytes >= memory-out.SpareBytes || out.StorageBytes > disk:
		out.Reason = "capacity"
	default:
		out.Available = true
		out.Reason = "ready"
	}
	return out
}

func (s *Scheduler) Stats() Stats {
	_, status := s.Budget()
	return status
}

// Budget takes one scheduler sample. Limits are the effective ceilings for
// this boot. A reservation counts until the worker has finished cleanup.
func (s *Scheduler) Budget() (settings.Limits, Stats) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tick()
	return s.limits, s.status()
}

// Drain permanently closes admission for this scheduler. Existing jobs retain
// their resources until released or their lifetime contexts are cancelled.
func (s *Scheduler) Drain() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.used.Draining = true
}

// Reserve is immediate. The caller must not start any work on a duplicate ID.
// A successful call holds the resources until Release or context cancellation.
func (s *Scheduler) Reserve(ctx context.Context, job Job) (*Reservation, error) {
	if ctx == nil || !identifier.MatchString(job.ID) || job.MemoryBytes == 0 ||
		(job.LimitBytes != 0 && job.LimitBytes < job.MemoryBytes) {
		return nil, ErrJob
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.tick()
	if _, exists := s.jobs[job.ID]; exists {
		return nil, ErrDuplicate
	}
	status := s.status()
	if !status.Available {
		switch status.Reason {
		case "telemetry":
			return nil, ErrSample
		case "capacity", "disabled":
			return nil, ErrCapacity
		default:
			return nil, ErrPaused
		}
	}
	memory, disk := s.available()
	// Compare against the remaining capacity before adding untrusted quantities.
	// The spare is shared: this job only adds to it by what it needs beyond
	// the spare that is already held.
	room, spare := memory-status.MemoryBytes, max(status.SpareBytes, job.spare())
	if job.MemoryBytes > room || spare > room-job.MemoryBytes || job.StorageBytes > disk-status.StorageBytes ||
		job.TrafficBytesPerSecond > s.limits.TrafficBytesPerSecond-status.TrafficBytesPerSecond {
		return nil, ErrCapacity
	}
	r := &Reservation{s: s, ctx: ctx, job: job}
	s.jobs[job.ID] = r
	s.used.ActiveJobs++
	s.used.MemoryBytes += job.MemoryBytes
	s.used.StorageBytes += job.StorageBytes
	s.used.TrafficBytesPerSecond += job.TrafficBytesPerSecond
	s.used.SpareBytes = spare
	r.stop = context.AfterFunc(ctx, r.Release)
	return r, nil
}

// Release may race with cancellation and may be called repeatedly.
func (r *Reservation) Release() {
	if r == nil || r.s == nil {
		return
	}
	s := r.s
	s.mu.Lock()
	if s.jobs[r.job.ID] != r {
		s.mu.Unlock()
		return
	}
	delete(s.jobs, r.job.ID)
	s.used.ActiveJobs--
	s.used.MemoryBytes -= r.job.MemoryBytes
	s.used.StorageBytes -= r.job.StorageBytes
	s.used.TrafficBytesPerSecond -= r.job.TrafficBytesPerSecond
	if r.job.spare() != 0 {
		s.used.SpareBytes = 0
		for _, other := range s.jobs {
			s.used.SpareBytes = max(s.used.SpareBytes, other.job.spare())
		}
	}
	stop := r.stop
	r.stop = nil
	s.mu.Unlock()
	stop()
}
