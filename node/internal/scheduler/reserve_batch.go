package scheduler

import (
	"context"

	"bunker.local/node/internal/settings"
)

// Batch owns every parallel worker slot of a single provider lease. The
// scheduler publishes and withdraws all holds in one critical section.
type Batch struct {
	s    *Scheduler
	held []*Reservation
	stop func() bool
}

// The lifetime context belongs to the provider, never to the requesting
// stream. A lost response must leave a durable reservation recoverable.
func (s *Scheduler) ReserveBatch(lifetime context.Context, jobs []Job) (*Batch, error) {
	return s.ReserveBatchWithHeadroom(lifetime, jobs, settings.Limits{})
}

// ReserveBatchWithHeadroom admits the batch only if spare remains available
// at admission. Spare is not held. A worker must reserve its actual resources
// before dispatch, since another job or a host event can consume the margin.
func (s *Scheduler) ReserveBatchWithHeadroom(lifetime context.Context, jobs []Job, spare settings.Limits) (*Batch, error) {
	if lifetime == nil || len(jobs) == 0 || len(jobs) > 64 {
		return nil, ErrJob
	}
	if spare.ShutdownMS != 0 {
		return nil, ErrLimits
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := lifetime.Err(); err != nil {
		return nil, err
	}
	s.tick()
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
	memory -= status.SpareBytes
	seen := make(map[string]bool, len(jobs))
	for _, j := range jobs {
		if !identifier.MatchString(j.ID) || j.MemoryBytes == 0 || j.LimitBytes != 0 {
			return nil, ErrJob
		}
		if seen[j.ID] || s.jobs[j.ID] != nil {
			return nil, ErrDuplicate
		}
		seen[j.ID] = true
		if status.ActiveJobs >= s.limits.MaxJobs || j.MemoryBytes > memory-status.MemoryBytes ||
			j.StorageBytes > disk-status.StorageBytes || j.TrafficBytesPerSecond > s.limits.TrafficBytesPerSecond-status.TrafficBytesPerSecond {
			return nil, ErrCapacity
		}
		status.ActiveJobs++
		status.MemoryBytes += j.MemoryBytes
		status.StorageBytes += j.StorageBytes
		status.TrafficBytesPerSecond += j.TrafficBytesPerSecond
	}
	// Each checked addition above leaves a nonnegative remainder. Compare
	// against it directly so that oversized spare values cannot wrap.
	if spare.MaxJobs > s.limits.MaxJobs-status.ActiveJobs ||
		spare.MemoryBytes > memory-status.MemoryBytes || spare.StorageBytes > disk-status.StorageBytes ||
		spare.TrafficBytesPerSecond > s.limits.TrafficBytesPerSecond-status.TrafficBytesPerSecond {
		return nil, ErrCapacity
	}
	if err := lifetime.Err(); err != nil {
		return nil, err
	}
	b := &Batch{s: s}
	for _, job := range jobs {
		r := &Reservation{s: s, ctx: lifetime, job: job}
		s.jobs[job.ID] = r
		b.held = append(b.held, r)
	}
	s.used.ActiveJobs = status.ActiveJobs
	s.used.ReservedSlots += uint32(len(b.held))
	s.used.MemoryBytes = status.MemoryBytes
	s.used.StorageBytes = status.StorageBytes
	s.used.TrafficBytesPerSecond = status.TrafficBytesPerSecond
	b.stop = context.AfterFunc(lifetime, b.Release)
	return b, nil
}

// Ceiling rechecks host health and batch ownership before durable admission.
// Returns total local provider limits after subtracting control headroom.
func (b *Batch) Ceiling() (settings.Limits, error) {
	if b == nil || b.s == nil {
		return settings.Limits{}, ErrReleased
	}
	s := b.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(b.held) == 0 {
		return settings.Limits{}, ErrReleased
	}
	for _, r := range b.held {
		if s.jobs[r.job.ID] != r || r.ctx.Err() != nil {
			return settings.Limits{}, ErrReleased
		}
	}
	s.tick()
	if s.used.Draining || s.pauseReason() != "" || s.sample.OnBattery {
		return settings.Limits{}, ErrPaused
	}
	memory, disk := s.available()
	if s.used.MemoryBytes > memory || s.used.StorageBytes > disk {
		return settings.Limits{}, ErrCapacity
	}
	return settings.Limits{MaxJobs: s.limits.MaxJobs, MemoryBytes: memory, StorageBytes: disk,
		TrafficBytesPerSecond: s.limits.TrafficBytesPerSecond}, nil
}

// ConsumeTraffic charges the shared transfer budget on the first job.
// The reservation rechecks ownership even if Release wins after the unlock.
func (b *Batch) ConsumeTraffic(ctx context.Context, n uint64) error {
	if b == nil || b.s == nil {
		return ErrReleased
	}
	b.s.mu.Lock()
	if len(b.held) == 0 {
		b.s.mu.Unlock()
		return ErrReleased
	}
	r := b.held[0]
	b.s.mu.Unlock()
	return r.ConsumeTraffic(ctx, n)
}

func (b *Batch) Release() {
	if b == nil || b.s == nil {
		return
	}
	s := b.s
	s.mu.Lock()
	for _, r := range b.held {
		if s.jobs[r.job.ID] != r {
			continue
		}
		delete(s.jobs, r.job.ID)
		s.used.ActiveJobs--
		s.used.ReservedSlots--
		s.used.MemoryBytes -= r.job.MemoryBytes
		s.used.StorageBytes -= r.job.StorageBytes
		s.used.TrafficBytesPerSecond -= r.job.TrafficBytesPerSecond
	}
	b.held = nil
	stop := b.stop
	b.stop = nil
	s.mu.Unlock()
	if stop != nil {
		stop()
	}
}
