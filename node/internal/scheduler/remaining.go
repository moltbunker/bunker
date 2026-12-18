package scheduler

import (
	"time"

	"bunker.local/node/internal/settings"
)

// Remaining returns uncommitted provider resources after control headroom,
// plus the sample's exclusive expiration. A hint never reserves resources.
// Admission must call Reserve again against current host and job state.
func (s *Scheduler) Remaining() (settings.Limits, time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tick()
	status := s.status()
	if !status.Available {
		return settings.Limits{}, time.Time{}
	}
	memory, disk := s.available()
	memory -= status.SpareBytes
	return settings.Limits{
		MaxJobs:               s.limits.MaxJobs - status.ActiveJobs,
		MemoryBytes:           memory - status.MemoryBytes,
		StorageBytes:          disk - status.StorageBytes,
		TrafficBytesPerSecond: s.limits.TrafficBytesPerSecond - status.TrafficBytesPerSecond,
	}, s.sample.ObservedAt.Add(SampleTTL)
}
