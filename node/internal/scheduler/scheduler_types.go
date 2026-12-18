// Package scheduler accounts for one node's provider workload reservations.
// The daemon's control path does not acquire job slots or spend traffic here.
// A reservation confers no authority to run code or contact a destination.
package scheduler

import (
	"errors"
	"time"
)

const (
	SampleTTL = 15 * time.Second
	// WakeThreshold tolerates clock read skew while detecting a suspended host.
	WakeThreshold      = 500 * time.Millisecond
	ControlMemoryBytes = 128 << 20
	ControlDiskBytes   = 64 << 20
)

var (
	ErrLimits    = errors.New("invalid provider limits")
	ErrSample    = errors.New("missing or stale host telemetry")
	ErrJob       = errors.New("invalid job reservation")
	ErrDuplicate = errors.New("job already reserved")
	ErrPaused    = errors.New("provider admissions paused")
	ErrCapacity  = errors.New("insufficient provider capacity")
	ErrReleased  = errors.New("reservation no longer active")
	ErrTraffic   = errors.New("traffic budget exhausted")
)

// Sample is a complete, local host observation. An unknown signal is distinct
// from a known healthy reading. Free space is measured before control headroom.
type Sample struct {
	ObservedAt                            time.Time
	PowerKnown, SleepKnown, PressureKnown bool
	OnBattery, Sleeping                   bool
	MemoryPressure, DiskPressure          bool
	FreeMemoryBytes, FreeDiskBytes        uint64
}

// HostHealth describes the host independently of admission policy. If Fresh
// is false, none of the other fields can be used to continue work.
type HostHealth struct {
	Fresh, Sleeping, MemoryPressure, DiskPressure bool
}

// Job reserves the entire supervised workload, including its worker overhead.
// Storage and traffic may be zero. Memory must be positive.
//
// MemoryBytes is what the job is planned to use. LimitBytes is the most it
// may really use before it is stopped, and 0 means the same as MemoryBytes.
// The scheduler holds the planned memory of every job and one spare: the
// largest gap between a job's plan and its limit. So any one job can reach
// its limit at any time, but not all of them at once.
type Job struct {
	ID                                               string
	MemoryBytes, StorageBytes, TrafficBytesPerSecond uint64
	LimitBytes                                       uint64
}

func (j Job) spare() uint64 {
	if j.LimitBytes > j.MemoryBytes {
		return j.LimitBytes - j.MemoryBytes
	}
	return 0
}

// Stats shows current reservations. ActiveJobs includes ReservedSlots, the
// subset held by provider lease batches. Admission headroom counts as neither.
// Available means at least one further memory-only job could fit. Reserve
// rechecks all requested dimensions.
type Stats struct {
	ActiveJobs, ReservedSlots                        uint32
	MemoryBytes, StorageBytes, TrafficBytesPerSecond uint64
	// SpareBytes is held beside MemoryBytes for a job that outgrows its plan.
	SpareBytes          uint64
	Draining, Available bool
	Reason              string
}
