// Package monitor supplies local health observations. Missing or stale
// signals pause admissions without disabling the daemon control path.
package monitor

import (
	"context"
	"log/slog"
	"math"
	"time"

	"bunker.local/node/internal/scheduler"
	"golang.org/x/sys/unix"
)

const interval = 4 * time.Second

// WakeThreshold tolerates clock read skew while detecting a suspended host.
const WakeThreshold = scheduler.WakeThreshold

func availableDisk(dir string) (uint64, bool) {
	var st unix.Statfs_t
	if unix.Statfs(dir, &st) != nil || st.Bsize <= 0 || st.Bavail == 0 || uint64(st.Bavail) > math.MaxUint64/uint64(st.Bsize) {
		return 0, false
	}
	return uint64(st.Bavail) * uint64(st.Bsize), true
}
func clockNanos(clock int32) (int64, bool) {
	var t unix.Timespec
	if unix.ClockGettime(clock, &t) != nil {
		return 0, false
	}
	return t.Nano(), true
}

// ContinuousTime measures elapsed time including system suspend. It has a
// machine-local origin and must never be persisted as a timestamp.
func ContinuousTime() (time.Duration, bool) {
	nanos, ok := clockNanos(elapsedClock)
	return time.Duration(nanos), ok && nanos >= 0
}

type observer struct {
	lastSleep time.Duration
	seen      bool
}

func (o *observer) wake() (bool, bool) {
	active, ok := clockNanos(activeClock)
	elapsed, known := ContinuousTime()
	if !ok || !known {
		return false, false
	}
	delta := elapsed - time.Duration(active)
	woke := o.seen && delta-o.lastSleep > WakeThreshold
	o.lastSleep = delta
	o.seen = true
	return woke, true
}

// Report a wake as a pause for the first new sample. In addition the
// scheduler rejects stale readings even when the process clock was suspended.
func (o *observer) sample(ctx context.Context, dir string) scheduler.Sample {
	s := scheduler.Sample{ObservedAt: time.Now()}
	before, beforeOK := o.wake()
	disk, diskOK := availableDisk(dir)
	memory, memoryOK := availableMemory(ctx)
	s.PressureKnown = diskOK && memoryOK
	s.FreeDiskBytes = disk
	s.FreeMemoryBytes = memory
	s.DiskPressure = disk <= scheduler.ControlDiskBytes
	s.MemoryPressure = memory <= scheduler.ControlMemoryBytes
	s.OnBattery, s.PowerKnown = onBattery(ctx)
	// Either system command can span a sleep. Do not mix a pre-suspend
	// capacity estimate with a post-resume power reading.
	after, afterOK := o.wake()
	s.SleepKnown = beforeOK && afterOK
	s.Sleeping = before || after
	if ctx.Err() != nil {
		s.PressureKnown = false
	}
	return s
}

// AvailableMemory measures the host memory that new work may plan on right
// now, before control headroom. A Mac under memory pressure reports no more
// than that headroom.
func AvailableMemory(ctx context.Context) (uint64, bool) { return availableMemory(ctx) }

// AvailableDisk reports the bytes an unprivileged user can still write on the
// volume that holds dir. It is false when that can't be read.
func AvailableDisk(dir string) (uint64, bool) { return availableDisk(dir) }

// SampleOnce refreshes a stopped provider's diagnostic scheduler without
// starting a polling loop. A complete sample may still show pressure or
// battery power. Consult capacity.Stats for the admission decision.
func SampleOnce(ctx context.Context, dir string, capacity *scheduler.Scheduler) error {
	var o observer
	return o.refresh(ctx, dir, capacity)
}

func (o *observer) refresh(ctx context.Context, dir string, capacity *scheduler.Scheduler) error {
	if capacity == nil {
		return scheduler.ErrSample
	}
	once, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var sample scheduler.Sample
	if once.Err() == nil {
		sample = o.sample(once, dir)
	}
	// Deliver incomplete observations too. A timeout or cancellation racing
	// with Update must not leave the old or freshly read capacity available.
	err := capacity.Update(sample)
	if cause := once.Err(); cause != nil {
		if err == nil {
			_ = capacity.Update(scheduler.Sample{})
		}
		return cause
	}
	return err
}

// Start polls only for an explicitly enabled provider. No external
// destination, shell, prompt or profile content is included in telemetry.
func Start(ctx context.Context, dir string, capacity *scheduler.Scheduler, log *slog.Logger) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		var o observer
		var previous string
		t := time.NewTicker(interval)
		defer t.Stop()
		for ctx.Err() == nil {
			_ = o.refresh(ctx, dir, capacity)
			stats := capacity.Stats()
			if stats.Reason != previous {
				log.InfoContext(ctx, "provider_capacity", slog.String("reason", stats.Reason), slog.Uint64("reserved_jobs", uint64(stats.ActiveJobs)))
				previous = stats.Reason
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
	return done
}
