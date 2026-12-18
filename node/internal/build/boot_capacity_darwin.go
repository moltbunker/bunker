package build

import (
	"context"
	"math"
	"runtime"
	"sync"
	"time"

	"bunker.local/node/internal/monitor"
	"bunker.local/node/internal/scheduler"
	"golang.org/x/sys/unix"
)

// Default host reservations for the base HVF profile. Guest scratch is
// tmpfs inside the 1536 MiB guest. The staging files total at most 213 MiB.
// Include space for the measured buffers, controller and VM process. These
// accounting ceilings do not enforce RSS or qualify a compiler image.
const (
	bootHostMemory = 2 << 30
	bootStageBytes = 256 << 20
)

// Only a local operator can assign the fixed two-vCPU builder. The guardian
// separately enforces exclusivity across profiles sharing the same workspace.
type bootHost struct {
	root     string
	capacity *scheduler.Scheduler
	cpus     uint32
	compiler bool
	compact  bool // prepacked source recipes only
}

func (h bootHost) profile() bootProfile {
	if h.compact {
		return compactProfile
	}
	if h.compiler {
		return toolProfile
	}
	return baseProfile
}

func bootStageSpace(mount unix.Statfs_t, required uint64) error {
	if mount.Flags&unix.MNT_LOCAL == 0 || mount.Flags&(unix.MNT_RDONLY|unix.MNT_NOEXEC) != 0 {
		return ErrEnvironment
	}
	if mount.Bsize == 0 || mount.Bavail > math.MaxUint64/uint64(mount.Bsize) {
		return scheduler.ErrSample
	}
	if mount.Bavail*uint64(mount.Bsize) < required {
		return scheduler.ErrCapacity
	}
	return nil
}

// The scheduler's Go clock can pause while the host sleeps. Check elapsed
// time including suspend independently, even if a sample was just refreshed.
func bootHealth(start, deadline, now time.Time, elapsed time.Duration, health scheduler.HostHealth) error {
	if !health.Fresh || elapsed < 0 || now.Before(start) || now.Round(0).Before(start.Round(0)) {
		return scheduler.ErrSample
	}
	if elapsed >= deadline.Sub(start) || !now.Before(deadline) || !now.Round(0).Before(deadline.Round(0)) {
		return context.DeadlineExceeded
	}
	if health.Sleeping || health.MemoryPressure || health.DiskPressure || elapsed-now.Sub(start) > monitor.WakeThreshold {
		return scheduler.ErrPaused
	}
	return nil
}

// When abort's grace period elapses a VM may still own the reservation.
// Do not signal a reaped PID or free its slot until the sole waiter returns.
func releaseBootSlot(slot *scheduler.Reservation, guard *bootGuard) error {
	release := func() error {
		if guard != nil && guard.transferred && guard.uncertain {
			// A VM may still be alive. Keep the local debit until this
			// scheduler goes away. The workspace fences a fresh process.
			return ErrEnvironment
		}
		slot.Release()
		return nil
	}
	if guard != nil {
		select {
		case <-guard.done:
		default:
			go func() {
				<-guard.done
				_ = release()
			}()
			return ErrEnvironment
		}
	}
	return release()
}

// The caller owns staging and must finish after aborting the guardian. Never
// let cancellation recycle capacity while a child still needs to be reaped.
func (h bootHost) reserve(ctx context.Context, b Budget, jobID string) (context.Context, func(*bootGuard) error, error) {
	if ctx == nil || h.capacity == nil {
		return nil, nil, ErrEnvironment
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if h.compact && !h.compiler {
		return nil, nil, ErrEnvironment
	}
	limit, err := profileDeadline(b, h.profile())
	if err != nil || h.cpus != b.CPUs || runtime.NumCPU() <= int(b.CPUs) {
		return nil, nil, ErrEnvironment
	}
	start := time.Now()
	origin, known := monitor.ContinuousTime()
	if !known {
		return nil, nil, scheduler.ErrSample
	}
	// The profile and staging root may be on different volumes. Pin the
	// actual local mount and reject a renamed or replaced parent.
	fd, original, err := openBootSlotDir(h.root)
	if err != nil {
		return nil, nil, err
	}
	bounded, end := context.WithTimeout(ctx, limit)
	deadline, _ := bounded.Deadline()
	check := func(required uint64) error {
		if err := bounded.Err(); err != nil {
			return err
		}
		// A symlink substituted for an ancestor might lead to the same
		// inode. Revalidate every component as well as the pinned identity.
		verify, current, err := openBootSlotDir(h.root)
		if err != nil || unix.Close(verify) != nil || original.Dev != current.Dev || original.Ino != current.Ino {
			return ErrEnvironment
		}
		var mount unix.Statfs_t
		if unix.Fstatfs(fd, &mount) != nil {
			return scheduler.ErrSample
		}
		if err := bootStageSpace(mount, required); err != nil {
			return err
		}
		health := h.capacity.ActiveHealth()
		now, ok := monitor.ContinuousTime()
		if !ok {
			return scheduler.ErrSample
		}
		if err := bootHealth(start, deadline, time.Now(), now-origin, health); err != nil {
			return err
		}
		return bounded.Err()
	}
	memory, storage := uint64(bootHostMemory), uint64(bootStageBytes)
	if h.compact {
		// One 1 GiB guest with internal tmpfs. Even two complete staging
		// buffers (160 MiB image + kernel, host and source) leave over
		// 960 MiB for HVF, the controller and filesystem overhead. No
		// host decompression, compiler library or secondary archive.
		memory, storage = 2560<<20, 512<<20
	} else if h.compiler {
		// Include compression, the largest input library, staging and guest RAM.
		memory, storage = 4<<30, 512<<20
	}
	if err := check(storage + scheduler.ControlDiskBytes); err != nil {
		end()
		unix.Close(fd)
		return nil, nil, err
	}
	slot, err := h.capacity.Reserve(context.WithoutCancel(ctx), scheduler.Job{
		ID: jobID, MemoryBytes: memory, StorageBytes: storage,
	})
	if err != nil {
		end()
		unix.Close(fd)
		return nil, nil, err
	}
	if err := bounded.Err(); err != nil {
		slot.Release()
		end()
		unix.Close(fd)
		return nil, nil, err
	}
	live, stop := context.WithCancelCause(bounded)
	quit, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-quit:
				return
			case <-live.Done():
				return
			case <-ticker.C:
				// Do not charge the same staged bytes again. A full scheduler,
				// battery or drain prevents new admissions only.
				if err := check(scheduler.ControlDiskBytes + 1); err != nil {
					stop(err)
					return
				}
			}
		}
	}()
	var once sync.Once
	var result error
	finish := func(guard *bootGuard) error {
		once.Do(func() {
			close(quit)
			<-stopped
			defer end()
			defer stop(nil)
			result = context.Cause(live)
			if result == nil {
				result = check(scheduler.ControlDiskBytes + 1)
			}
			if err := unix.Close(fd); err != nil && result == nil {
				result = ErrEnvironment
			}
			if err := releaseBootSlot(slot, guard); err != nil {
				result = err
			}
		})
		return result
	}
	return live, finish, nil
}
