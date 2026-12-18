package build

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"bunker.local/node/internal/monitor"
	"bunker.local/node/internal/scheduler"
	"golang.org/x/sys/unix"
)

func bootCapacityBudget() Budget {
	return Budget{CPUs: 2, MemoryBytes: 1536 << 20, ScratchBytes: 1536 << 20, OutputBytes: 2 << 20, WallSeconds: 600}
}

func TestBootCapacityStageSpace(t *testing.T) {
	const need = 256<<20 + scheduler.ControlDiskBytes
	disk := unix.Statfs_t{Bsize: 4096, Bavail: need / 4096, Flags: unix.MNT_LOCAL}
	if err := bootStageSpace(disk, need); err != nil {
		t.Fatal(err)
	}
	for _, flags := range []uint32{0, unix.MNT_LOCAL | unix.MNT_RDONLY, unix.MNT_LOCAL | unix.MNT_NOEXEC} {
		other := disk
		other.Flags = flags
		if err := bootStageSpace(other, need); err != ErrEnvironment {
			t.Fatal("unsuitable staging mount", err)
		}
	}
	disk.Bavail--
	if err := bootStageSpace(disk, need); err != scheduler.ErrCapacity {
		t.Fatal("missing staging headroom", err)
	}
	disk.Bavail = math.MaxUint64
	if err := bootStageSpace(disk, need); err != scheduler.ErrSample {
		t.Fatal("overflow", err)
	}
	disk.Bsize = 0
	if err := bootStageSpace(disk, need); err != scheduler.ErrSample {
		t.Fatal("missing block size", err)
	}
}

func TestBootCapacityWakeAndDeadlines(t *testing.T) {
	start := time.Now()
	const budget = 5 * time.Second
	deadline := start.Add(budget)
	fresh := scheduler.HostHealth{Fresh: true}
	for _, tc := range []struct {
		age, elapsed time.Duration
		health       scheduler.HostHealth
		want         error
	}{
		{0, 0, fresh, nil},
		{0, monitor.WakeThreshold, fresh, nil},
		{0, monitor.WakeThreshold + 1, fresh, scheduler.ErrPaused},
		{-1, 0, fresh, scheduler.ErrSample},
		{0, -1, fresh, scheduler.ErrSample},
		{0, 0, scheduler.HostHealth{}, scheduler.ErrSample},
		{0, budget, fresh, context.DeadlineExceeded},
		{budget, budget - 1, fresh, context.DeadlineExceeded},
	} {
		if err := bootHealth(start, deadline, start.Add(tc.age), tc.elapsed, tc.health); err != tc.want {
			t.Fatalf("health after %v active and %v elapsed: %v", tc.age, tc.elapsed, err)
		}
	}
}

func TestBootCapacityRequiresOptIn(t *testing.T) {
	h := testBootHost(t, testBootRoot(t), false)
	b := bootCapacityBudget()
	for _, bad := range []bootHost{
		{}, {capacity: h.capacity, cpus: 2}, {root: h.root, cpus: 2},
		{root: h.root, capacity: h.capacity}, {root: h.root, capacity: h.capacity, cpus: 1},
		{root: ".", capacity: h.capacity, cpus: 2},
	} {
		if live, finish, err := bad.reserve(t.Context(), b, "test"); live != nil || finish != nil || err != ErrEnvironment {
			t.Fatal("missing explicit local budget", err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := h.reserve(ctx, b, "test"); err != context.Canceled {
		t.Fatal("pre-cancelled", err)
	}
	if !bootACLAvailable {
		if _, _, err := h.reserve(t.Context(), b, "test"); err != ErrEnvironment {
			t.Fatal("accepted unverifiable staging root", err)
		}
		return
	}
	b.ScratchBytes++
	if _, _, err := h.reserve(t.Context(), b, "test"); err != ErrEnvironment {
		t.Fatal("changed scratch profile", err)
	}
	b = bootCapacityBudget()
	alias := filepath.Join(filepath.Dir(h.root), "alias")
	if err := os.Symlink(h.root, alias); err != nil {
		t.Fatal(err)
	}
	h.root = alias
	if _, _, err := h.reserve(t.Context(), b, "test"); err != ErrEnvironment {
		t.Fatal("followed alternate root", err)
	}
}

func capacityFixture(t *testing.T) bootHost {
	t.Helper()
	if !bootACLAvailable {
		t.Skip("private staging requires cgo")
	}
	return testBootHost(t, testBootRoot(t), false)
}

func capacitySample() scheduler.Sample {
	return scheduler.Sample{
		ObservedAt: time.Now(), PowerKnown: true, PressureKnown: true, SleepKnown: true,
		FreeMemoryBytes: 2<<30 + scheduler.ControlMemoryBytes,
		FreeDiskBytes:   256<<20 + scheduler.ControlDiskBytes,
	}
}

func TestBootCapacityHeadroomAndSharedJobs(t *testing.T) {
	h := capacityFixture(t)
	b := bootCapacityBudget()
	for _, change := range []func(*scheduler.Sample){
		func(s *scheduler.Sample) { s.FreeMemoryBytes-- },
		func(s *scheduler.Sample) { s.FreeDiskBytes-- },
		func(s *scheduler.Sample) { s.OnBattery = true },
	} {
		s := capacitySample()
		change(&s)
		if err := h.capacity.Update(s); err != nil {
			t.Fatal(err)
		}
		if _, _, err := h.reserve(t.Context(), b, "test"); err != scheduler.ErrCapacity && err != scheduler.ErrPaused {
			t.Fatal("overcommitted host", err)
		}
	}
	if err := h.capacity.Update(capacitySample()); err != nil {
		t.Fatal(err)
	}
	worker, err := h.capacity.Reserve(t.Context(), scheduler.Job{ID: "worker", MemoryBytes: 1})
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = h.reserve(t.Context(), b, "test")
	worker.Release()
	if err != scheduler.ErrCapacity {
		t.Fatal("ignored existing work", err)
	}
	live, finish, err := h.reserve(t.Context(), b, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer finish(nil)
	stats := h.capacity.Stats()
	if stats.ActiveJobs != 1 || stats.ReservedSlots != 0 || stats.MemoryBytes != 2<<30 ||
		stats.StorageBytes != 256<<20 || stats.TrafficBytesPerSecond != 0 {
		t.Fatal("incorrect host accounting", stats)
	}
	if deadline, ok := live.Deadline(); !ok || time.Until(deadline) > maxBootTime {
		t.Fatal("unbounded boot")
	}
	if _, _, err := h.reserve(t.Context(), b, "test"); err != scheduler.ErrDuplicate {
		t.Fatal("duplicate did not fail", err)
	}
	h.capacity.Drain()
	if _, _, err := h.reserve(t.Context(), b, "another"); err != scheduler.ErrPaused {
		t.Fatal("admitted during drain", err)
	}
	if err := finish(nil); err != nil || live.Err() == nil {
		t.Fatal("healthy full scheduler could not finish", err)
	}
}

func TestBootCapacityConcurrentAdmission(t *testing.T) {
	h := capacityFixture(t)
	const n = 12
	type attempt struct {
		finish func(*bootGuard) error
		err    error
	}
	start := make(chan struct{})
	results := make(chan attempt, n)
	for i := range n {
		go func() {
			<-start
			_, finish, err := h.reserve(t.Context(), bootCapacityBudget(), fmt.Sprintf("job-%d", i))
			results <- attempt{finish, err}
		}()
	}
	close(start)
	count := 0
	for range n {
		r := <-results
		if r.err == nil {
			count++
			defer r.finish(nil)
		} else if !errors.Is(r.err, scheduler.ErrCapacity) {
			t.Error("unexpected contention error", r.err)
		}
	}
	if count != 1 || h.capacity.Stats().ActiveJobs != 1 {
		t.Fatal("overlapping work", count)
	}
}

func TestBootCapacityPressureAndFinalCheck(t *testing.T) {
	for _, mode := range []string{"memory", "disk", "sleep", "unknown", "final", "root-replaced"} {
		t.Run(mode, func(t *testing.T) {
			h := capacityFixture(t)
			live, finish, err := h.reserve(t.Context(), bootCapacityBudget(), "test")
			if err != nil {
				t.Fatal(err)
			}
			defer finish(nil)
			s := capacitySample()
			want := scheduler.ErrPaused
			switch mode {
			case "memory", "final":
				s.MemoryPressure = true
			case "disk":
				s.DiskPressure = true
			case "sleep":
				s.Sleeping = true
			case "unknown":
				s.PressureKnown = false
				want = scheduler.ErrSample
			case "root-replaced":
				if err := os.Rename(h.root, h.root+"-old"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(h.root, 0700); err != nil {
					t.Fatal(err)
				}
				want = ErrEnvironment
			}
			if err := h.capacity.Update(s); err != nil && mode != "unknown" {
				t.Fatal(err)
			}
			if mode != "final" && mode != "root-replaced" {
				select {
				case <-live.Done():
				case <-time.After(2 * time.Second):
					t.Fatal("capacity loss ignored")
				}
				if context.Cause(live) != want || h.capacity.Stats().ActiveJobs != 1 {
					t.Fatal("capacity released before teardown", context.Cause(live))
				}
			}
			if err := finish(nil); err != want || h.capacity.Stats().ActiveJobs != 0 {
				t.Fatal("unsafe completion", err)
			}
		})
	}
}

func TestBootCapacityDelayedGuardian(t *testing.T) {
	h := capacityFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	live, finish, err := h.reserve(ctx, bootCapacityBudget(), "test")
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	<-live.Done()
	g := &bootGuard{done: make(chan struct{})}
	if err := finish(g); err != ErrEnvironment {
		close(g.done)
		t.Fatal("accepted unfinished guardian", err)
	}
	if _, _, err := h.reserve(t.Context(), bootCapacityBudget(), "other"); err != scheduler.ErrCapacity {
		close(g.done)
		t.Fatal("recycled an occupied slot", err)
	}
	close(g.done)
	deadline := time.Now().Add(2 * time.Second)
	for h.capacity.Stats().ActiveJobs != 0 {
		if time.Now().After(deadline) {
			t.Fatal("delayed release failed")
		}
		time.Sleep(time.Millisecond)
	}
	_, again, err := h.reserve(t.Context(), bootCapacityBudget(), "test")
	if err != nil {
		t.Fatal(err)
	}
	if finish(nil) != ErrEnvironment || h.capacity.Stats().ActiveJobs != 1 {
		t.Fatal("stale handle released new owner")
	}
	if err := again(g); err != nil || h.capacity.Stats().ActiveJobs != 0 {
		t.Fatal("reaped guardian held capacity", err)
	}
}

func TestBootCapacityRejectsRedirectedAncestor(t *testing.T) {
	h := capacityFixture(t)
	parent := filepath.Join(h.root, "container")
	h.root = filepath.Join(parent, "workspace")
	if err := os.MkdirAll(h.root, 0700); err != nil {
		t.Fatal(err)
	}
	_, finish, err := h.reserve(t.Context(), bootCapacityBudget(), "test")
	if err != nil {
		t.Fatal(err)
	}
	defer finish(nil)
	if err := os.Rename(parent, parent+"-moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(parent+"-moved", parent); err != nil {
		t.Fatal(err)
	}
	if err := finish(nil); err != ErrEnvironment {
		t.Fatal("new symlink to the same workspace accepted", err)
	}
}
