package build

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"bunker.local/node/internal/build/vmimage"
	"bunker.local/node/internal/monitor"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/settings"
)

// The qualification workspace is private, disposable and independent
// of the node profile. Controllers which share it must serialize boots.
func testBootRoot(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(dir, bootWorkspace)
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	return root
}

func testBootHost(t *testing.T, root string, live bool) bootHost {
	t.Helper()
	capacity, err := scheduler.New(settings.Limits{MaxJobs: 1, MemoryBytes: bootHostMemory, StorageBytes: bootStageBytes})
	if err != nil {
		t.Fatal(err)
	}
	if live {
		if err := monitor.SampleOnce(t.Context(), root, capacity); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := monitor.Start(ctx, root, capacity, slog.New(slog.DiscardHandler))
		t.Cleanup(func() { cancel(); <-done })
	} else {
		if err := capacity.Update(scheduler.Sample{
			ObservedAt: time.Now(), PowerKnown: true, SleepKnown: true, PressureKnown: true,
			FreeMemoryBytes: 8 << 30, FreeDiskBytes: 8 << 30,
		}); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		stats := capacity.Stats()
		if stats.ActiveJobs != 0 || stats.MemoryBytes != 0 || stats.StorageBytes != 0 {
			t.Error("builder capacity remained reserved")
		}
	})
	return bootHost{root: root, capacity: capacity, cpus: 2}
}

func TestBootAdmissionBeforeReadingMedia(t *testing.T) {
	if !bootSpawnAvailable {
		t.Skip("live guardian requires cgo")
	}
	ctx := t.Context()
	plan, env, sources := project(t)
	// Every path is deliberately absent. A media read has a different,
	// observable failure category than either admission denial.
	media := bootMedia{kernel: [32]byte{1}, base: [32]byte{2}, host: [32]byte{3}}
	var err error
	env.Image, err = media.commitment()
	if err != nil {
		t.Fatal(err)
	}
	frozen, err := Freeze(ctx, plan, env, sources, cache(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, phase := range []string{"capacity", "contention", "missing-media"} {
		t.Run(phase, func(t *testing.T) {
			root := testBootRoot(t)
			host := testBootHost(t, root, false)
			c := authorize(t, frozen.Preview())
			db := ledger(t, profileDir(t), c.evaluator.Anchor().Audience)
			c.enroll(t, db)
			proposal := c.propose(t, frozen.Preview(), 1)
			_, ticket, err := frozen.admit(ctx, db, c.evaluator, c.author, proposal)
			if err != nil || ticket == nil {
				t.Fatal("admission", err)
			}
			want := vmimage.ErrMeasurement
			switch phase {
			case "capacity":
				job, err := host.capacity.Reserve(ctx, scheduler.Job{ID: "existing", MemoryBytes: 1})
				if err != nil {
					t.Fatal(err)
				}
				defer job.Release()
				want = scheduler.ErrCapacity
			case "contention":
				lock, err := claimBootSlot(root)
				if err != nil {
					t.Fatal(err)
				}
				defer lock.Close()
				want = ErrEnvironment
			}
			result, refusal, err := ticket.runHVF(ctx, c.evaluator, env, media, host)
			if result != nil || refusal != "" || !errors.Is(err, want) || (phase != "missing-media" && errors.Is(err, vmimage.ErrMeasurement)) {
				t.Fatal("wrong rejection", err)
			}
			if _, _, err := ticket.runHVF(ctx, c.evaluator, env, media, host); err != ErrConsumed {
				t.Fatal("ticket replay", err)
			}
			receipt, retry, err := frozen.admit(ctx, db, c.evaluator, c.author, proposal)
			if err != nil || !receipt.Replay || retry != nil {
				t.Fatal("lost reservation after failure", err)
			}
			if files, err := os.ReadDir(root); err != nil || len(files) > 0 {
				t.Fatal("abandoned staging files", err)
			}
		})
	}
}
