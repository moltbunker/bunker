package runtime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/runtime/paper"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/settings"
)

func TestPaperInstallationAdmission(t *testing.T) {
	raw, err := os.ReadFile("../../../paper-index.yaml")
	if err != nil {
		t.Fatal(err)
	}
	plan, err := manifest.ParseYAML(raw)
	if err != nil || plan.Service.Limits != referencePaperLimits() {
		t.Fatal("reference limits", err)
	}
	limits, workerBytes, scratchBytes := PaperRequirements()
	if limits != plan.Service.Limits || workerBytes != workerReservation || scratchBytes != maxBinaryBytes {
		t.Fatal("provider headroom differs from launch requirements")
	}
	s, err := scheduler.New(settings.Limits{MaxJobs: 1, MemoryBytes: workerReservation, StorageBytes: maxBinaryBytes})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Update(scheduler.Sample{ObservedAt: time.Now(), PowerKnown: true, SleepKnown: true,
		PressureKnown: true, FreeDiskBytes: 1 << 30, FreeMemoryBytes: 1 << 30}); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	replica := NewPaperReplica("", [32]byte{}, "", s)
	validator := NewPaperValidator("", [32]byte{}, "", s)
	other := new(scheduler.Scheduler)
	bad := []byte("\x00asm\x0d\x00\x01\x00")
	deny := func(r *PaperReplica, capacity *scheduler.Scheduler, v *PaperValidator, l manifest.Limits, worker uint64, data []byte) {
		t.Helper()
		occupied := len(replica.runner.slots)
		if err := r.CheckInstallation(ctx, capacity, v, l, worker, data); !errors.Is(err, ErrInvocation) {
			t.Fatal("expected installation refusal", err)
		}
		if s.Stats().ActiveJobs != 0 || len(replica.runner.slots) != occupied {
			t.Fatal("retained validation or replica capacity")
		}
	}
	deny(replica, s, validator, limits, workerReservation, bad)
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	if err := replica.CheckInstallation(stopped, s, validator, limits, workerReservation, bad); !errors.Is(err, context.Canceled) {
		t.Fatal("lost cancellation", err)
	}

	// With the shared pool full, all invalid arguments must still be rejected
	// before a slot is considered, independently of the component digest.
	for range paperParallel {
		replica.runner.slots <- struct{}{}
	}
	deny(nil, s, validator, limits, workerReservation, bad)
	deny(new(PaperReplica), s, validator, limits, workerReservation, bad)
	deny(replica, nil, validator, limits, workerReservation, bad)
	deny(replica, other, validator, limits, workerReservation, bad)
	deny(replica, s, nil, limits, workerReservation, bad)
	deny(replica, s, NewPaperValidator("", [32]byte{}, "", other), limits, workerReservation, bad)
	deny(replica, s, validator, limits, workerReservation-1, bad)
	deny(replica, s, validator, limits, workerReservation, nil)
	deny(replica, s, validator, limits, workerReservation, make([]byte, maxPortable+1))
	for _, mutate := range []func(*manifest.Limits){
		func(l *manifest.Limits) { l.InputBytes++ },
		func(l *manifest.Limits) { l.ReplyBytes-- },
		func(l *manifest.Limits) { l.StateBytes = 1 },
		func(l *manifest.Limits) { l.EffectsPerEvent = 1 },
		func(l *manifest.Limits) { l.WasmMemoryBytes++ },
		func(l *manifest.Limits) { l.FuelPerEvent++ },
		func(l *manifest.Limits) { l.WallMS++ },
		func(l *manifest.Limits) { l.ParallelEvents++ },
	} {
		changed := limits
		mutate(&changed)
		deny(replica, s, validator, changed, workerReservation, bad)
	}
	if err := replica.CheckInstallation(ctx, s, validator, limits, workerReservation, bad); !errors.Is(err, paper.ErrBusy) {
		t.Fatal("did not share replica admission", err)
	}
	if len(replica.runner.slots) != paperParallel || s.Stats().ActiveJobs != 0 {
		t.Fatal("consumed another caller's slot")
	}
}

func TestOpenPaperInstallationRefusals(t *testing.T) {
	dir := scratch(t)
	ctx := t.Context()
	s, err := scheduler.New(settings.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	worker, validator := strings.Repeat("a", 64), strings.Repeat("b", 64)
	refuse := func(ctx context.Context, dir, w, v string, capacity *scheduler.Scheduler, want error) {
		t.Helper()
		if want == ErrInvocation || want == context.Canceled {
			if r, check, data, err := OpenBundledPaperInstallation(ctx, dir, w, v, capacity); r != nil || check != nil || data != nil || !errors.Is(err, want) {
				t.Fatalf("bundled installation did not fail closed, got %v, want %v", err, want)
			}
		}
		if r, check, data, err := OpenPaperInstallation(ctx, dir, w, v, capacity); r != nil || check != nil || data != nil || !errors.Is(err, want) {
			t.Fatalf("installation did not fail closed, got %v, want %v", err, want)
		}
	}
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	refuse(stopped, dir, worker, validator, s, context.Canceled)
	refuse(ctx, "relative", worker, validator, s, ErrInvocation)
	refuse(ctx, dir, worker, validator, nil, ErrInvocation)
	refuse(ctx, dir, worker, worker, s, ErrInvocation)
	for _, invalid := range []string{"", worker[1:], worker + "0", strings.ToUpper(worker), strings.Repeat("0", 64), strings.Repeat("x", 64)} {
		refuse(ctx, dir, invalid, validator, s, ErrInvocation)
		refuse(ctx, dir, worker, invalid, s, ErrInvocation)
	}
	path := filepath.Join(dir, "paper")
	refuse(ctx, dir, worker, validator, s, ErrIsolation)
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	wantFile := ErrExecutable
	if !launchChecksSupported {
		wantFile = ErrIsolation // Refused at the directory before reading a component.
	}
	refuse(ctx, dir, worker, validator, s, wantFile)
	if err := os.WriteFile(filepath.Join(path, "paper-index.component.wasm"), []byte("wrong component"), 0400); err != nil {
		t.Fatal(err)
	}
	refuse(ctx, dir, worker, validator, s, wantFile)
	if err := os.Chmod(path, 0755); err != nil {
		t.Fatal(err)
	}
	refuse(ctx, dir, worker, validator, s, ErrIsolation)
	linked := scratch(t)
	if err := os.Symlink(scratch(t), filepath.Join(linked, "paper")); err != nil {
		t.Fatal(err)
	}
	refuse(ctx, linked, worker, validator, s, ErrIsolation)
}
