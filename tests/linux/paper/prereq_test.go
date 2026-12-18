//go:build linux && bunker_vm_paper_prereq

// Added by a temporary test-only Go overlay in the TCG guest. The full KVM
// run uses the ordinary package without this file or any source overlay.
package runtime

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"bunker.local/node/internal/monitor"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/settings"
)

func TestPaperGuestCapacity(t *testing.T) {
	if !guest("enabled") || controlParent() != "bunker" {
		t.Fatal("fixture control-parent")
	}
	capacity, err := scheduler.New(settings.Limits{
		MaxJobs: 1, MemoryBytes: workerReservation, StorageBytes: maxBinaryBytes,
	})
	if err != nil {
		t.Fatal("fixture configuration")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	stopped := monitor.Start(ctx, scratch(t), capacity, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer func() {
		cancel()
		select {
		case <-stopped:
		case <-time.After(3 * time.Second):
			t.Error("fixture monitor-stop")
		}
	}()
	for !capacity.Stats().Available {
		select {
		case <-ctx.Done():
			t.Fatal("fixture capacity-" + capacity.Stats().Reason)
		case <-time.After(50 * time.Millisecond):
		}
	}
	slot, err := capacity.Reserve(ctx, scheduler.Job{
		ID: "guest-admission", MemoryBytes: workerReservation, StorageBytes: maxBinaryBytes,
	})
	if err != nil {
		t.Fatal("fixture reservation")
	}
	slot.Release()
	if ctx.Err() != nil || capacity.Stats().ActiveJobs != 0 {
		t.Error("fixture release")
	}
}
