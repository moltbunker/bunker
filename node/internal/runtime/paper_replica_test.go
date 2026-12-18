package runtime

import (
	"context"
	"errors"
	"testing"
	"time"

	"bunker.local/node/internal/release"
	"bunker.local/node/internal/runtime/paper"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/settings"
)

func TestPaperReplicaAdmission(t *testing.T) {
	s, err := scheduler.New(settings.Limits{MaxJobs: 1, MemoryBytes: workerReservation, StorageBytes: maxBinaryBytes})
	if err != nil {
		t.Fatal(err)
	}
	r := NewPaperReplica("", [32]byte{}, scratch(t), s)
	ctx := t.Context()
	data := []byte("\x00asm\x0d\x00\x01\x00")
	v := probeRelease(t, data, time.Now())
	for _, tc := range []struct {
		replica  *PaperReplica
		capacity *scheduler.Scheduler
		release  release.Verified
		want     error
	}{
		{nil, s, v, ErrInvocation},
		{new(PaperReplica), s, v, ErrInvocation},
		{r, nil, v, ErrInvocation},
		{r, new(scheduler.Scheduler), v, ErrInvocation},
		{r, s, release.Verified{}, release.ErrInvalid},
		{r, s, v, release.ErrInvalid}, // owner-signed, but outside the reference pin
	} {
		got, err := tc.replica.Query(ctx, tc.capacity, tc.release, data, "search", []byte("search"))
		if got != nil || !errors.Is(err, tc.want) {
			t.Fatalf("returned %v, want %v", err, tc.want)
		}
	}
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	if got, err := r.Query(stopped, s, v, data, "document", []byte("p002")); got != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("canceled query", err)
	}
	if got, err := r.Query(ctx, s, v, data, "search", make([]byte, paper.MaxInput+1)); got != nil || !errors.Is(err, paper.ErrInput) {
		t.Fatal("oversize query", err)
	}
	if s.Stats().ActiveJobs != 0 || len(r.runner.slots) != 0 {
		t.Fatal("query leaked capacity")
	}
}

func TestPaperProbeHasNoServingMethod(t *testing.T) {
	type serving interface {
		Query(context.Context, *scheduler.Scheduler, release.Verified, []byte, string, []byte) ([]byte, error)
	}
	var _ serving = (*PaperReplica)(nil)
	if _, ok := any((*PaperProbe)(nil)).(serving); ok {
		t.Fatal("readiness probe can serve arbitrary reference requests")
	}
}
