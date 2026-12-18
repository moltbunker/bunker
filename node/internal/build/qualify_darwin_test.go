//go:build darwin && arm64 && cgo && builder_vm

package build

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/settings"
	"bunker.local/node/internal/testkit"
)

func TestQualificationPreservesAttempts(t *testing.T) {
	ctx := t.Context()
	plan, env, sources := project(t)
	media, pins := preflightFixture(t)
	env.Image, env.Toolchain, env.Harness = pins.Image, pins.Toolchain, env.Packer
	snap, err := Freeze(ctx, plan, env, sources, cache(t))
	paperFixtureOK(t, err)
	clock := testkit.NewClock(time.Unix(1800000000, 0))
	v, _ := checkpointFixture(t, snap, clock)
	path := profileDir(t)
	db := ledger(t, path, v.anchor.Audience)
	capacity, err := scheduler.New(settings.Limits{MaxJobs: 1, MemoryBytes: 4 << 30, StorageBytes: 512 << 20})
	paperFixtureOK(t, err)
	q := Qualification{Profile: path, Workspace: testBootRoot(t), Output: bootSlotRoot(t), Media: media, Capacity: capacity}
	expect := func(q Qualification, stage string) {
		t.Helper()
		out, err := v.Qualify(ctx, db, clock, q)
		var failure *QualificationError
		if !errors.As(err, &failure) || failure.Stage != stage || out != (LocalResult{}) || capacity.Stats().ActiveJobs != 0 {
			t.Fatalf("want %s, got %v", stage, err)
		}
	}
	expect(q, "checkpoint lookup")
	paperFixtureOK(t, v.AcceptCheckpoint(ctx, db, clock))
	expect(q, "host capacity checks")
	paperFixtureOK(t, capacity.Update(scheduler.Sample{ObservedAt: time.Now(), PowerKnown: true, SleepKnown: true, PressureKnown: true, FreeMemoryBytes: 8 << 30, FreeDiskBytes: 8 << 30}))
	bad := q
	bad.Output = q.Workspace
	expect(bad, "directory checks")
	child := filepath.Join(q.Output, "child")
	paperFixtureOK(t, os.Mkdir(child, 0700))
	if separateRoots(q.Output, child) || separateRoots(q.Output, filepath.Join(filepath.Dir(q.Output), "BUILDER", "child")) {
		t.Fatal("overlapping work directories")
	}
	// The synthetic media cannot launch. No installed validator exists.
	expect(q, "installed validator checks")
	paperFixtureOK(t, os.Remove(filepath.Join(media.Root, "opt/rust/bin/cargo")))
	expect(q, "compiler media checks")
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := v.Qualify(cancelled, db, clock, q); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	e, err := db.LoadBuildAuthority(ctx, v.anchor, clock)
	paperFixtureOK(t, err)
	r, first, err := v.Admit(ctx, db, e)
	if err != nil || first == nil || r.Ordinal != 1 || r.Replay {
		t.Fatal("lost candidate", err)
	}
	r, second, err := v.AdmitRebuild(ctx, db, e, first)
	if err != nil || second == nil || r.Ordinal != 2 || r.Replay {
		t.Fatal("lost rebuild", err)
	}
	if files, err := os.ReadDir(q.Workspace); err != nil || len(files) != 0 {
		t.Fatal("stale workspace", err)
	}
}
