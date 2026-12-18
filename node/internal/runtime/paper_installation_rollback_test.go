//go:build rollback && darwin && cgo

package runtime

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"bunker.local/node/internal/release"
	"bunker.local/node/internal/runtime/paper"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/settings"
)

// The rollback check supplies both independent Rust builds. A signed
// alternative must never become the default for an unsigned local boot.
func TestPaperReleaseSnapshot(t *testing.T) {
	read := func(path string) []byte {
		t.Helper()
		raw, err := os.ReadFile("../../../" + path + "/paper-index.component.wasm")
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	original := read("target")
	compact := read(".build/rollback")
	now := time.Now()
	first, second := probeRelease(t, original, now), probeRelease(t, compact, now)
	altered := bytes.Clone(compact)
	altered[len(altered)-1] ^= 1
	other := probeRelease(t, altered, now)
	expired := probeRelease(t, compact, now.Add(-time.Hour))
	for _, tc := range []struct {
		data     []byte
		approval *release.Verified
		ok       bool
	}{
		{original, nil, true}, {compact, nil, false},
		{original, &first, true}, {compact, &second, true},
		{original, &second, false}, {compact, &first, false},
		{altered, &second, false}, {altered, &other, false}, {compact, &expired, false},
	} {
		dir := scratch(t)
		if err := os.WriteFile(filepath.Join(dir, "paper-index.component.wasm"), tc.data, 0400); err != nil {
			t.Fatal(err)
		}
		root, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		files := &paperFiles{approved: tc.approval}
		err = files.readComponent(root, 0400)
		if closeErr := root.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		if tc.ok {
			if err != nil || !bytes.Equal(files.data, tc.data) || files.digest != sha256.Sum256(tc.data) {
				t.Fatal("missing approved component", err)
			}
		} else if !errors.Is(err, ErrExecutable) || files.data != nil || files.digest != [32]byte{} {
			t.Fatal("loaded an unapproved component", err)
		}
	}

	capacity, err := scheduler.New(settings.Limits{MaxJobs: 1, MemoryBytes: workerReservation, StorageBytes: maxBinaryBytes})
	if err != nil {
		t.Fatal(err)
	}
	if err := capacity.Update(scheduler.Sample{ObservedAt: time.Now(), PowerKnown: true, SleepKnown: true,
		PressureKnown: true, FreeDiskBytes: 1 << 30, FreeMemoryBytes: 1 << 30}); err != nil {
		t.Fatal(err)
	}
	r := NewPaperReplica("", [32]byte{}, scratch(t), capacity)
	validator := NewPaperValidator("", [32]byte{}, "", capacity)
	if err := r.CheckInstallation(t.Context(), capacity, validator, referencePaperLimits(), workerReservation, compact); !errors.Is(err, ErrInvocation) {
		t.Fatal("unsigned local preflight accepted compact bytes", err)
	}
	r.runner.approved = &second
	if err := r.CheckInstallation(t.Context(), capacity, validator, referencePaperLimits(), workerReservation, original); !errors.Is(err, release.ErrInvalid) {
		t.Fatal("preflight accepted the wrong qualified component", err)
	}
	// Another approval cannot swap in even the same component behind the
	// active supervisor. It must first establish its own installation.
	another := probeRelease(t, compact, now.Add(-time.Second))
	for _, tc := range []struct {
		v    release.Verified
		data []byte
	}{{first, original}, {another, compact}} {
		if _, err := r.Query(t.Context(), capacity, tc.v, tc.data, "search", nil); !errors.Is(err, release.ErrInvalid) {
			t.Fatal("query accepted a different approval", err)
		}
	}
	if len(r.runner.slots) != 0 || capacity.Stats().ActiveJobs != 0 || second.Size() != paper.CompactBytes {
		t.Fatal("failed admission consumed capacity")
	}
}
