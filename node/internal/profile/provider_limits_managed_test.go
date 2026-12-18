//go:build (darwin && arm64 && cgo) || linux

package profile

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"bunker.local/node/internal/settings"
)

func TestManagedLimitsRestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "node")
	ctx := t.Context()
	last, err := ManagedLimits(ctx, dir, "", "")
	must(t, err)
	if last.Preset != "unset" || last.Revision != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Fatal("invalid absent revision")
	}
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("read created a profile")
	}
	if _, err := ManagedLimits(ctx, dir, "local", strings.Repeat("a", 64)); !errors.Is(err, ErrLimitsConflict) {
		t.Fatal("replaced absent profile at a stale revision")
	}
	p := opened(t, dir)
	if !p.AllowsBundledPaper() {
		t.Fatal("unset profile lost local opt-in")
	}
	must(t, p.Close())
	for _, tc := range []struct {
		preset string
		limits settings.Limits
	}{
		{"standard", settings.Limits{MaxJobs: 2, MemoryBytes: 1 << 30, StorageBytes: 256 << 20, TrafficBytesPerSecond: 1 << 20, ShutdownMS: 5000}},
		{"expanded", settings.Limits{MaxJobs: 4, MemoryBytes: 2 << 30, StorageBytes: 512 << 20, TrafficBytesPerSecond: 1 << 20, ShutdownMS: 5000}},
		{"local", settings.Limits{MaxJobs: 1, MemoryBytes: 512 << 20, StorageBytes: 128 << 20, ShutdownMS: 5000}},
		{"paused", settings.Limits{ShutdownMS: 5000}},
	} {
		saved, err := ManagedLimits(ctx, dir, tc.preset, last.Revision)
		must(t, err)
		if saved.Preset != tc.preset || saved.Revision == last.Revision {
			t.Fatal("invalid save")
		}
		if _, err := ManagedLimits(ctx, dir, "expanded", last.Revision); !errors.Is(err, ErrLimitsConflict) {
			t.Fatal("stale revision succeeded")
		}
		again, err := ManagedLimits(ctx, dir, tc.preset, saved.Revision)
		must(t, err)
		if again != saved {
			t.Fatal("repeated save changed revision")
		}
		p := opened(t, dir)
		if p.Settings().Limits != tc.limits || p.AllowsBundledPaper() != (tc.preset != "paused") {
			t.Fatal("reopened profile disagrees with saved settings", tc.preset)
		}
		if _, err := ManagedLimits(ctx, dir, "standard", saved.Revision); !errors.Is(err, ErrLocked) {
			t.Fatal("changed an online profile")
		}
		if _, err := ManagedLimits(ctx, dir, "", ""); !errors.Is(err, ErrLocked) {
			t.Fatal("read an online profile")
		}
		must(t, p.Close())
		files, err := os.ReadDir(dir)
		must(t, err)
		if len(files) != 1 || files[0].Name() != limitsFile {
			t.Fatal("unexpected staging residue")
		}
		raw, err := os.ReadFile(filepath.Join(dir, limitsFile))
		must(t, err)
		if revision(raw) != saved.Revision {
			t.Fatal("digest mismatch")
		}
		last, err = ManagedLimits(ctx, dir, "", "")
		must(t, err)
		if last != saved {
			t.Fatal("readback changed")
		}
	}
}

func TestManagedLimitsStayBoundToLockedProfile(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "node")
	_, err := ManagedLimits(t.Context(), path, "paused", revision(nil))
	must(t, err)
	p := opened(t, path)
	// A paused profile and an unset profile parse to identical defaults.
	// Removing the file while the lock is held must not erase the decision.
	must(t, os.Rename(filepath.Join(path, limitsFile), filepath.Join(path, "saved")))
	if p.AllowsBundledPaper() {
		t.Fatal("removing a saved pause granted a paper boot")
	}
	must(t, p.Close())
	unconfigured := opened(t, path)
	must(t, os.Rename(path, filepath.Join(root, "old")))
	must(t, os.Mkdir(path, 0700))
	if unconfigured.AllowsBundledPaper() {
		t.Fatal("replaced directory accepted under a different profile lock")
	}
	must(t, unconfigured.Close())
	if unconfigured.AllowsBundledPaper() {
		t.Fatal("accepted after lock release")
	}
}

func TestManagedLimitsCompetingEdits(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "node")
	ctx := t.Context()
	seed, err := ManagedLimits(ctx, dir, "paused", revision(nil))
	must(t, err)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := ManagedLimits(cancelled, dir, "expanded", seed.Revision); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled save", err)
	}
	start := make(chan struct{})
	winners := make(chan ProviderLimits, 8)
	var wg sync.WaitGroup
	for i := range cap(winners) {
		wg.Go(func() {
			<-start
			updated, err := ManagedLimits(ctx, dir, []string{"local", "standard"}[i%2], seed.Revision)
			switch {
			case err == nil:
				winners <- updated
			case !errors.Is(err, ErrLimitsConflict) && !errors.Is(err, ErrLocked):
				t.Error(err)
			}
		})
	}
	close(start)
	wg.Wait()
	if len(winners) != 1 {
		t.Fatal("unexpected number of commits", len(winners))
	}
	got, err := ManagedLimits(ctx, dir, "", "")
	must(t, err)
	if got != <-winners {
		t.Fatal("incorrect winning revision")
	}
}

func TestManagedLimitsOperatorAndACL(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "node")
	ctx := t.Context()
	saved, err := ManagedLimits(ctx, dir, "local", revision(nil))
	must(t, err)
	path := filepath.Join(dir, limitsFile)
	refuse := func() {
		t.Helper()
		if _, err := ManagedLimits(ctx, dir, "expanded", saved.Revision); err == nil {
			t.Fatal("replaced untrusted file")
		}
	}
	for _, target := range []string{dir, path} {
		grantOthers(t, target)
		refuse()
		p := opened(t, dir)
		if p.AllowsBundledPaper() {
			t.Fatal("ACL allowed a paper boot")
		}
		must(t, p.Close())
		clearGrant(t, target)
	}
	must(t, os.Chmod(path, 0400))
	refuse()
	must(t, os.Chmod(path, 0600))
	alias := filepath.Join(dir, "alias")
	must(t, os.Link(path, alias))
	refuse()
	must(t, os.Remove(alias))
	operator := append(limitsDocument("local"), []byte("# manually managed\n")...)
	must(t, os.WriteFile(path, operator, 0600))
	if _, err := ManagedLimits(ctx, dir, "expanded", revision(operator)); !errors.Is(err, ErrOperatorSettings) {
		t.Fatal("accepted operator file with matching digest", err)
	}
	p := opened(t, dir)
	if p.AllowsBundledPaper() {
		t.Fatal("operator file allowed a paper boot")
	}
	must(t, p.Close())
	must(t, os.Rename(path, alias))
	must(t, os.Symlink(alias, path))
	refuse()
	got, err := os.ReadFile(alias)
	must(t, err)
	if string(got) != string(operator) {
		t.Fatal("operator contents changed")
	}
}
