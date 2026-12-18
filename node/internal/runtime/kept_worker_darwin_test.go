//go:build integration && darwin && arm64 && cgo

package runtime

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A runner keeps one checked copy of the worker in its scratch folder and
// starts it for every request, instead of a new copy each time.

// grow sends one small request of growAgent through RunWithin.
func grow(t *testing.T, r *LocalRunner, budget uint64, program []byte, digest [32]byte) error {
	t.Helper()
	reply, err := r.RunWithin(t.Context(), budgetOf(t, budget, 64), 512<<20, 64<<10, program, digest, "grow", pages(17))
	if err == nil && !bytes.Equal(reply, pages(17)) {
		err = errors.New("wrong reply")
	}
	return err
}

// keptFile is the kept copy, read without following links.
func keptFile(t *testing.T, profile string) os.FileInfo {
	t.Helper()
	info, err := os.Lstat(filepath.Join(profile, stagedName, "worker"))
	if err != nil {
		t.Fatal("no kept copy", err)
	}
	return info
}

// launchFolders lists the per-launch copies left in a scratch folder.
func launchFolders(t *testing.T, profile string) []string {
	t.Helper()
	found, err := filepath.Glob(filepath.Join(profile, "launch-*"))
	if err != nil {
		t.Fatal(err)
	}
	return found
}

// keptIsPinned reports whether the kept copy still holds the pinned bytes.
func keptIsPinned(t *testing.T, profile string, pin [32]byte) bool {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(profile, stagedName, "worker"))
	return err == nil && sha256.Sum256(data) == pin
}

// Two requests of one runner start the same file in the same folder and
// leave no folder of their own. A new runner on the same scratch folder,
// as after a restart, adopts that file.
func TestKeptWorkerIsReused(t *testing.T) {
	worker, pin := buildUnderTest(t)
	profile := scratch(t)
	program, digest := packAgent(t, growAgent())
	r := NewLocalRunner(worker, pin, profile)
	if err := grow(t, r, 1<<30, program, digest); err != nil {
		t.Fatal("first request", err)
	}
	first := keptFile(t, profile)
	if err := grow(t, r, 1<<30, program, digest); err != nil {
		t.Fatal("second request", err)
	}
	if second := keptFile(t, profile); !os.SameFile(first, second) || len(launchFolders(t, profile)) != 0 {
		t.Fatal("the second request did not start the kept copy, or left a folder")
	}
	if first.Mode() != 0500 || !keptIsPinned(t, profile, pin) {
		t.Fatal("kept copy", first.Mode())
	}
	again := NewLocalRunner(worker, pin, profile)
	if err := grow(t, again, 1<<30, program, digest); err != nil {
		t.Fatal("request of a new runner", err)
	}
	if adopted := keptFile(t, profile); !os.SameFile(first, adopted) || len(launchFolders(t, profile)) != 0 {
		t.Fatal("a new runner did not adopt the kept copy")
	}
}

// A kept copy that no longer passes every check is never started. A runner
// replaces it with a fresh copy and the request answers.
func TestKeptWorkerChangedIsReplaced(t *testing.T) {
	worker, pin := buildUnderTest(t)
	program, digest := packAgent(t, growAgent())
	for _, c := range []struct {
		name   string
		change func(t *testing.T, path, profile string)
	}{
		{"bytes changed", func(t *testing.T, path, _ string) {
			if os.Chmod(path, 0700) != nil {
				t.Fatal("chmod")
			}
			f, err := os.OpenFile(path, os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			info, _ := f.Stat()
			if _, err := f.WriteAt([]byte{0xff, 0xee, 0xdd, 0xcc}, info.Size()/2); err != nil || f.Close() != nil {
				t.Fatal("change bytes", err)
			}
			if os.Chmod(path, 0500) != nil {
				t.Fatal("chmod back")
			}
		}},
		{"mode changed", func(t *testing.T, path, _ string) {
			if os.Chmod(path, 0700) != nil {
				t.Fatal("chmod")
			}
		}},
		{"second hard link", func(t *testing.T, path, profile string) {
			if os.Link(path, filepath.Join(profile, "second-link")) != nil {
				t.Fatal("link")
			}
		}},
		{"symbolic link", func(t *testing.T, path, _ string) {
			// To the pinned worker itself: right bytes, wrong kind of file.
			if os.Remove(path) != nil || os.Symlink(worker, path) != nil {
				t.Fatal("symlink")
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			profile := scratch(t)
			before := NewLocalRunner(worker, pin, profile)
			if err := grow(t, before, 1<<30, program, digest); err != nil {
				t.Fatal("first request", err)
			}
			kept := keptFile(t, profile)
			c.change(t, filepath.Join(profile, stagedName, "worker"), profile)

			// The runner that kept the copy.
			var errs []error
			for range 3 {
				errs = append(errs, grow(t, before, 1<<30, program, digest))
			}
			now := keptFile(t, profile)
			t.Logf("same runner, three requests: %v; kept copy replaced: %v, pinned: %v", errs, !os.SameFile(kept, now), keptIsPinned(t, profile, pin))
			// A runner started afterwards, as after a restart.
			after := grow(t, NewLocalRunner(worker, pin, profile), 1<<30, program, digest)
			t.Logf("new runner: %v; kept copy pinned: %v", after, keptIsPinned(t, profile, pin))
			for _, err := range append(errs, after) {
				if err != nil && !errors.Is(err, ErrIsolation) {
					t.Fatal("a changed copy gave", err)
				}
			}
			if strikes, quarantined := before.s.history.counts(); strikes != 0 || quarantined != 0 {
				t.Fatal("a changed copy was held against the program", strikes, quarantined)
			}
			if errs[len(errs)-1] != nil {
				t.Error("the runner that kept the copy still fails after three requests")
			}
			if after != nil || !keptIsPinned(t, profile, pin) || keptFile(t, profile).Mode() != 0500 || len(launchFolders(t, profile)) != 0 {
				t.Fatal("not replaced by a fresh copy")
			}
		})
	}
}

// Many requests of one runner at once all start the one kept copy.
func TestKeptWorkerManyAtOnce(t *testing.T) {
	worker, pin := buildUnderTest(t)
	profile := scratch(t)
	program, digest := packAgent(t, growAgent())
	r := NewLocalRunner(worker, pin, profile)
	if err := grow(t, r, 1<<30, program, digest); err != nil {
		t.Fatal("first request", err)
	}
	kept := keptFile(t, profile)
	const count = 32
	capacity := budgetOf(t, count*leastPlan+(1<<30), count)
	errs := make([]error, count)
	took := make([]time.Duration, count)
	gate := make(chan struct{})
	var group sync.WaitGroup
	for i := range errs {
		group.Go(func() {
			<-gate
			start := time.Now()
			reply, err := r.RunWithin(t.Context(), capacity, 512<<20, 64<<10, program, digest, "grow", pages(17))
			if err == nil && !bytes.Equal(reply, pages(17)) {
				err = errors.New("wrong reply")
			}
			errs[i], took[i] = err, time.Since(start)
		})
	}
	close(gate)
	group.Wait()
	slices.Sort(took)
	t.Logf("%d at once: %v to %v, median %v", count, took[0], took[count-1], took[count/2])
	for i, err := range errs {
		if err != nil {
			t.Errorf("request %d: %v", i, err)
		}
	}
	if !os.SameFile(kept, keptFile(t, profile)) || len(launchFolders(t, profile)) != 0 {
		t.Fatal("requests at once did not share the kept copy")
	}
}

// A runner without a kept copy, as the paper index and the one-shot runner
// are, still makes a copy for each launch and removes it afterwards.
func TestWorkerCopyForEachLaunch(t *testing.T) {
	w, capacity := testWorker(t), liveCapacity(t)
	if w.image.shared != nil {
		t.Fatal("fixture keeps a copy")
	}
	var seen sync.Map
	var stop atomic.Bool
	var watching sync.WaitGroup
	watching.Go(func() {
		for !stop.Load() {
			for _, dir := range launchFolders(t, w.image.scratch) {
				seen.Store(filepath.Base(dir), true)
			}
			time.Sleep(200 * time.Microsecond)
		}
	})
	for i := range 2 {
		req := fixture(t, "paper-index", "search", "launch-"+string(rune('a'+i)))
		req.Event.Payload = []byte("search")
		out, err := w.supervise(t.Context(), capacity, testGrant(req), req)
		if err != nil || string(out.GetDecision().GetReply()) != "p002\np003" {
			t.Fatal(err)
		}
		verifyReaped(t, w, capacity)
	}
	stop.Store(true)
	watching.Wait()
	folders := 0
	seen.Range(func(any, any) bool { folders++; return true })
	if folders != 2 {
		t.Fatal("want one launch folder for each of two launches, saw", folders)
	}
	if _, err := os.Lstat(filepath.Join(w.image.scratch, stagedName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a runner without a kept copy kept one", err)
	}
}
