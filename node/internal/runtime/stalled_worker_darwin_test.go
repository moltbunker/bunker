//go:build integration && darwin && arm64 && cgo

package runtime

import (
	"crypto/sha256"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// stalledBuild builds the stand-in worker and signs it like the real one.
func stalledBuild(t *testing.T, late bool) (string, [32]byte) {
	t.Helper()
	built := filepath.Join(t.TempDir(), "stalled-worker")
	args := []string{"--edition", "2024", "-D", "warnings", "--check-cfg", "cfg(late)", "-o", built}
	if late {
		args = append(args, "--cfg", "late")
	}
	rustc := exec.CommandContext(t.Context(), "rustc", append(args, "testdata/stalled_worker.rs")...)
	if out, err := rustc.CombinedOutput(); err != nil {
		t.Fatalf("build stalled worker: %v\n%s", err, out)
	}
	path := filepath.Join(scratch(t), "worker")
	data, err := os.ReadFile(built)
	if err != nil || os.WriteFile(path, data, 0700) != nil {
		t.Fatal("copy stalled worker")
	}
	if err := exec.CommandContext(t.Context(), "/usr/bin/codesign", "--force", "--sign", "-", "--timestamp=none", "--options", "runtime", path).Run(); err != nil {
		t.Fatal("sign stalled worker", err)
	}
	if os.Chmod(path, 0500) != nil {
		t.Fatal("seal stalled worker")
	}
	signed, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return path, sha256.Sum256(signed)
}

// The watchdog also covers the time before the request reaches the worker.
// Running out of time there, or before the guest had its whole deadline, is
// not the program's fault. Running out of time after it, or using too much
// memory, still is, and three such failures quarantine the program.
func TestWatchdogBlamesOnlyAGuestThatHadItsTime(t *testing.T) {
	type build struct {
		path string
		pin  [32]byte
	}
	builds := map[bool]build{}
	for _, late := range []bool{false, true} {
		path, pin := stalledBuild(t, late)
		builds[late] = build{path, pin}
	}
	for _, c := range []struct {
		name          string
		late          bool
		wall          uint32
		program       string
		runs          int
		strikes       uint32
		memory, ended bool
	}{
		{"stalled before the request", true, 100, "stalled before", 3, 0, false, false},
		{"handed over late", true, 2000, "handed over late", 3, 0, false, false},
		{"had its time", false, 100, "had its time", 3, 0, false, true},
		{"used too much memory", true, 2000, "use-memory late", 1, 1, true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			b := builds[c.late]
			s := &supervisor{image: workerImage{binary: b.path, pin: b.pin, scratch: scratch(t)}}
			capacity := liveCapacity(t)
			req := request([]byte(c.program), "stall", "first")
			req.Limits.WallMs = c.wall
			grant := testGrant(req)
			for i := range c.runs {
				req.RequestId = "run-" + string(rune('a'+i))
				start := time.Now()
				out, err := s.supervise(t.Context(), capacity, grant, req)
				took := time.Since(start)
				if out != nil || !errors.Is(err, ErrWatchdog) || errors.Is(err, ErrMemory) != c.memory {
					t.Fatalf("run %d after %v: %v", i+1, took, err)
				}
				t.Logf("run %d: watchdog after %v", i+1, took.Round(time.Millisecond))
			}
			strikes, quarantined := s.history.counts()
			if c.ended {
				if quarantined != 1 {
					t.Fatal("not quarantined after three overruns", strikes)
				}
				req.RequestId = "after"
				if _, err := s.supervise(t.Context(), capacity, grant, req); !errors.Is(err, ErrQuarantine) {
					t.Fatal("ran after three overruns", err)
				}
			} else if strikes != c.strikes || quarantined != 0 {
				t.Fatalf("%d strikes and %d quarantined, want %d and 0", strikes, quarantined, c.strikes)
			}
			if st := capacity.Stats(); st.ActiveJobs != 0 || st.MemoryBytes != 0 || st.SpareBytes != 0 {
				t.Fatal("leaked a reservation", st)
			}
		})
	}
}
