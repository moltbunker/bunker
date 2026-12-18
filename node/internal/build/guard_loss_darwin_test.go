//go:build darwin && cgo

package build

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"bunker.local/node/internal/build/vmimage"
	"bunker.local/node/internal/monitor"
	"bunker.local/node/internal/scheduler"
	"golang.org/x/sys/unix"
)

// Only the copied test executable reaches this branch in TestMain. Closing
// stdout before publishing readiness makes EOF useless as a liveness signal.
func testGuardVM() int {
	dir, err := os.Getwd()
	if err != nil || dir != os.TempDir() || !strings.HasPrefix(filepath.Base(dir), "bunker-hvf-") ||
		os.Stdout.Close() != nil || guardMarker(dir, "vm-", os.Getpid()) != nil {
		return 87
	}
	time.Sleep(11 * time.Second) // backstop for a broken guardian
	return 88
}

// Publish each PID atomically outside the strictly checked staging directory.
func guardMarker(dir, prefix string, pid int) error {
	return os.Mkdir(filepath.Join(filepath.Dir(dir), prefix+strconv.Itoa(pid)), 0700)
}

// Run in a disposable process. The test deliberately bypasses every defer
// here with SIGKILL, leaving all cleanup to the real guardian.
func TestBootGuardController(t *testing.T) {
	mode := os.Getenv("BUNKER_TEST_GUARD_LOSS")
	if mode != "staging" && mode != "running" {
		return
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	dir, err := hvfTempDir(os.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	console := vmimage.NewConsole()
	defer console.Discard()
	g, err := startBootGuard(ctx, dir, console, 1024, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	defer g.abort()
	if err := os.WriteFile(filepath.Join(dir, "kernel"), []byte("kernel"), 0400); err != nil {
		t.Fatal(err)
	}
	if err := guardMarker(dir, "guard-", g.child.Pid); err != nil {
		t.Fatal(err)
	}
	if mode == "staging" {
		<-ctx.Done()
		t.Fatal("controller survived staging")
	}
	if err := os.WriteFile(filepath.Join(dir, "boot.cpio"), []byte("boot"), 0400); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, hvfExecutable), data, 0500); err != nil {
		t.Fatal(err)
	}
	_, err = g.run(ctx)
	t.Fatalf("controller returned before SIGKILL: %v", err)
}

// Never signal a PID learned from a marker. Bind our observations to the
// actual live processes before killing only our direct child.
func guardLossWatch(t *testing.T, fd int, root, prefix string, deadline time.Time) uint64 {
	t.Helper()
	for time.Now().Before(deadline) {
		entries, err := os.ReadDir(root)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			suffix, ok := strings.CutPrefix(entry.Name(), prefix)
			if !ok {
				continue
			}
			pid, err := strconv.ParseUint(suffix, 10, 32)
			if err != nil || pid <= 1 {
				t.Fatal("invalid PID marker")
			}
			event := unix.Kevent_t{Ident: pid, Filter: unix.EVFILT_PROC,
				Flags: unix.EV_ADD | unix.EV_ONESHOT, Fflags: unix.NOTE_EXIT}
			if _, err := unix.Kevent(fd, []unix.Kevent_t{event}, nil, nil); err != nil {
				t.Fatal("register exit watch", prefix, err)
			}
			return pid
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("no readiness marker", prefix)
	return 0
}

func guardLossExit(t *testing.T, fd int, deadline time.Time) uint64 {
	t.Helper()
	var events [1]unix.Kevent_t
	for {
		left := time.Until(deadline)
		if left <= 0 {
			return 0
		}
		timeout := unix.NsecToTimespec(left.Nanoseconds())
		n, err := unix.Kevent(fd, nil, events[:], &timeout)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			continue
		}
		event := events[0]
		if event.Ident <= 1 || event.Filter != unix.EVFILT_PROC ||
			event.Flags&unix.EV_ERROR != 0 || event.Fflags&unix.NOTE_EXIT == 0 {
			t.Fatal("unexpected exit notification", event)
		}
		return event.Ident
	}
}

// The test signals only its disposable direct child. The controller must stop
// the silent descendant before its eleven-second backstop without relying
// on stdout or any PID learned from a file.
func TestBootGuardGuardianLoss(t *testing.T) {
	t.Run("killed", func(t *testing.T) { testGuardianLoss(t, false) })
	t.Run("stalled-during-cancel", func(t *testing.T) { testGuardianLoss(t, true) })
}

func testGuardianLoss(t *testing.T, stall bool) {
	g, dir := launchGuardFixture(t, 25*time.Second)
	stageSilentGuardFixture(t, g)
	root := filepath.Dir(dir)
	h := testBootHost(t, root, false)
	slot, err := h.capacity.Reserve(context.WithoutCancel(t.Context()), scheduler.Job{
		ID: "guardian-loss", MemoryBytes: bootHostMemory, StorageBytes: bootStageBytes,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer slot.Release() // dispose of the test scheduler after observing exit

	fd, err := unix.Kqueue()
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	var result *vmimage.Result
	var runErr error
	started, known := monitor.ContinuousTime()
	if !known {
		t.Fatal("missing host clock")
	}
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		result, runErr = g.run(ctx)
	}()
	defer func() {
		cancel()
		select {
		case <-returned:
		case <-time.After(guardGrace + 2*time.Second):
			t.Error("controller failed to join")
		}
	}()

	vm := guardLossWatch(t, fd, root, "vm-", time.Now().Add(5*time.Second))
	if vm == uint64(g.child.Pid) || vm == uint64(os.Getpid()) ||
		guardLossExit(t, fd, time.Now().Add(25*time.Millisecond)) != 0 {
		t.Fatal("expected a separate live fixture")
	}
	path := filepath.Join(root, flightName)
	record, err := os.ReadFile(path)
	_, markedStage, valid := parseFlight(record)
	if err != nil || !valid || markedStage != filepath.Base(dir) {
		t.Fatal("missing durable marker before guardian loss", err)
	}
	select {
	case <-g.done:
		t.Fatal("guardian exited early")
	default:
	}
	if sid, err := unix.Getsid(int(vm)); err != nil || sid != g.child.Pid {
		t.Fatal("silent child outside the guardian session", err)
	}
	if group, err := unix.Getpgid(int(vm)); err != nil || group != g.child.Pid {
		t.Fatal("silent child outside the guardian group", err)
	}
	if stall {
		if err := g.child.Signal(syscall.SIGSTOP); err != nil {
			t.Fatal(err)
		}
		defer func() {
			// A broken escalation must not strand a stopped fixture.
			select {
			case <-g.done:
			default:
				_ = g.child.Signal(syscall.SIGCONT)
			}
		}()
		// SIGSTOP delivery is asynchronous. Observe just this test child
		// without competing with the controller for its wait status.
		const stopped = 4 // SSTOP in Darwin sys/proc.h
		until := time.Now().Add(time.Second)
		for {
			info, err := unix.SysctlKinfoProc("kern.proc.pid", g.child.Pid)
			if err != nil || info == nil || int(info.Proc.P_pid) != g.child.Pid {
				t.Fatal("guardian observation unavailable", err)
			}
			if info.Proc.P_stat == stopped {
				break
			}
			if !time.Now().Before(until) {
				t.Fatal("guardian never stopped")
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	interrupted, known := monitor.ContinuousTime()
	if !known || interrupted < started {
		t.Fatal("invalid controller interval")
	}
	want := ErrEnvironment
	if stall {
		want = context.Canceled
		cancel()
	} else if err := g.child.Kill(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(4 * time.Second)
	if guardLossExit(t, fd, deadline) != vm {
		// Avoid leaving the self-terminating test child behind on failure.
		_ = guardLossExit(t, fd, time.Now().Add(12*time.Second))
		t.Fatal("the controller did not stop the silent child promptly")
	}
	ended, known := monitor.ContinuousTime()
	if !known || ended < interrupted || ended-interrupted >= 4*time.Second || ended-started >= 11*time.Second {
		t.Fatal("exit observed outside the controller enforcement window")
	}
	if stall && ended-interrupted < guardGrace-time.Second {
		t.Fatal("stalled child stopped before cooperative grace period")
	}
	t.Logf("Silent child exit observed %v after guardian interruption", ended-interrupted)
	select {
	case <-returned:
	case <-time.After(guardGrace + 2*time.Second):
		t.Fatal("controller failed to detect guardian loss")
	}
	checkGuardFailure(t, g, dir)
	if result != nil || !errors.Is(runErr, want) || !g.transferred || !g.uncertain ||
		g.console.Fresh() || g.console.Refusal() != "" {
		t.Fatal("accepted uncertain exit or retained output", runErr)
	}
	if err := releaseBootSlot(slot, g); err != ErrEnvironment {
		t.Fatal("accepted uncertain capacity release", err)
	}
	// The production controller lacks the observer's private exit watch.
	// Sending a signal cannot retire the quarantine.
	refuseBootSlot(t, root)
	saved, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(saved, record) {
		t.Fatal("flight was lost", err)
	}
	stats := h.capacity.Stats()
	if stats.ActiveJobs != 1 || stats.MemoryBytes != bootHostMemory || stats.StorageBytes != bootStageBytes {
		t.Fatal("lost the debit for an uncertain flight")
	}
}

func TestBootGuardControllerLoss(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"staging", "running"} {
		t.Run(mode, func(t *testing.T) {
			root := testBootRoot(t)
			cmd := exec.Command(exe, "-test.run=^TestBootGuardController$")
			cmd.Env = []string{"TMPDIR=" + root, "BUNKER_TEST_GUARD_LOSS=" + mode}
			cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if cmd.ProcessState == nil {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
				}
			}()

			fd, err := unix.Kqueue()
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(fd)
			deadline := time.Now().Add(5 * time.Second)
			guardian := guardLossWatch(t, fd, root, "guard-", deadline)
			waiting := map[uint64]string{guardian: "guardian"}
			if mode == "running" {
				vm := guardLossWatch(t, fd, root, "vm-", deadline)
				if vm == guardian {
					t.Fatal("VM and guardian must be separate processes")
				}
				waiting[vm] = "VM"
			}
			if pid := guardLossExit(t, fd, time.Now().Add(25*time.Millisecond)); pid != 0 {
				t.Fatal("premature exit", waiting[pid])
			}
			if err := cmd.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			if err := cmd.Wait(); err == nil || cmd.ProcessState == nil ||
				cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
				t.Fatal("controller was not killed", err)
			}
			deadline = time.Now().Add(4 * time.Second)
			for len(waiting) > 0 {
				pid := guardLossExit(t, fd, deadline)
				if pid == 0 {
					t.Fatal("survived controller loss", waiting)
				}
				if waiting[pid] == "" {
					t.Fatal("unobserved process exited", pid)
				}
				delete(waiting, pid)
			}
			entries, err := os.ReadDir(root)
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range entries {
				if strings.HasPrefix(entry.Name(), "bunker-hvf-") || entry.Name() == flightName {
					t.Fatal("staged files survived guardian exit")
				}
			}
		})
	}
}
