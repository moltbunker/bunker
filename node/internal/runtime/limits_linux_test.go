package runtime

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/settings"
)

func TestMissingDelegation(t *testing.T) {
	if !guest("unqualified") {
		t.Skip("requires disposable Linux isolation VM")
	}
	dir := scratch(t)
	p, err := probe(t.Context(), dir)
	if p != nil || !errors.Is(err, ErrIsolation) {
		t.Fatal("fixture accepted-without-delegation")
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatal("fixture unqualified-residue")
	}
}

func qualified(t *testing.T) (*prepared, context.CancelFunc) {
	t.Helper()
	if !guest("enabled") {
		t.Skip("requires disposable Linux isolation VM")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	t.Cleanup(cancel)
	p, err := probe(ctx, scratch(t))
	if err != nil {
		t.Fatalf("fixture prepare-qualified %v", err)
	}
	t.Cleanup(func() { _ = p.cleanup() })
	if !p.cmd.SysProcAttr.UseCgroupFD {
		t.Fatal("fixture no-placement")
	}
	return p, cancel
}

func groupPath(t *testing.T, p *prepared) string {
	t.Helper()
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", p.cmd.Process.Pid))
	path := strings.TrimSpace(string(data))
	if err != nil || !strings.HasPrefix(path, "0::/bunker/worker-") ||
		filepath.Dir(path[3:]) != "/bunker" || controlParent() != "bunker" {
		t.Fatal("fixture worker-placement")
	}
	return cgroupRoot + path[3:]
}

func TestLinuxGroupLimits(t *testing.T) {
	p, _ := qualified(t)
	in, err := p.cmd.StdinPipe()
	if err != nil {
		t.Fatal("fixture stdin")
	}
	defer in.Close()
	started(t, p.cmd)
	path := groupPath(t, p)
	g := &jobGroup{fd: p.cmd.SysProcAttr.CgroupFD}
	if g.read("cgroup.procs") != strconv.Itoa(p.cmd.Process.Pid) ||
		g.read("memory.max") != strconv.Itoa(workerReservation) ||
		g.read("memory.swap.max") != "0" || g.read("memory.oom.group") != "1" ||
		g.read("cpu.max") != "100000 100000" || g.read("pids.max") != "32" {
		t.Fatal("fixture wrong-ceilings")
	}
	if !g.set("memory.max", strconv.Itoa(48<<20)) {
		t.Fatal("fixture lower-memory")
	}
	if _, err := fmt.Fprintln(in, "allocate"); err != nil {
		t.Fatal("fixture memory-input")
	}
	if p.cmd.Wait() == nil || p.cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatal("fixture memory-limit")
	}
	if err := p.cleanup(); err != nil {
		t.Fatal("fixture limit-cleanup")
	}
	if p.usage.OOMKills == 0 || p.usage.PeakRSSBytes == 0 || p.usage.PeakMemoryBytes == 0 || p.usage.CPUUsec == 0 ||
		!errors.Is(processLimit(p.usage), ErrMemory) {
		t.Fatalf("fixture missing-accounting %+v", *p.usage)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) || controlParent() != "bunker" {
		t.Fatal("fixture group-residue")
	}
}

func TestLinuxProtocolQuarantine(t *testing.T) {
	if !guest("enabled") {
		t.Skip("requires disposable Linux isolation VM")
	}
	// This real isolated probe speaks a text protocol. It must always be
	// rejected by the protobuf supervisor, even though its binary is pinned.
	binary, err := os.ReadFile("/probe")
	if err != nil {
		t.Fatal("fixture missing-probe")
	}
	w := &supervisor{image: workerImage{binary: "/probe", pin: sha256.Sum256(binary), scratch: scratch(t)}}
	capacity, err := scheduler.New(settings.Limits{MaxJobs: 2, MemoryBytes: 1 << 30, StorageBytes: 1 << 30})
	if err != nil {
		t.Fatal("fixture capacity")
	}
	if err := capacity.Update(scheduler.Sample{
		ObservedAt: time.Now(), PowerKnown: true, PressureKnown: true, SleepKnown: true,
		FreeDiskBytes: 2 << 30, FreeMemoryBytes: 2 << 30,
	}); err != nil {
		t.Fatal("fixture sample")
	}
	unrelated, err := capacity.Reserve(t.Context(), scheduler.Job{ID: "other", MemoryBytes: 1})
	if err != nil {
		t.Fatal("fixture neighbor")
	}
	defer unrelated.Release()
	r := request([]byte("disposable"), "search", "job")
	for i, want := range []error{ErrProtocol, ErrProtocol, ErrProtocol, ErrQuarantine} {
		r.RequestId = fmt.Sprintf("job-%d", i)
		if result, err := w.supervise(t.Context(), capacity, testGrant(r), r); result != nil || !errors.Is(err, want) {
			t.Fatalf("fixture protocol-%d %v", i, err)
		}
		if entries, err := os.ReadDir(w.image.scratch); err != nil || len(entries) != 0 || capacity.Stats().ActiveJobs != 1 {
			t.Fatal("fixture worker-residue")
		}
	}
}

func TestLinuxSubstitutedGroup(t *testing.T) {
	p, cancel := qualified(t)
	p.cmd.Stdin = strings.NewReader("wait\n")
	started(t, p.cmd)
	path := groupPath(t, p)
	// Linux cgroup v2 rejects a live rename. Even substituting the command's
	// numeric cgroup descriptor after start must not redirect cancellation.
	control, err := os.Open(cgroupRoot + "/bunker/control")
	if err != nil {
		t.Fatal("fixture control-fd")
	}
	defer control.Close()
	p.cmd.SysProcAttr.CgroupFD = int(control.Fd())
	cancel()
	if p.cmd.Wait() == nil || p.cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatal("fixture wrong-kill")
	}
	// A name can be reused between the last process exit and cleanup.
	if os.Remove(path) != nil || os.Mkdir(path, 0o700) != nil {
		t.Fatal("fixture replace-group")
	}
	defer os.Remove(path)
	if !errors.Is(p.cleanup(), ErrIsolation) {
		t.Fatal("fixture wrong-cleanup")
	}
	if _, err := os.Stat(path); err != nil || controlParent() != "bunker" {
		t.Fatal("fixture affected-substitute")
	}
}
