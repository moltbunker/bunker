//go:build darwin && arm64 && cgo && builder_vm

package build

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"bunker.local/node/internal/build/vmimage"
	"bunker.local/node/internal/monitor"
	"golang.org/x/sys/unix"
)

// This controller uses the real fixed HVF command and guardian. It stages
// only the pinned kernel, a probe-only initramfs and the local fixture QEMU.
// No build admission, project data, or guest result is involved.
func launchHVFProbe(t *testing.T, root string) (*bootGuard, int, time.Duration) {
	t.Helper()
	init := fixtureBinary(t, t.TempDir(), "init", "../../../tests/builder", "guardprobe_linux.go")
	media := fixtureMedia(t, fixtureBase(init, nil, 0))
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	dir, err := hvfTempDir(root)
	if err != nil {
		t.Fatal(err)
	}
	console := vmimage.NewConsole()
	t.Cleanup(console.Discard)
	g, err := startBootGuard(ctx, dir, console, 1024, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.abort)
	for _, file := range []struct {
		name, path string
		pin        [32]byte
		limit      int64
		mode       os.FileMode
	}{
		{"kernel", media.kernelPath, media.kernel, maxHVFKernel, 0400},
		{"boot.cpio", media.basePath, media.base, maxHVFBase, 0400},
		{hvfExecutable, media.hostPath, media.host, maxHVFHost, 0500},
	} {
		data, err := vmimage.ReadPinned(ctx, file.path, file.pin, file.limit)
		if err != nil {
			t.Fatal("measure", file.name, err)
		}
		if err := stageFile(ctx, g.root, file.name, file.mode, bootPart{data, file.pin}); err != nil {
			t.Fatal("stage", file.name, err)
		}
	}

	if err := g.response.SetReadDeadline(time.Now().Add(12 * time.Second)); err != nil {
		t.Fatal(err)
	}
	started, ok := monitor.ContinuousTime()
	if !ok {
		t.Fatal("missing host clock")
	}
	if n, err := g.life.Write([]byte{guardStart}); err != nil || n != 1 {
		t.Fatal("guardian start", err)
	}
	g.transferred = true
	// Require a complete serial line. Never log unexpected VM output.
	const marker = "BUNKER_GUARD_PROBE_READY"
	line, err := bufio.NewReader(io.LimitReader(g.response, 64)).ReadString('\n')
	if err != nil || (line != marker+"\r\n" && line != marker+"\n") {
		t.Fatal("guest readiness missing", err)
	}
	vm := fixtureGuardChild(g)
	if vm <= 1 || vm == g.child.Pid || vm == os.Getpid() {
		t.Fatal("expected a single QEMU child")
	}
	if err := guardMarker(dir, "guard-", g.child.Pid); err != nil {
		t.Fatal(err)
	}
	if err := guardMarker(dir, "vm-", vm); err != nil {
		t.Fatal(err)
	}
	return g, vm, started
}

func hvfLossController(t *testing.T) {
	g, _, started := launchHVFProbe(t, os.TempDir())
	var ready [9]byte
	ready[0] = 1
	binary.BigEndian.PutUint64(ready[1:], uint64(started))
	if n, err := os.Stdout.Write(ready[:]); err != nil || n != len(ready) {
		t.Fatal(err)
	}
	select {
	case <-g.done:
		t.Fatal("VM stopped before controller loss")
	case <-time.After(30 * time.Second):
		t.Fatal("controller survived")
	}
}

// Keep the controller and both pipes alive until the kernel reports QEMU's
// exit. The test only signals its own guardian and never waits on its PID.
func TestMacBuilderGuardianLoss(t *testing.T) {
	root := testBootRoot(t)
	g, vm, started := launchHVFProbe(t, root)
	dir := g.root.Name()
	for _, pid := range []int{g.child.Pid, vm} {
		if sid, err := unix.Getsid(pid); err != nil || sid != g.child.Pid {
			t.Fatal("expected a dedicated guardian session", err)
		}
		if group, err := unix.Getpgid(pid); err != nil || group != g.child.Pid || group == unix.Getpgrp() {
			t.Fatal("expected a dedicated guardian group", err)
		}
	}
	path := filepath.Join(root, flightName)
	record, err := os.ReadFile(path)
	_, stage, valid := parseFlight(record)
	if err != nil || !valid || stage != filepath.Base(dir) {
		t.Fatal("expected a durable flight before guardian loss", err)
	}
	fd, err := unix.Kqueue()
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if guardLossWatch(t, fd, root, "vm-", time.Now().Add(time.Second)) != uint64(vm) ||
		guardLossExit(t, fd, time.Now().Add(25*time.Millisecond)) != 0 || fixtureGuardChild(g) != vm {
		t.Fatal("expected the same live QEMU child")
	}
	killed, ok := monitor.ContinuousTime()
	if !ok || started <= 0 || killed < started {
		t.Fatal("invalid guardian interval")
	}
	deadline := time.Now().Add(4 * time.Second)
	if err := g.child.Kill(); err != nil {
		t.Fatal(err)
	}
	// Only the controller owns the guardian wait. This independent exit
	// watch is test evidence and grants no right to clear the quarantine.
	select {
	case <-g.done:
	case <-time.After(time.Until(deadline)):
		t.Fatal("controller did not reap the guardian")
	}
	if guardLossExit(t, fd, deadline) != uint64(vm) {
		t.Fatal("QEMU survived guardian loss")
	}
	ended, ok := monitor.ContinuousTime()
	if !ok || ended < killed || ended-killed >= 4*time.Second || ended-started >= 12*time.Second {
		t.Fatal("exit observed outside the controller enforcement window")
	}
	t.Logf("QEMU exit observed %v after signalling the guardian, %v from VM start request", ended-killed, ended-started)
	g.abort()
	checkGuardFailure(t, g, dir)
	if !g.uncertain {
		t.Fatal("controller trusted an unconfirmed flight")
	}
	refuseBootSlot(t, root)
	if saved, err := os.ReadFile(path); err != nil || !bytes.Equal(saved, record) {
		t.Fatal("controller lost the flight marker", err)
	}
}

func TestMacBuilderControllerLoss(t *testing.T) {
	if os.Getenv("BUNKER_TEST_HVF_CONTROLLER") == "1" {
		hvfLossController(t)
		return
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	root := testBootRoot(t)
	cmd := exec.Command(exe, "-test.run=^TestMacBuilderControllerLoss$")
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "TMPDIR=" + root, "HOME=" + root, "BUNKER_TEST_HVF_CONTROLLER=1"}
	if cache := os.Getenv("GOCACHE"); cache != "" {
		cmd.Env = append(cmd.Env, "GOCACHE="+cache)
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	cmd.Stdout, cmd.Stderr = writer, os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	// Allow a cold compile of the reviewed init. EOF on controller failure
	// returns immediately without waiting for the readiness deadline.
	if writer.Close() != nil || reader.SetReadDeadline(time.Now().Add(120*time.Second)) != nil {
		t.Fatal("controller pipe")
	}
	var ready [9]byte
	if _, err := io.ReadFull(reader, ready[:]); err != nil || ready[0] != 1 {
		t.Fatal("controller did not observe the guest", err)
	}

	started := time.Duration(binary.BigEndian.Uint64(ready[1:]))
	fd, err := unix.Kqueue()
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	deadline := time.Now().Add(time.Second)
	guardian := guardLossWatch(t, fd, root, "guard-", deadline)
	vm := guardLossWatch(t, fd, root, "vm-", deadline)
	if guardian == vm || guardian == uint64(cmd.Process.Pid) || vm == uint64(cmd.Process.Pid) ||
		guardLossExit(t, fd, time.Now().Add(25*time.Millisecond)) != 0 {
		t.Fatal("expected a live guardian and QEMU")
	}
	killed, ok := monitor.ContinuousTime()
	if !ok || started <= 0 || killed < started {
		t.Fatal("invalid controller interval")
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err == nil || cmd.ProcessState == nil ||
		cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatal("controller was not killed", err)
	}
	// Both exits must precede the guest's own twelve-second shutdown.
	deadline = time.Now().Add(4 * time.Second)
	first, second := guardLossExit(t, fd, deadline), guardLossExit(t, fd, deadline)
	if !((first == guardian && second == vm) || (first == vm && second == guardian)) {
		t.Fatal("missing guardian or QEMU exit")
	}
	// Slow scheduling or a suspended Mac must not let the probe's own
	// shutdown masquerade as guardian enforcement.
	ended, ok := monitor.ContinuousTime()
	if !ok || ended < killed || ended-killed >= 4*time.Second || ended-started >= 12*time.Second {
		t.Fatal("exit observed outside the guardian enforcement window")
	}
	t.Logf("Both exits observed %v after signalling the controller, %v from VM start request", ended-killed, ended-started)
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "bunker-hvf-") || entry.Name() == flightName {
			t.Fatal("staged files survived guardian exit")
		}
	}
}
