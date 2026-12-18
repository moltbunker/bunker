//go:build darwin && cgo

package build

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const bootSpawnAvailable = true

func TestSpawnBootGuardChild(t *testing.T) {
	if os.Getenv("BUNKER_BOOT_TEST_MODE") != "guard-input" {
		return
	}
	var b [1]byte
	if _, err := io.ReadFull(os.Stdin, b[:]); err != nil || b[0] != 7 {
		os.Exit(92)
	}
	if _, err := os.Stdout.Write([]byte{8}); err != nil {
		os.Exit(93)
	}
	if n, err := os.Stdin.Read(b[:]); n != 0 || err != io.EOF {
		os.Exit(94)
	}
	os.Exit(0)
}

func TestSpawnBootGuardPipes(t *testing.T) {
	cmd, _ := bootCommand(t, "guard-input")
	cmd.Args[1] = "-test.run=^TestSpawnBootGuardChild$"
	input, controller, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	defer controller.Close()
	response, output, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer response.Close()
	defer output.Close()
	// Deliberately duplicate the controller writer without CLOEXEC. A leak
	// would prevent stdin EOF when the last controller reference closes.
	spare, err := unix.FcntlInt(controller.Fd(), unix.F_DUPFD, 256)
	if err != nil {
		t.Fatal(err)
	}
	child, err := spawnBootGuard(cmd, input, output)
	closeErr := unix.Close(spare)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if child != nil {
			_ = child.Kill()
			_, _ = child.Wait()
		}
	}()
	if closeErr != nil || input.Close() != nil || output.Close() != nil {
		t.Fatal("pipe cleanup")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if err := response.SetReadDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if _, err := controller.Write([]byte{7}); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if _, err := io.ReadFull(response, b[:]); err != nil || b[0] != 8 {
		t.Fatal("guard handshake", err)
	}
	if group, err := unix.Getpgid(child.Pid); err != nil || group != child.Pid || group == unix.Getpgrp() {
		t.Fatal("guardian shared the controller process group", err)
	}
	if sid, err := unix.Getsid(child.Pid); err != nil || sid != child.Pid {
		t.Fatal("guardian did not have a private session", err)
	}
	if err := controller.Close(); err != nil {
		t.Fatal(err)
	}
	if err := bootExit(ctx, child.Pid); err != nil {
		t.Fatal("controller EOF never reached guard", err)
	}
	state, err := child.Wait()
	child = nil
	if err != nil || !state.Success() {
		t.Fatal("guard did not see EOF", err)
	}
	if n, err := response.Read(b[:]); n != 0 || err != io.EOF {
		t.Fatal("unexpected response data or leaked writer", err)
	}
}

func TestSpawnBootGuardRejectsInvalidInput(t *testing.T) {
	cmd, _ := bootCommand(t, "empty")
	input, controller, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	defer controller.Close()
	response, output, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer response.Close()
	defer output.Close()
	file, err := os.CreateTemp(t.TempDir(), "ordinary-")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	check := func(cmd *exec.Cmd, in, out *os.File) {
		t.Helper()
		child, err := spawnBootGuard(cmd, in, out)
		if child != nil {
			_ = child.Kill()
			_, _ = child.Wait()
			t.Fatal("launched with invalid descriptors")
		}
		if err != ErrEnvironment {
			t.Fatal("invalid launch error", err)
		}
	}
	check(nil, input, output)
	check(cmd, nil, output)
	check(cmd, input, nil)
	check(cmd, os.Stdin, output)
	check(cmd, input, os.Stdout)
	check(cmd, controller, output)
	check(cmd, input, response)
	check(cmd, input, input)
	check(cmd, input, controller)
	check(cmd, file, output)
	check(cmd, input, file)
	cmd.Stdin = input
	check(cmd, input, output)
	cmd.Stdin = nil
	cmd.ExtraFiles = []*os.File{file}
	check(cmd, input, output)
	cmd.ExtraFiles = nil
	input.Close()
	check(cmd, input, output)
}

// Keep a real non-CLOEXEC writer in the controller through spawn. EOF
// while the child is still alive proves it received no copy of that FD.
func TestRunBootAmbientDescriptor(t *testing.T) {
	cmd, console := bootCommand(t, "cancel")
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	spare, err := unix.FcntlInt(w.Fd(), unix.F_DUPFD, 256)
	w.Close()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if spare >= 0 {
			unix.Close(spare)
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	done := make(chan struct{})
	var result error
	go func() {
		defer close(done)
		_, result = runBoot(ctx, cmd, console, 8)
	}()
	defer func() {
		cancel()
		<-done
	}()
	for {
		if _, err := os.Stat(filepath.Join(cmd.Dir, "ready")); err == nil {
			break
		}
		select {
		case <-done:
			t.Fatal("child did not reach ready state", result)
		case <-time.After(5 * time.Millisecond):
		}
	}
	flags, err := unix.FcntlInt(uintptr(spare), unix.F_GETFD, 0)
	if err != nil || flags&unix.FD_CLOEXEC != 0 {
		t.Fatal("spawn changed the controller descriptor", err)
	}
	if err := unix.Close(spare); err != nil {
		t.Fatal(err)
	}
	spare = -1
	if err := r.SetReadDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := r.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Fatal("child retained an ambient controller descriptor", err)
	}
	cancel()
	<-done
	if result != context.Canceled || cmd.ProcessState == nil || cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatal("expected a live child until cancellation", result)
	}
}

func TestBootOutputJoinBounded(t *testing.T) {
	for _, mode := range []string{"cancel", "timeout"} {
		t.Run(mode, func(t *testing.T) {
			reader, writer, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer reader.Close()
			defer writer.Close()
			copied := make(chan error, 1)
			go func() {
				_, err := io.Copy(io.Discard, reader)
				copied <- err
			}()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if mode == "cancel" {
				cancel()
			}
			start := time.Now()
			if err := joinBootOutput(ctx, reader, copied); !errors.Is(err, ErrEnvironment) {
				t.Fatal("accepted a pipe without EOF", err)
			}
			if elapsed := time.Since(start); elapsed > 2*time.Second || mode == "cancel" && elapsed >= time.Second {
				t.Fatal("late exit with retained writer", elapsed)
			}
		})
	}
}
