//go:build darwin

package build

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"bunker.local/node/internal/build/vmimage"
)

const sampleBootCore = "\x00asm\x01\x00\x00\x00"

// Only the test binary responds to these synthetic modes. No VM, compiler
// or project-supplied executable is launched by this suite.
func TestBootChild(t *testing.T) {
	mode := os.Getenv("BUNKER_BOOT_TEST_MODE")
	if mode == "" {
		return
	}
	challenge := os.Getenv("BUNKER_BOOT_TEST_CHALLENGE")
	var b [1]byte
	if n, err := os.Stdin.Read(b[:]); n != 0 || err != io.EOF || len(challenge) != 64 {
		os.Exit(87)
	}
	fmt.Fprintln(os.Stderr, "synthetic stderr remains private")
	switch mode {
	case "success", "crash", "cancel", "stall", "oversize-core":
		core := []byte(sampleBootCore)
		if mode == "oversize-core" {
			core = append(core, 1)
		}
		// Split writes and CRLF exercise the real console decoder.
		fmt.Fprintf(os.Stdout, "BUNKER_BUILD_CORE %s ", challenge)
		fmt.Fprintf(os.Stdout, "%x %s\r\n", sha256.Sum256(core), base64.StdEncoding.EncodeToString(core))
		if mode == "crash" {
			os.Exit(9)
		}
		if mode == "cancel" || mode == "stall" {
			if err := os.Stdout.Close(); err != nil {
				os.Exit(88)
			}
			if err := os.WriteFile("ready", nil, 0600); err != nil {
				os.Exit(89)
			}
			time.Sleep(12 * time.Second)
		}
	case "refuse", "replay", "refusal-crash":
		if mode == "replay" {
			challenge = strings.Repeat("0", 64)
		}
		fmt.Fprintf(os.Stdout, "BUNKER_BUILD_FAIL %s sdk-missing\n", challenge)
		if mode == "refusal-crash" {
			os.Exit(10)
		}
	case "invalid":
		fmt.Fprintf(os.Stdout, "BUNKER_BUILD_FAIL %s synthetic-private\n", challenge)
	case "flood", "small-flood":
		n := 3 << 20
		if mode == "small-flood" {
			n = 4096
		}
		_, _ = os.Stdout.Write(bytes.Repeat([]byte{1}, n))
		time.Sleep(12 * time.Second)
	case "empty":
	default:
		os.Exit(85)
	}
	os.Exit(0)
}

func bootCommand(t *testing.T, mode string) (*exec.Cmd, *vmimage.Console) {
	t.Helper()
	if !bootSpawnAvailable {
		t.Skip("Darwin child launch requires cgo")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	console := vmimage.NewConsole()
	cmd := exec.Command(self, "-test.run=^TestBootChild$")
	cmd.Dir = t.TempDir()
	cmd.Env = []string{"GORACE=atexit_sleep_ms=0", "BUNKER_BOOT_TEST_MODE=" + mode, "BUNKER_BOOT_TEST_CHALLENGE=" + console.Challenge()}
	return cmd, console
}

func TestRunBootOutput(t *testing.T) {
	for _, tc := range []struct {
		mode string
		want error
	}{
		{"success", nil},
		{"empty", vmimage.ErrOutput},
		{"refuse", vmimage.ErrGuest},
		{"replay", vmimage.ErrOutput},
		{"invalid", vmimage.ErrOutput},
		{"oversize-core", vmimage.ErrOutput},
		{"crash", ErrEnvironment},
		{"refusal-crash", ErrEnvironment},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			cmd, console := bootCommand(t, tc.mode)
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			alias := *console
			result, err := runBoot(ctx, cmd, console, 8)
			if err != tc.want || (err == nil) != (result != nil) {
				t.Fatalf("unexpected result, category %v", err)
			}
			if cmd.ProcessState == nil || cmd.ProcessState.Success() != (tc.want != ErrEnvironment) {
				t.Fatal("child status missing or incorrect")
			}
			refusal := ""
			if tc.want == vmimage.ErrGuest {
				refusal = "sdk-missing"
			}
			if console.Refusal() != refusal {
				t.Fatal("invalid refusal handling")
			}
			if alias.Fresh() {
				t.Fatal("copied console can start another boot")
			}
			if reused, err := alias.Finish(t.Context(), 8); err != vmimage.ErrOutput || reused != nil {
				t.Fatal("stale output retained")
			}
		})
	}
}

func TestRunBootAbortAndReap(t *testing.T) {
	for _, tc := range []struct {
		mode  string
		limit uint32
		want  error
	}{
		{"stall", 8, context.DeadlineExceeded},
		{"cancel", 8, context.Canceled},
		{"flood", 2 << 20, vmimage.ErrOutput},
		{"small-flood", 8, vmimage.ErrOutput},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			cmd, console := bootCommand(t, tc.mode)
			timeout := 5 * time.Second
			if tc.mode == "stall" {
				timeout = 1 * time.Second
			}
			ctx, cancel := context.WithTimeout(t.Context(), timeout)
			defer cancel()
			ready := filepath.Join(cmd.Dir, "ready")
			watch := make(chan struct{})
			if tc.mode == "cancel" {
				go func() {
					defer close(watch)
					tick := time.NewTicker(5 * time.Millisecond)
					defer tick.Stop()
					for {
						select {
						case <-ctx.Done():
							return
						case <-tick.C:
							if _, err := os.Stat(ready); err == nil {
								cancel()
								return
							}
						}
					}
				}()
			}
			started := time.Now()
			core, err := runBoot(ctx, cmd, console, tc.limit)
			if tc.mode == "cancel" {
				cancel()
				<-watch
			}
			if core != nil || !errors.Is(err, tc.want) || console.Refusal() != "" || time.Since(started) > 4*time.Second {
				t.Fatal("aborted run returned data or ignored stop", err)
			}
			if cmd.ProcessState == nil || cmd.ProcessState.Success() {
				t.Fatal("aborted child not reaped")
			}
			if tc.mode == "stall" || tc.mode == "cancel" {
				if _, err := os.Stat(ready); err != nil || cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
					t.Fatal("expected blocked process termination")
				}
			}
			if core, err := console.Finish(t.Context(), tc.limit); core != nil || err != vmimage.ErrOutput {
				t.Fatal("recovered discarded data")
			}
		})
	}
}

func TestRunBootPreconditions(t *testing.T) {
	cmd, console := bootCommand(t, "success")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if core, err := runBoot(ctx, cmd, console, 8); core != nil || err != context.Canceled || cmd.Process != nil {
		t.Fatal("pre-canceled boot", err)
	}
	for _, limit := range []uint32{0, (2 << 20) + 1} {
		if core, err := runBoot(t.Context(), cmd, console, limit); core != nil || err != vmimage.ErrOutput || cmd.Process != nil {
			t.Fatal("invalid limit", err)
		}
	}
	for i, mutate := range []func(*exec.Cmd){
		func(c *exec.Cmd) { c.Stdin = strings.NewReader("untrusted") },
		func(c *exec.Cmd) { c.Stdout = io.Discard },
		func(c *exec.Cmd) { c.Stderr = os.Stderr },
		func(c *exec.Cmd) { c.ExtraFiles = []*os.File{os.Stderr} },
		func(c *exec.Cmd) { c.Env = nil },
		func(c *exec.Cmd) { c.Env = append(c.Env, "BUNKER_BAD=bad\x00env") },
		func(c *exec.Cmd) { c.Dir = "." },
		func(c *exec.Cmd) { c.Dir += "\x00directory" },
		func(c *exec.Cmd) { c.Args = nil },
		func(c *exec.Cmd) { c.Args[0] = "/different" },
		func(c *exec.Cmd) { c.Args = append(c.Args, "bad\x00argument") },
		func(c *exec.Cmd) { c.Path = "relative-name" },
		func(c *exec.Cmd) { c.Path = filepath.Join(c.Dir, "missing") },
		func(c *exec.Cmd) { c.Cancel = func() error { return nil } },
		func(c *exec.Cmd) { c.SysProcAttr = &syscall.SysProcAttr{Setsid: true} },
	} {
		cmd, console := bootCommand(t, "success")
		mutate(cmd)
		if core, err := runBoot(t.Context(), cmd, console, 8); core != nil || err != ErrEnvironment || cmd.Process != nil {
			t.Fatal("unsafe or missing command", i, err)
		}
	}
}

func TestRunBootConsoleReuse(t *testing.T) {
	empty, console := bootCommand(t, "empty")
	// A complete record left by another writer cannot stand in for the
	// current boot when its serial channel returns immediately at EOF.
	_, err := fmt.Fprintf(console, "BUNKER_BUILD_FAIL %s sdk-missing\n", console.Challenge())
	if err != nil {
		t.Fatal(err)
	}
	if core, err := runBoot(t.Context(), empty, console, 8); core != nil || err != vmimage.ErrOutput || console.Refusal() != "" || empty.Process != nil {
		t.Fatal("accepted preloaded output", err)
	}
	fresh, consumed := bootCommand(t, "success")
	if _, err := consumed.Finish(t.Context(), 8); err != vmimage.ErrOutput {
		t.Fatal("empty console", err)
	}
	partial := vmimage.NewConsole()
	if _, err := partial.Write([]byte("BUNKER_")); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []*vmimage.Console{partial, console, consumed, new(vmimage.Console)} {
		if core, err := runBoot(t.Context(), fresh, invalid, 8); core != nil || err != vmimage.ErrOutput || fresh.Process != nil {
			t.Fatal("started child on a stale challenge", err)
		}
	}
}

func bootExit(ctx context.Context, pid int) error {
	return bootExitWhile(ctx, pid, nil)
}

func superviseBoot(ctx context.Context, cmd *exec.Cmd, out *bootOutput) error {
	reader, writer, err := os.Pipe()
	if err != nil {
		return ErrEnvironment
	}
	defer reader.Close()
	// Require a pollable pipe so cancellation can always interrupt a read.
	if reader.SetReadDeadline(time.Time{}) != nil || ctx.Err() != nil {
		_ = writer.Close()
		return ErrEnvironment
	}
	child, err := spawnBoot(cmd, writer)
	closeErr := writer.Close()
	if err != nil {
		return ErrEnvironment
	}
	cmd.Process = child
	copied := make(chan error, 1)
	go func() {
		_, err := io.Copy(out, reader)
		if err != nil {
			out.stop()
		}
		copied <- err
	}()
	exitErr := closeErr
	if exitErr == nil {
		exitErr = bootExit(ctx, child.Pid)
	}
	if exitErr != nil {
		_ = child.Kill()
	}
	cmd.ProcessState, err = child.Wait()
	copyErr := joinBootOutput(ctx, reader, copied)
	if exitErr != nil || err != nil || !cmd.ProcessState.Success() || copyErr != nil {
		return ErrEnvironment
	}
	return nil
}

// Exercise the console decoder and descriptor boundary with a synthetic
// command. Only the guardian can start a measured VM.
func runBoot(parent context.Context, cmd *exec.Cmd, console *vmimage.Console, outputLimit uint32) (*vmimage.Result, error) {
	if err := parent.Err(); err != nil {
		return nil, err
	}
	if cmd == nil || console == nil || !filepath.IsAbs(cmd.Path) || !filepath.IsAbs(cmd.Dir) || cmd.Env == nil ||
		cmd.Process != nil || cmd.ProcessState != nil || cmd.Cancel != nil || cmd.SysProcAttr != nil ||
		len(cmd.ExtraFiles) != 0 || cmd.Stdin != nil || cmd.Stdout != nil || cmd.Stderr != nil {
		return nil, ErrEnvironment
	}
	return collectBoot(parent, console, outputLimit, func(ctx context.Context, out *bootOutput) error {
		return superviseBoot(ctx, cmd, out)
	})
}
