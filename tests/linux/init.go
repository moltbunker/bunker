//go:build linux && bunker_vm_smoke

// A one-shot PID 1 for the synthetic QEMU initramfs. Never install on a host.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"syscall"
	"time"
)

const profile = "/tmp/disposable"
const identity = profile + "/peer-identity"
const uid = 1000

func main() {
	// Refuse to perform init operations unless invoked as PID 1 by the harness.
	if os.Getpid() != 1 || os.Geteuid() != 0 || len(os.Args) != 2 || os.Args[1] != "bunker-vm-smoke" {
		os.Exit(1)
	}
	marker, err := os.ReadFile("/bunker-test-only")
	if err != nil || string(marker) != "bunker-vm-smoke-v1" {
		os.Exit(1)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	step := exercise(ctx)
	cancel()
	if step != "" {
		fmt.Printf("BUNKER_VM_FAIL %s %s\n", runtime.GOARCH, step)
	} else {
		fmt.Printf("BUNKER_VM_PASS %s\n", runtime.GOARCH)
	}
	// QEMU -no-reboot exits at the first reset, discarding the entire guest.
	_ = syscall.Reboot(syscall.LINUX_REBOOT_CMD_RESTART)
	select {}
}

func exercise(ctx context.Context) string {
	flags := uintptr(syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC)
	if syscall.Mount("proc", "/proc", "proc", flags, "") != nil ||
		syscall.Mount("tmpfs", "/tmp", "tmpfs", flags, "mode=1777,size=64m") != nil {
		return "mount"
	}
	syscall.Umask(0o022)
	fmt.Printf("BUNKER_VM_START %s\n", runtime.GOARCH)
	if mismatch := verifyImage(); mismatch != "" {
		return "image-" + mismatch
	}
	first, ok := start(ctx, 1, false)
	if !ok {
		return "first-boot"
	}
	if !mode(profile, 0o700, true) || !mode(identity, 0o700, true) {
		return "directory-mode"
	}
	for _, suffix := range []string{"node.sqlite", "node.sqlite-wal", "node.sqlite-shm", "node.enrolled", "peer-identity/public", "peer-identity/seed", "control-cli.key", "control-desktop.key"} {
		if !mode(profile+"/"+suffix, 0o600, false) {
			return "mode-" + suffix
		}
	}
	pub, err := os.ReadFile(identity + "/public")
	if err != nil || len(pub) != 32 {
		return "public-identity"
	}
	if !refused(ctx, "profile_locked") {
		return "duplicate-writer"
	}
	if !stop(first, syscall.SIGKILL) {
		return "crash"
	}
	second, ok := start(ctx, 2, true)
	if !ok {
		return "wal-recovery"
	}
	if !stop(second, syscall.SIGTERM) {
		return "shutdown"
	}
	third, ok := start(ctx, 3, false)
	if !ok {
		return "clean-restart"
	}
	if step := control(ctx, third); step != "" {
		return step
	}
	fourth, ok := start(ctx, 4, false)
	if !ok {
		return "cli-clean-restart"
	}
	fmt.Println("BUNKER_VM_CLI_OK")
	if !stop(fourth, syscall.SIGINT) {
		return "interrupt"
	}
	current, err := os.ReadFile(identity + "/public")
	if err != nil || !bytes.Equal(pub, current) {
		return "peer-rotation"
	}
	if os.Rename(identity, profile+"/missing-peer") != nil || !refused(ctx, "identity_unavailable") {
		return "missing-peer"
	}
	fmt.Println("BUNKER_VM_LIFECYCLE_OK")
	for _, name := range []string{"profile", "storage", "peer", "workload", "identity", "bunkerd"} {
		cmd := child(ctx, "/"+name+".test", "-test.timeout=35s", "-test.count=1", "-test.v")
		var details testSummary
		cmd.Stdout, cmd.Stderr = &details, &details
		if cmd.Run() != nil {
			if cmd.ProcessState == nil {
				return name + "-start"
			}
			return name + "-suite-" + cmd.ProcessState.String() + details.failedTest()
		}
		fmt.Println("BUNKER_VM_TEST_OK", name)
	}
	return ""
}

// Detect guest archive corruption before using any embedded executable.
func verifyImage() string {
	var expected map[string]string
	data, err := os.ReadFile("/bunker-test-digests")
	if err != nil || json.Unmarshal(data, &expected) != nil {
		return "manifest"
	}
	for _, name := range []string{"init", "bunker", "bunkerd", "profile.test", "storage.test", "peer.test", "workload.test", "identity.test", "bunkerd.test"} {
		f, err := os.Open("/" + name)
		if err != nil {
			return name
		}
		hash := sha256.New()
		_, err = io.Copy(hash, f)
		if f.Close() != nil || err != nil || hex.EncodeToString(hash.Sum(nil)) != expected[name] {
			return name
		}
	}
	return ""
}

// Report only the bounded Go test name, never a failure's data or raw logs.
type testSummary struct{ output bytes.Buffer }

func (s *testSummary) Write(p []byte) (int, error) {
	s.output.Write(p[:min(len(p), 4096-s.output.Len())])
	return len(p), nil
}

func (s *testSummary) failedTest() string {
	found := regexp.MustCompile(`(?m)^--- FAIL: (Test[A-Za-z0-9_]{1,60})\b`).FindSubmatch(s.output.Bytes())
	if len(found) == 2 {
		return "-" + string(found[1])
	}
	running := regexp.MustCompile(`(?m)^=== RUN\s+(Test[A-Za-z0-9_]{1,60})\b`).FindAllSubmatch(s.output.Bytes(), -1)
	if len(running) > 0 {
		return "-during-" + string(running[len(running)-1][1])
	}
	return "-before-tests"
}

type snapshot struct {
	Major                                    uint32
	Profile, Generation, Cursor, State       string
	ActiveJobs, ConnectedPeers, Capabilities uint32
}

// Invoke the compiled client as the same unprivileged user as the daemon.
// Consume one bounded JSON reply without exposing guest output on the console.
func cli(ctx context.Context, dst any, args ...string) bool {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := child(ctx, "/bunker", append(args, "--profile", profile)...)
	out, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return false
	}
	line, readErr := io.ReadAll(io.LimitReader(out, 4097))
	if err := cmd.Wait(); err != nil || readErr != nil || len(line) > 4096 {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	return dec.Decode(dst) == nil && dec.Decode(new(any)) == io.EOF
}

func control(ctx context.Context, daemon *exec.Cmd) string {
	socket := profile + "/control.sock"
	info, err := os.Lstat(socket)
	if err != nil || info.Mode() != os.ModeSocket|0o600 {
		return "socket-mode"
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uid || st.Gid != uid || st.Nlink != 1 {
		return "socket-owner"
	}
	id := sha256.Sum256([]byte(profile))
	var ready, watched, draining snapshot
	if !cli(ctx, &ready, "status") || ready.Major != 1 || ready.Profile != hex.EncodeToString(id[:]) ||
		ready.Generation != "3" || ready.State != "STATE_READY" || ready.Cursor == "" ||
		ready.ActiveJobs != 0 || ready.ConnectedPeers != 0 || ready.Capabilities != 511 {
		return "cli-status"
	}
	// A stale generation must trigger a full snapshot even at the same cursor.
	if !cli(ctx, &watched, "watch", "--once", "--generation", "1", "--after-cursor", ready.Cursor) || watched != ready {
		return "cli-watch"
	}
	var drain, stopped struct {
		ID string `json:"request_id"`
	}
	if !cli(ctx, &drain, "drain") || drain.ID == "" {
		return "cli-drain"
	}
	if !cli(ctx, &draining, "status") || draining.Profile != ready.Profile || draining.Major != ready.Major ||
		draining.Generation != ready.Generation || draining.State != "STATE_DRAINING" {
		return "cli-draining"
	}
	before, err1 := strconv.ParseUint(ready.Cursor, 10, 64)
	after, err2 := strconv.ParseUint(draining.Cursor, 10, 64)
	if err1 != nil || err2 != nil || after <= before {
		return "cli-cursor"
	}
	if !cli(ctx, &stopped, "stop") || stopped.ID == "" || stopped.ID == drain.ID || daemon.Wait() != nil {
		return "cli-stop"
	}
	if _, err := os.Lstat(socket); !os.IsNotExist(err) {
		return "socket-cleanup"
	}
	return ""
}

func mode(name string, want os.FileMode, dir bool) bool {
	info, err := os.Lstat(name)
	if err != nil || info.IsDir() != dir || info.Mode().Perm() != want {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uid && st.Gid == uid && (dir || (info.Mode().IsRegular() && st.Nlink == 1))
}

func child(ctx context.Context, path string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"TMPDIR=/tmp", "GOMAXPROCS=2"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
	cmd.WaitDelay = time.Second
	return cmd
}

func daemon(ctx context.Context) *exec.Cmd {
	return child(ctx, "/bunkerd", "run", "--profile", profile)
}

func start(ctx context.Context, generation int, recovered bool) (*exec.Cmd, bool) {
	cmd := daemon(ctx)
	stdout, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return nil, false
	}
	line, err := bufio.NewReaderSize(stdout, 2048).ReadSlice('\n')
	var event struct {
		Msg, Generation string
		Recovered       *bool
	}
	ok := err == nil && json.Unmarshal(line, &event) == nil && event.Msg == "ready" &&
		event.Generation == strconv.Itoa(generation) && event.Recovered != nil && *event.Recovered == recovered
	return cmd, ok
}

func stop(cmd *exec.Cmd, sig syscall.Signal) bool {
	if cmd.Process.Signal(sig) != nil {
		return false
	}
	err := cmd.Wait()
	if sig == syscall.SIGKILL {
		return err != nil && cmd.ProcessState != nil && cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() == sig
	}
	return err == nil
}

func refused(ctx context.Context, reason string) bool {
	cmd := daemon(ctx)
	stderr, err := cmd.StderrPipe()
	if err != nil || cmd.Start() != nil {
		return false
	}
	line, readErr := bufio.NewReaderSize(stderr, 2048).ReadSlice('\n')
	err = cmd.Wait()
	var event struct{ Msg, Reason string }
	return readErr == nil && err != nil && cmd.ProcessState != nil && cmd.ProcessState.ExitCode() == 1 &&
		json.Unmarshal(line, &event) == nil && event.Msg == "failed" && event.Reason == reason
}
