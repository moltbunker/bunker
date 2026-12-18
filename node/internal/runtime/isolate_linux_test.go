package runtime

import (
	"bufio"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestMain(m *testing.M) {
	MaybeEnterLauncher()
	if guest("supervisor") || (os.Getenv("BUNKER_VM_ISOLATION") == "supervisor" && nativeProbe() != "") {
		os.Exit(supervisorFixture())
	}
	os.Exit(m.Run())
}

func guest(mode string) bool {
	if os.Getenv("BUNKER_VM_ISOLATION") != mode || os.Geteuid() != 1000 || os.Getegid() != 1000 {
		return false
	}
	marker, err := os.ReadFile("/bunker-test-only")
	return err == nil && string(marker) == "bunker-vm-smoke-v1"
}

// nativeProbe names the same static probe on a real Linux host, where the
// tests run inside a delegated service of an ordinary account.
func nativeProbe() string {
	if os.Getenv("BUNKER_NATIVE_LINUX") != "1" {
		return ""
	}
	return os.Getenv("BUNKER_TEST_PROBE")
}

func probe(ctx context.Context, scratch string) (*prepared, error) {
	path := "/probe"
	if native := nativeProbe(); native != "" {
		path = native
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return (workerImage{binary: path, pin: sha256.Sum256(data), scratch: scratch}).prepare(ctx)
}

func fixture(t *testing.T, mode string) (*exec.Cmd, context.CancelFunc) {
	t.Helper()
	if !guest(mode) && (mode != "enabled" || nativeProbe() == "") {
		t.Skip("requires disposable Linux isolation VM, or a real host with the probe")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	t.Cleanup(cancel)
	dir := scratch(t)
	p, err := probe(ctx, dir)
	if err != nil {
		t.Fatalf("fixture prepare %v", err)
	}
	t.Cleanup(func() {
		if err := p.cleanup(); err != nil {
			t.Errorf("fixture cleanup %v", err)
		}
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
			t.Error("fixture residue")
		}
	})
	if !validLauncherFiles(p.cmd, false) || p.cmd.Env == nil || len(p.cmd.Env) != 0 {
		t.Fatal("fixture command")
	}
	p.cmd.WaitDelay = time.Second
	return p.cmd, cancel
}

func started(t *testing.T, cmd *exec.Cmd) *bufio.Reader {
	t.Helper()
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal("fixture stdout")
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("fixture start %v", err)
	}
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})
	reader := bufio.NewReaderSize(out, 128)
	if line, err := reader.ReadSlice('\n'); err != nil || string(line) != "ready\n" {
		_ = cmd.Wait()
		t.Fatalf("fixture worker-%d", cmd.ProcessState.ExitCode())
	}
	return reader
}

func TestLinuxBoundary(t *testing.T) {
	t.Setenv("BUNKER_ONLY_FOR_PARENT", "synthetic")
	cmd, _ := fixture(t, "enabled")
	profile := scratch(t)
	fields := []string{
		filepath.Join(profile, "control.canary"), filepath.Join(profile, "authority.canary"),
		filepath.Join(profile, "write.canary"), filepath.Join(profile, "control.sock"),
		filepath.Join(profile, "authority.sock"), "@bunker-disposable-control",
	}
	for _, path := range fields[:2] {
		if err := os.WriteFile(path, []byte("public-canary"), 0o600); err != nil {
			t.Fatal("fixture canary")
		}
		if _, err := os.ReadFile(path); err != nil {
			t.Fatal("fixture owner-canary")
		}
	}
	for _, socket := range fields[3:] {
		listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
		if err != nil {
			t.Fatal("fixture listener")
		}
		defer listener.Close()
		conn, err := net.DialTimeout("unix", socket, time.Second)
		if err != nil {
			t.Fatal("fixture owner-dial")
		}
		conn.Close()
	}
	// Deliberately leave a synthetic, non-CLOEXEC parent descriptor open.
	fd, err := unix.Open(fields[0], unix.O_RDONLY, 0)
	if err != nil || fd < 4 || fd >= 1024 {
		t.Fatal("fixture parent-fd")
	}
	defer unix.Close(fd)
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal("fixture stdin")
	}
	out := started(t, cmd)
	base := fmt.Sprintf("/proc/%d", cmd.Process.Pid)
	for _, ns := range []string{"user", "mnt", "pid", "ipc", "net", "uts"} {
		outer, e1 := os.Readlink("/proc/self/ns/" + ns)
		inner, e2 := os.Readlink(base + "/ns/" + ns)
		if e1 != nil || e2 != nil || outer == inner {
			t.Fatalf("fixture ns-%s", ns)
		}
	}
	for kind, id := range map[string]int{"uid": os.Getuid(), "gid": os.Getgid()} {
		mapping, err := os.ReadFile(base + "/" + kind + "_map")
		if err != nil || strings.Join(strings.Fields(string(mapping)), " ") != fmt.Sprintf("1000 %d 1", id) {
			t.Fatalf("fixture map-%s", kind)
		}
	}
	if _, err := fmt.Fprintln(in, "boundary\n"+strings.Join(fields, "\n")); err != nil || in.Close() != nil {
		t.Fatal("fixture boundary-input")
	}
	line, readErr := out.ReadSlice('\n')
	if err := cmd.Wait(); err != nil || readErr != nil || string(line) != "isolated\n" {
		t.Fatalf("fixture probe-%d", cmd.ProcessState.ExitCode())
	}
	if _, err := os.Lstat(fields[2]); !os.IsNotExist(err) {
		t.Fatal("fixture mutation")
	}
}

// A worker that turned hostile cannot find or signal another agent's
// worker, the node or anything else outside its own process namespace.
func TestLinuxOtherWorkers(t *testing.T) {
	neighbour, _ := fixture(t, "enabled")
	neighbour.Stdin = strings.NewReader("wait\n")
	started(t, neighbour)
	hostile, _ := fixture(t, "enabled")
	hostile.Stdin = strings.NewReader(fmt.Sprintf("others\n%d\n%d\n", neighbour.Process.Pid, os.Getpid()))
	out := started(t, hostile)
	line, readErr := out.ReadSlice('\n')
	if err := hostile.Wait(); err != nil || readErr != nil || string(line) != "alone\n" {
		t.Fatalf("fixture others-%d", hostile.ProcessState.ExitCode())
	}
	// The neighbour is still there, and still this test's to stop.
	if err := neighbour.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatal("fixture neighbour", err)
	}
}

func TestLinuxCancel(t *testing.T) {
	cmd, cancel := fixture(t, "enabled")
	cmd.Stdin = strings.NewReader("wait\n")
	started(t, cmd)
	cancel()
	if err := cmd.Wait(); err == nil || cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatal("fixture cancellation")
	}
}

func TestLinuxInvalidParent(t *testing.T) {
	cmd, _ := fixture(t, "enabled")
	original := cmd.ExtraFiles[0]
	f, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal("fixture synthetic-fd")
	}
	defer f.Close()
	defer func() { cmd.ExtraFiles[0] = original }()
	cmd.ExtraFiles[0] = f
	if out, err := cmd.Output(); err == nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 126 || len(out) > 0 {
		t.Fatal("fixture missing-pidfd")
	}
}

func TestLinuxUnexpectedFile(t *testing.T) {
	cmd, _ := fixture(t, "enabled")
	path := filepath.Join(cmd.Dir, "unexpected")
	if err := os.WriteFile(path, []byte("public-canary"), 0o600); err != nil {
		t.Fatal("fixture extra-file")
	}
	defer os.Remove(path)
	if out, err := cmd.Output(); err == nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 126 || len(out) > 0 {
		t.Fatal("fixture extra-accepted")
	}
}

// Exit without signaling the worker. The test subreaper verifies the kernel
// delivers SIGKILL and collects the orphan from this synthetic supervisor.
func supervisorFixture() int {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	p, err := probe(ctx, os.TempDir())
	if err != nil {
		return 1
	}
	p.cmd.Stdin = strings.NewReader("wait\n")
	out, err := p.cmd.StdoutPipe()
	if err != nil || p.cmd.Start() != nil {
		return 2
	}
	if line, err := bufio.NewReaderSize(out, 128).ReadSlice('\n'); err != nil || string(line) != "ready\n" {
		return 3
	}
	fmt.Println(p.cmd.Process.Pid)
	// Bypass deferred cancellation on success. A normal return would kill the
	// child through CommandContext instead of exercising supervisor death.
	os.Exit(0)
	return 0
}

func TestLinuxSupervisorExit(t *testing.T) {
	// On a real host the supervisor is this test program again, with the
	// probe and the opt-in handed on.
	self, env := "/runtime.test", []string{}
	if native := nativeProbe(); native != "" {
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		self, env = exe, []string{"BUNKER_NATIVE_LINUX=1", "BUNKER_TEST_PROBE=" + native}
	} else if !guest("enabled") {
		t.Skip("requires disposable Linux isolation VM, or a real host with the probe")
	}
	if unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != nil {
		t.Fatal("fixture subreaper")
	}
	defer unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 0, 0, 0, 0)
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, self)
	cmd.Env = append(env, "BUNKER_VM_ISOLATION=supervisor", "TMPDIR="+scratch(t))
	out, err := cmd.Output()
	pid, parseErr := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil || parseErr != nil || pid <= 1 {
		t.Fatal("fixture supervisor")
	}
	for ctx.Err() == nil {
		var status unix.WaitStatus
		got, err := unix.Wait4(pid, &status, unix.WNOHANG, nil)
		if err != nil && !errors.Is(err, unix.EINTR) {
			t.Fatal("fixture reap")
		}
		if got == pid {
			if status.Signal() != unix.SIGKILL {
				t.Fatal("fixture parent-signal")
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("fixture orphan")
}

func TestNamespacesUnavailable(t *testing.T) {
	cmd, _ := fixture(t, "disabled")
	out, err := cmd.Output()
	if !errors.Is(err, unix.ENOSPC) || cmd.ProcessState != nil || len(out) != 0 {
		t.Fatalf("fixture fallback %v", err)
	}
}
