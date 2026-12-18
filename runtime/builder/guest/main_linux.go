//go:build linux && arm64

package main

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const settings = "/cargo/config.toml"

const config = `[source.crates-io]
replace-with = "local"

[source.local]
directory = "/vendor"

[net]
offline = true
`

func main() {
	revision, err := bootRevision(os.Args)
	if os.Getpid() != 1 || os.Geteuid() != 0 || err != nil {
		os.Exit(1)
	}
	runtime.LockOSThread()
	syscall.Umask(0022)
	ctx, cancel := context.WithTimeout(context.Background(), 570*time.Second)
	data, reason := build(ctx, revision)
	cancel()
	line := "BUNKER_BUILD_FAIL " + os.Args[2] + " " + reason
	if reason == "" {
		line = "BUNKER_BUILD_CORE " + os.Args[2] + " " + digest(data) + " " + base64.StdEncoding.EncodeToString(data)
	}
	if console, err := os.OpenFile("/dev/console", os.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_NOCTTY, 0); err == nil {
		_, _ = io.WriteString(console, line+"\n")
		_ = console.Close()
	}
	_ = syscall.Reboot(syscall.LINUX_REBOOT_CMD_RESTART)
	for {
		time.Sleep(time.Hour)
	}
}

func build(ctx context.Context, revision [32]byte) ([]byte, string) {
	const secure = syscall.MS_NOSUID | syscall.MS_NODEV
	if os.Chmod("/dev/console", 0600) != nil ||
		syscall.Mount("proc", "/proc", "proc", secure|syscall.MS_NOEXEC|syscall.MS_RDONLY, "hidepid=2") != nil {
		return nil, "setup"
	}
	lock, err := checkSource("/source", revision)
	if err != nil {
		return nil, "source"
	}
	if err := vendor(ctx, "/vendor", "/crates", lock); err != nil {
		return nil, "vendor"
	}
	// Cargo takes the folder two levels above a settings file as its root
	// and stops with a panic when there is none, so the file can't sit in /.
	if os.Mkdir("/cargo", 0755) != nil || writeNew(settings, []byte(config)) != nil {
		return nil, "config"
	}
	// The VM bounds total memory, CPUs and lifetime. Keep per-process
	// limits as well. The Linux arm64 ABI assigns RLIMIT_NPROC number 6.
	const processes = 6
	for kind, limit := range map[int]uint64{
		syscall.RLIMIT_CORE: 0, syscall.RLIMIT_FSIZE: 128 << 20,
		syscall.RLIMIT_CPU: 560, syscall.RLIMIT_NOFILE: 512, processes: 128,
	} {
		if syscall.Setrlimit(kind, &syscall.Rlimit{Cur: limit, Max: limit}) != nil {
			return nil, "limits"
		}
	}
	// All children inherit no_new_privs from this locked thread.
	if _, _, errno := syscall.RawSyscall6(syscall.SYS_PRCTL, syscall.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0); errno != 0 {
		return nil, "privileges"
	}
	var data []byte
	// Run the trusted SDK contract first. Keep its artifacts separate
	// from author-controlled tests and discard both trees before building.
	for _, step := range []struct {
		name string
		args []string
	}{
		{"sdk", []string{"test", "--frozen", "-p", "bunker-agent", "--lib", "--tests"}},
		{"paper", []string{"test", "--frozen", "-p", "paper-index", "--lib", "--tests"}},
		{"core", []string{"build", "--frozen", "--target", "wasm32-unknown-unknown", "--profile", "guest", "-p", "paper-index"}},
	} {
		if syscall.Mount("tmpfs", "/tmp", "tmpfs", secure, "size=1536m,nr_inodes=65536,mode=0755") != nil {
			return nil, "scratch"
		}
		reason := phase(ctx, step.args)
		if reason == "" && step.name == "core" {
			data, err = readCore("/tmp/work", builderUID)
			if err != nil {
				reason = "output"
			}
		}
		if syscall.Unmount("/tmp", 0) != nil {
			return nil, "cleanup"
		}
		if reason != "" {
			return nil, step.name + "-" + reason
		}
	}
	if ctx.Err() != nil {
		return nil, "timeout"
	}
	return data, ""
}

func phase(ctx context.Context, args []string) string {
	if os.Mkdir("/tmp/work", 0700) != nil || os.Chown("/tmp/work", builderUID, builderUID) != nil {
		return "workdir"
	}
	cmd := exec.CommandContext(ctx, "/opt/rust/bin/cargo", append([]string{"--config", settings}, args...)...)
	cmd.Dir = "/source"
	cmd.Env = []string{
		"PATH=/opt/rust/bin:/usr/bin:/bin", "LD_LIBRARY_PATH=/opt/rust/lib", "LC_ALL=C",
		"HOME=/tmp/work", "TMPDIR=/tmp/work", "CARGO_HOME=/tmp/work/.cargo",
		"CARGO_TARGET_DIR=/tmp/work/target", "CARGO_NET_OFFLINE=true",
		"CARGO_BUILD_JOBS=1", "CARGO_TERM_COLOR=never", "RUST_TEST_THREADS=1",
	}
	// One compiler at a time. The tools stay in memory, which leaves about
	// 750 MiB of the 1,536 MiB guest, and the kernel killed rustc when two
	// crates compiled together.
	// Cargo is PID 1 of a fresh PID namespace. Exiting or killing Cargo
	// tears down even detached descendants before PID 1 inspects output.
	// Each phase has a separate network namespace with no interfaces up.
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: builderUID, Gid: builderUID},
		Cloneflags: syscall.CLONE_NEWPID | syscall.CLONE_NEWNET | syscall.CLONE_NEWIPC | syscall.CLONE_NEWNS,
		Setsid:     true,
	}
	// Nil stdin and stdout use /dev/null. No console or private FDs are
	// inherited. Never pass child output to the host's line parser.
	var diagnostics diagnostic
	cmd.Stderr = &diagnostics
	cmd.WaitDelay = time.Second
	err := cmd.Run()
	if ctx.Err() != nil {
		return "timeout"
	}
	if err == nil {
		return ""
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		// ENOENT can also mean a missing interpreter, loader or child
		// working directory. Only name the tool when it is itself absent.
		var pathErr *os.PathError
		if errors.As(err, &pathErr) && pathErr.Op == "fork/exec" &&
			pathErr.Path == cmd.Path && errors.Is(pathErr, syscall.ENOENT) {
			if _, statErr := os.Lstat(cmd.Path); errors.Is(statErr, syscall.ENOENT) {
				return "missing"
			}
		}
		return "start"
	}
	return diagnostics.reason(exit.ExitCode())
}

type diagnostic []byte

func (d *diagnostic) Write(p []byte) (int, error) {
	*d = append(*d, p[:min(len(p), (16<<10)-len(*d))]...)
	return len(p), nil
}

func (d diagnostic) reason(code int) string {
	for _, category := range []struct{ match, reason string }{
		{"error while loading shared libraries", "library"},
		{"No space left on device", "space"},
		{"Permission denied", "permissions"},
		{"no matching package", "dependencies"},
		{"failed to load source", "registry"},
		{"can't find crate for", "sysroot"},
		{"linking with", "link"},
		{"linker", "linker"},
	} {
		if strings.Contains(string(d), category.match) {
			return category.reason
		}
	}
	if code < 0 {
		return "signal"
	}
	return "exit-" + strconv.Itoa(code)
}
