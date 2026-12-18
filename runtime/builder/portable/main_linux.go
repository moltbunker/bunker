//go:build linux && arm64

// The disposable Mac builder's PID 1. Only the fixed compiler and linker
// run here. The Mac validates and executes the result in separate workers.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"syscall"
	"time"
	"unicode/utf8"
)

// Set by the trusted image packager. Each image accepts one source name.
var language = "c"

// Linked only into the TinyGo image.
var goCompiler func(context.Context) ([]byte, string)

func digest(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

func validPin(text string) bool {
	var pin [32]byte
	if len(text) != hex.EncodedLen(len(pin)) {
		return false
	}
	_, err := hex.Decode(pin[:], []byte(text))
	return err == nil && pin != [32]byte{} && hex.EncodeToString(pin[:]) == text
}

func main() {
	if os.Getpid() != 1 || os.Geteuid() != 0 || len(os.Args) != 4 ||
		os.Args[1] != "bunker-build-v2" || !validPin(os.Args[2]) || !validPin(os.Args[3]) {
		os.Exit(1)
	}
	runtime.LockOSThread()
	syscall.Umask(0022)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	data, reason := build(ctx, os.Args[3])
	cancel()
	line := "BUNKER_BUILD_FAIL " + os.Args[2] + " " + reason
	if reason == "" {
		line = "BUNKER_BUILD_CORE " + os.Args[2] + " " + digest(data) + " " + base64.StdEncoding.EncodeToString(data)
	}
	if console, err := os.OpenFile("/dev/console", os.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_NOCTTY, 0); err == nil {
		// TCSBRK with a nonzero argument is Linux tcdrain. A successful
		// write alone can leave a partial record queued at VM shutdown.
		if _, err := io.WriteString(console, line+"\n"); err == nil {
			const tcsbrk = 0x5409
			for {
				_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, console.Fd(), tcsbrk, 1)
				if errno != syscall.EINTR {
					break
				}
			}
		}
		_ = console.Close()
	}
	_ = syscall.Reboot(syscall.LINUX_REBOOT_CMD_RESTART)
	for {
		time.Sleep(time.Hour)
	}
}

// Read only after the compiler and its entire PID namespace have exited.
// The parent directory of each work directory is writable only by PID 1.
func read(path string, uid, limit int) []byte {
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Size() < 1 || before.Size() > int64(limit) ||
		before.Mode()&(os.ModeSetuid|os.ModeSetgid|0022) != 0 {
		return nil
	}
	st := before.Sys().(*syscall.Stat_t)
	if int(st.Uid) != uid || st.Nlink != 1 {
		return nil
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !os.SameFile(info, before) {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil || int64(len(data)) != before.Size() {
		return nil
	}
	return data
}

func build(ctx context.Context, revision string) (out []byte, reason string) {
	const secure = syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC
	if os.Chmod("/dev/console", 0600) != nil ||
		syscall.Mount("proc", "/proc", "proc", secure|syscall.MS_RDONLY, "hidepid=2") != nil {
		return nil, "setup"
	}
	path := map[string]string{"c": "/agent.c", "rust": "/agent.rs", "typescript": "/agent.ts",
		"javascript": "/agent.js", "python": "/agent.py", "go": "/agent.go"}[language]
	source := read(path, 0, 64<<10)
	if len(source) == 0 || !utf8.Valid(source) || bytes.IndexByte(source, 0) >= 0 || digest(source) != revision {
		return nil, "source"
	}
	const processes = 6 // RLIMIT_NPROC on Linux arm64
	for kind, limit := range map[int]uint64{
		syscall.RLIMIT_CORE: 0, syscall.RLIMIT_FSIZE: 8 << 20,
		syscall.RLIMIT_CPU: 30, syscall.RLIMIT_NOFILE: 256, processes: 64,
	} {
		if syscall.Setrlimit(kind, &syscall.Rlimit{Cur: limit, Max: limit}) != nil {
			return nil, "limits"
		}
	}
	if _, _, errno := syscall.RawSyscall6(syscall.SYS_PRCTL, syscall.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0); errno != 0 {
		return nil, "privileges"
	}
	scratch := "size=128m,nr_inodes=1024,mode=0755"
	if language == "go" {
		// TinyGo overlays its standard library in the private build cache.
		scratch = "size=128m,nr_inodes=16384,mode=0755"
	}
	if syscall.Mount("tmpfs", "/tmp", "tmpfs", secure, scratch) != nil {
		return nil, "scratch"
	}
	defer func() {
		if syscall.Unmount("/tmp", 0) != nil {
			out, reason = nil, "cleanup"
		}
	}()

	// The linked program may grow to all of a 32-bit memory. What one
	// request may really use is set by its release, not by the build.
	switch language {
	case "rust":
		const work = "/tmp/rust"
		env := []string{"PATH=/rust/bin", "CARGO_HOME=" + work, "CARGO_INCREMENTAL=0",
			"RUSTC=/rust/bin/rustc", "LD_LIBRARY_PATH=/rust/lib",
			"RUSTFLAGS=-C link-arg=--max-memory=4294967296 -C link-arg=--initial-memory=2097152 -C linker=/rust/lib/rustlib/aarch64-unknown-linux-musl/bin/rust-lld"}
		if failure := runTool(ctx, 1000, "rust", env, "/rust/bin/cargo", "build",
			"--manifest-path", "/Cargo.toml", "--release", "--frozen", "--offline",
			"--target", "wasm32-unknown-unknown", "--target-dir", work+"/build",
			"--jobs", "1", "--quiet"); failure != "" {
			return nil, failure
		}
		return readRust(work, 1000)
	case "go":
		if goCompiler == nil {
			return nil, "setup"
		}
		return goCompiler(ctx)
	case "typescript", "javascript", "python":
		env := []string{"BUN_CONFIG_NO_INSTALL=1", "BUN_RUNTIME_TRANSPILER_CACHE_PATH=0", "DO_NOT_TRACK=1"}
		tool, args := "/bun", []string{"/ts/compile.cjs"}
		if language == "javascript" {
			args = append(args, "--javascript")
		} else if language == "python" {
			tool, args, env = "/usr/bin/python3.12", []string{"-I", "-S", "-B", "-X", "utf8", "/py/compile.py"}, nil
		}
		if failure := runTool(ctx, 1003, language, env, tool, args...); failure != "" {
			return nil, failure
		}
		// Transfer an ordinary file after the frontend namespace has exited.
		lowered := read("/tmp/"+language+"/result.c", 1003, 512<<10)
		path = "/tmp/agent.c"
		if len(lowered) == 0 || os.WriteFile(path, lowered, 0444) != nil {
			return nil, language + "-output"
		}
	}

	// Each phase gets a separate UID and scratch directory. Pass only
	// bounded, root-owned object snapshots on to the linker.
	for i, step := range []struct{ name, source string }{{"sdk", "/adapter.c"}, {"paper", path}} {
		obj, failure := phase(ctx, 1000+i, step.name, "clang", "--target=wasm32-unknown-unknown",
			"-std=c11", "-nostdinc", "-I/", "-fno-builtin", "-ffreestanding", "-Oz",
			"-fvisibility=hidden", "-Werror=date-time", "-c", step.source, "-o", "result.wasm")
		if failure != "" {
			return nil, failure
		}
		if os.WriteFile("/tmp/"+step.name+".o", obj, 0444) != nil {
			return nil, step.name + "-space"
		}
	}
	linked, status := phase(ctx, 1002, "core", "wasm-ld", "--no-entry", "--export-memory", "--strip-all",
		"--fatal-warnings", "--initial-memory=2097152", "--max-memory=4294967296",
		"/tmp/sdk.o", "/tmp/paper.o", "-o", "result.wasm")
	if status != "" {
		return nil, status
	}
	return stripMetadata(linked)
}

// LLD can retain toolchain metadata even with --strip-all. Forward only
// standard sections to the independent, sandboxed Wasm validator.
func stripMetadata(module []byte) ([]byte, string) {
	out := module[:8]
	for rest := module[8:]; len(rest) > 0; {
		size, n := binary.Uvarint(rest[1:])
		if n <= 0 || n > 5 || size > uint64(len(rest)-1-n) {
			return nil, "core-output"
		}
		end := 1 + n + int(size)
		if rest[0] != 0 {
			out = append(out, rest[:end]...)
		}
		rest = rest[end:]
	}
	return out, ""
}

func phase(ctx context.Context, uid int, name string, args ...string) ([]byte, string) {
	if failure := runTool(ctx, uid, name, nil, "/zig", args...); failure != "" {
		return nil, failure
	}
	data := read("/tmp/"+name+"/result.wasm", uid, 2<<20)
	if !bytes.HasPrefix(data, []byte("\x00asm\x01\x00\x00\x00")) {
		return nil, name + "-output"
	}
	return data, ""
}

func runTool(ctx context.Context, uid int, name string, env []string, tool string, args ...string) string {
	dir := "/tmp/" + name
	if os.Mkdir(dir, 0700) != nil || os.Chown(dir, uid, uid) != nil {
		return name + "-workdir"
	}
	cmd := exec.CommandContext(ctx, tool, args...)
	cmd.Dir = dir
	cmd.Env = append([]string{"HOME=" + dir, "TMPDIR=" + dir, "LC_ALL=C"}, env...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(uid)},
		Cloneflags: syscall.CLONE_NEWPID | syscall.CLONE_NEWNET | syscall.CLONE_NEWIPC | syscall.CLONE_NEWNS,
		Setsid:     true,
	}
	// No command receives the console. Diagnostics can include arbitrary
	// source, so only a fixed phase label and numeric exit status leave.
	err := cmd.Run()
	if ctx.Err() != nil {
		return "timeout"
	}
	if err != nil {
		if exit, ok := err.(*exec.ExitError); ok {
			if exit.ExitCode() < 0 {
				return name + "-signal"
			}
			return name + "-exit-" + strconv.Itoa(exit.ExitCode())
		}
		return name + "-start"
	}
	return ""
}
