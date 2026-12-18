//go:build linux && arm64

// This trusted test executable runs only in the disposable Mac builder
// fixture. It never compiles a project, writes an artifact or exits zero.
package main

import (
	"net"
	"os"
	"slices"
	"strings"
	"syscall"
)

func main() {
	if os.Getpid() != 1 || os.Getppid() != 0 || os.Getuid() != 1000 || os.Geteuid() != 1000 ||
		os.Getgid() != 1000 || os.Getegid() != 1000 {
		os.Exit(80)
	}
	if groups, err := os.Getgroups(); err != nil || len(groups) != 0 {
		os.Exit(81)
	}
	if !launch() {
		os.Exit(82)
	}
	if !privileges() {
		os.Exit(83)
	}
	if !descriptors() {
		os.Exit(84)
	}
	if !limits() {
		os.Exit(85)
	}
	if !offline() {
		os.Exit(86)
	}
	if !immutable() {
		os.Exit(87)
	}
	if !scratch() {
		os.Exit(88)
	}
	// Child diagnostics cannot establish a missing executable. Only the
	// actual launch error plus an independent lookup can establish that.
	_, _ = os.Stderr.WriteString("No such file or directory\n")
	os.Exit(77)
}

func launch() bool {
	dir, err := os.Getwd()
	args := []string{"/opt/rust/bin/cargo", "--config", "/cargo/config.toml",
		"test", "--frozen", "-p", "bunker-agent", "--lib", "--tests"}
	env := []string{
		"PATH=/opt/rust/bin:/usr/bin:/bin", "LD_LIBRARY_PATH=/opt/rust/lib", "LC_ALL=C",
		"HOME=/tmp/work", "TMPDIR=/tmp/work", "CARGO_HOME=/tmp/work/.cargo",
		"CARGO_TARGET_DIR=/tmp/work/target", "CARGO_NET_OFFLINE=true",
		"CARGO_BUILD_JOBS=1", "CARGO_TERM_COLOR=never", "RUST_TEST_THREADS=1",
	}
	got := os.Environ()
	slices.Sort(got)
	slices.Sort(env)
	return err == nil && dir == "/source" && slices.Equal(os.Args, args) && slices.Equal(env, got)
}

func privileges() bool {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	want := map[string]string{
		"NoNewPrivs": "1", "CapInh": "0000000000000000", "CapPrm": "0000000000000000",
		"CapEff": "0000000000000000", "CapAmb": "0000000000000000",
	}
	for _, line := range strings.Split(string(data), "\n") {
		k, v, found := strings.Cut(line, ":")
		if value, ok := want[k]; ok && found && strings.TrimSpace(v) == value {
			delete(want, k)
		}
	}
	// This procfs belongs to the outer namespace. Its root-owned PID 1
	// must be hidden from the compiler UID.
	_, err = os.Stat("/proc/1/status")
	return len(want) == 0 && os.IsNotExist(err)
}

func descriptors() bool {
	null, err := os.Stat("/dev/null")
	if err != nil {
		return false
	}
	for _, f := range []*os.File{os.Stdin, os.Stdout} {
		if st, err := f.Stat(); err != nil || !os.SameFile(st, null) {
			return false
		}
	}
	if st, err := os.Stderr.Stat(); err != nil || st.Mode()&os.ModeNamedPipe == 0 {
		return false
	}
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return false
	}
	for _, fd := range fds {
		switch fd.Name() {
		case "0", "1", "2":
			continue
		}
		path, err := os.Readlink("/proc/self/fd/" + fd.Name())
		// ReadDir closed its own descriptor. Go can own a poller and eventfd.
		if os.IsNotExist(err) || (err == nil && (path == "anon_inode:[eventpoll]" || path == "anon_inode:[eventfd]")) {
			continue
		}
		return false
	}
	return true
}

func limits() bool {
	const nproc = 6 // Linux ARM64 RLIMIT_NPROC
	for resource, expected := range map[int]uint64{
		syscall.RLIMIT_CORE: 0, syscall.RLIMIT_FSIZE: 128 << 20,
		syscall.RLIMIT_CPU: 560, syscall.RLIMIT_NOFILE: 512, nproc: 128,
	} {
		var limit syscall.Rlimit
		if syscall.Getrlimit(resource, &limit) != nil || limit.Cur != expected || limit.Max != expected {
			return false
		}
	}
	return true
}

func offline() bool {
	// Query local kernel state only. The sole interface must be down.
	interfaces, err := net.Interfaces()
	return err == nil && len(interfaces) == 1 && interfaces[0].Name == "lo" &&
		interfaces[0].Flags&(net.FlagLoopback|net.FlagUp) == net.FlagLoopback
}

func immutable() bool {
	const write = 2
	for _, path := range []string{
		"/", "/tmp", "/source", "/source/Cargo.lock", "/source/sdk/rust/tests/contract.rs",
		"/source/sdk/rust/paper-index/src/lib.rs", "/vendor", "/crates",
		"/opt/rust/bin/cargo", "/cargo", "/cargo/config.toml", "/dev/console",
	} {
		if syscall.Access(path, write) != syscall.EACCES {
			return false
		}
	}
	return syscall.Access("/dev/console", 4) == syscall.EACCES
}

func scratch() bool {
	const tmpfs = 0x01021994
	const flags = syscall.MS_NODEV | syscall.MS_NOSUID
	var fs syscall.Statfs_t
	if syscall.Statfs("/tmp/work", &fs) != nil || fs.Type != tmpfs || fs.Flags&flags != flags ||
		fs.Blocks*uint64(fs.Bsize) != 1536<<20 || fs.Files != 65536 {
		return false
	}
	return os.WriteFile("/tmp/work/child-probe", []byte("scratch"), 0600) == nil
}
