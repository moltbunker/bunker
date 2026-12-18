package runtime

import (
	"bytes"
	"context"
	"debug/elf"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	launcherFlag = "--bunker-private-linux-launcher"
	workerID     = 1000
	parentFD     = 3
	// Where the launcher receives a stored compiled program. The worker
	// reads it on descriptor 3, as on every platform.
	storedFD = 4
)

// The first extra file is a parent pidfd for the trusted re-exec. It must
// never reach the worker. The only other one is a stored compiled program,
// which the launcher hands on read-only. Preparation cleanup owns the
// node's copies.
func validLauncherFiles(cmd *exec.Cmd, compiled bool) bool {
	want := 1
	if compiled {
		want = 2
	}
	return cmd.Path == "/proc/self/exe" && len(cmd.ExtraFiles) == want && !slices.Contains(cmd.ExtraFiles, nil)
}

// storedProgram reports whether the launcher was handed one regular file
// that it can only read.
func storedProgram() bool {
	var st unix.Stat_t
	flags, err := unix.FcntlInt(storedFD, unix.F_GETFL, 0)
	return err == nil && flags&unix.O_ACCMODE == unix.O_RDONLY && unix.Fstat(storedFD, &st) == nil &&
		st.Mode&unix.S_IFMT == unix.S_IFREG && st.Size > 0 && st.Size <= maxCompiledBytes
}

func staticWorker(dir string) bool {
	root, err := os.OpenFile(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return false
	}
	defer root.Close()
	info, err := root.Stat()
	if err != nil || !trusted(info, true) {
		return false
	}
	entries, err := root.ReadDir(2)
	if err != nil || len(entries) != 1 || entries[0].Name() != "worker" {
		return false
	}
	f, err := os.OpenFile(filepath.Join(dir, "worker"), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	info, err = f.Stat()
	if err != nil || !trusted(info, false) || info.Mode() != 0o500 || info.Sys().(*syscall.Stat_t).Nlink != 1 {
		return false
	}
	image, err := elf.NewFile(f)
	if err != nil || (image.Type != elf.ET_EXEC && image.Type != elf.ET_DYN) {
		return false
	}
	for _, p := range image.Progs {
		if p.Type == elf.PT_INTERP || p.Type == elf.PT_DYNAMIC {
			return false
		}
	}
	return true
}

// The mode tells the launcher whether to expect a stored compiled program.
// A compile needs no other setup here: its memory ceiling comes with the
// launch's control group and its time from the supervisor.
func isolatedCommand(ctx context.Context, dir string, mode string) (*exec.Cmd, error) {
	if mode != "" && mode != compiledFlag && mode != prepareFlag {
		return nil, ErrIsolation
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	uid, gid := os.Geteuid(), os.Getegid()
	if uid == 0 || gid == 0 || uid != os.Getuid() || gid != os.Getgid() ||
		!filepath.IsAbs(dir) || !staticWorker(dir) {
		return nil, ErrIsolation
	}
	fd, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		return nil, ErrIsolation
	}
	cmd := exec.CommandContext(ctx, "/proc/self/exe", launcherFlag)
	if mode != "" {
		cmd.Args = append(cmd.Args, mode)
	}
	cmd.Dir = dir
	cmd.Env = []string{}
	cmd.ExtraFiles = []*os.File{os.NewFile(uintptr(fd), "supervisor")}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: unix.CLONE_NEWUSER | unix.CLONE_NEWIPC | unix.CLONE_NEWPID | unix.CLONE_NEWUTS | unix.CLONE_NEWNET,
		// Go recursively marks the unshared mount tree private before exec.
		Unshareflags:               unix.CLONE_NEWNS,
		Setsid:                     true,
		UidMappings:                []syscall.SysProcIDMap{{ContainerID: workerID, HostID: uid, Size: 1}},
		GidMappings:                []syscall.SysProcIDMap{{ContainerID: workerID, HostID: gid, Size: 1}},
		GidMappingsEnableSetgroups: false,
		// Only the trusted launcher needs this in its new user namespace.
		AmbientCaps: []uintptr{unix.CAP_SYS_CHROOT},
	}
	return cmd, nil
}

// Read the original parent ID and pidfd target in the same procfs PID
// namespace. getppid() itself is zero in the newly created PID namespace.
func procID(path string, key string) int {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 8193))
	if err != nil || len(data) > 8192 {
		return 0
	}
	for line := range bytes.Lines(data) {
		if value, ok := bytes.CutPrefix(line, []byte(key)); ok {
			id, _ := strconv.Atoi(string(bytes.TrimSpace(value)))
			return id
		}
	}
	return 0
}

// MaybeEnterLauncher must run before daemon setup. The helper has no path,
// image, profile, environment or protocol arguments. Never continue into
// daemon startup if anything fails during this private re-exec.
func MaybeEnterLauncher() {
	if len(os.Args) >= 2 && os.Args[1] == probeFlag {
		probeNamespaces()
	}
	if len(os.Args) < 2 || os.Args[1] != launcherFlag {
		return
	}
	goruntime.LockOSThread()
	stored := len(os.Args) == 3 && os.Args[2] == compiledFlag
	if (len(os.Args) != 2 && !stored && !(len(os.Args) == 3 && os.Args[2] == prepareFlag)) || len(os.Environ()) != 0 ||
		os.Getpid() != 1 || os.Getppid() != 0 ||
		os.Getuid() != workerID || os.Geteuid() != workerID ||
		os.Getgid() != workerID || os.Getegid() != workerID {
		os.Exit(126)
	}
	// Go's SysProcAttr.Pdeathsig checks getppid() against a PID captured
	// before CLONE_NEWPID and would kill every launch. Arm the signal here,
	// then check for parent death during the fork/exec window via pidfd.
	if unix.Prctl(unix.PR_SET_PDEATHSIG, uintptr(unix.SIGKILL), 0, 0, 0) != nil {
		os.Exit(126)
	}
	parent := procID("/proc/self/status", "PPid:")
	if parent <= 0 || procID("/proc/self/fdinfo/3", "Pid:") != parent {
		os.Exit(126)
	}
	if n, err := unix.Poll([]unix.PollFd{{Fd: parentFD, Events: unix.POLLIN}}, 0); err != nil || n != 0 {
		os.Exit(126)
	}
	if !staticWorker(".") || unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != nil ||
		unix.Chroot(".") != nil || unix.Chdir("/") != nil {
		os.Exit(126)
	}
	// The worker keeps the standard streams and, when it was handed one, the
	// stored program in place of the parent pidfd. Everything else closes
	// at exec.
	first := parentFD
	if stored {
		if !storedProgram() || unix.Dup3(storedFD, parentFD, 0) != nil {
			os.Exit(126)
		}
		first = storedFD
	}
	// Clear both capability words and all ambient/inheritable capabilities.
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var none [2]unix.CapUserData
	if unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) != nil ||
		unix.Capset(&hdr, &none[0]) != nil ||
		unix.CloseRange(uint(first), 1<<32-1, unix.CLOSE_RANGE_UNSHARE|unix.CLOSE_RANGE_CLOEXEC) != nil ||
		!restrictSyscalls() {
		os.Exit(126)
	}
	_ = unix.Exec("/worker", []string{"/worker", "--stdio"}, []string{})
	os.Exit(126)
}
