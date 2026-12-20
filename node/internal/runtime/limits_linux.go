package runtime

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const cgroupRoot = "/sys/fs/cgroup"

// Keep open descriptors for both the delegated parent and this launch. Never
// resolve an absolute job path to signal a process, even during cleanup.
type jobGroup struct {
	parent int
	fd     int
	kill   int
	name   string
}

func controlParent() string {
	data, err := os.ReadFile("/proc/self/cgroup")
	if err != nil || len(data) > 4096 || !strings.HasPrefix(string(data), "0::/") {
		return ""
	}
	path := strings.TrimSuffix(string(data[4:]), "\n")
	if !filepath.IsLocal(path) || strings.ContainsAny(path, "\n\r") || filepath.Clean(path) != path ||
		filepath.Base(path) != "control" || filepath.Dir(path) == "." {
		return ""
	}
	return filepath.Dir(path)
}

func delegation() (int, error) {
	path := controlParent()
	if path == "" {
		return -1, ErrIsolation
	}
	how := unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS}
	root, err := unix.Openat2(unix.AT_FDCWD, cgroupRoot, &how)
	if err != nil {
		return -1, ErrIsolation
	}
	defer unix.Close(root)
	var fs unix.Statfs_t
	if unix.Fstatfs(root, &fs) != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		return -1, ErrIsolation
	}
	how.Resolve |= unix.RESOLVE_BENEATH | unix.RESOLVE_NO_XDEV
	fd, err := unix.Openat2(root, path, &how)
	if err != nil {
		return -1, ErrIsolation
	}
	var info unix.Stat_t
	if unix.Fstat(fd, &info) != nil || info.Uid != uint32(os.Geteuid()) || info.Mode&0o022 != 0 {
		unix.Close(fd)
		return -1, ErrIsolation
	}
	return fd, nil
}

// A delegated group hands its controllers to child groups only once that
// is asked for. The node asks itself, so its service needs no extra step.
// It can do so only in the subtree it was given.
func controllersEnabled(parent int) bool {
	g := &jobGroup{fd: parent}
	on := strings.Fields(g.read("cgroup.subtree_control"))
	for _, want := range []string{"cpu", "memory", "pids"} {
		if !slices.Contains(on, want) {
			return false
		}
	}
	return true
}

func enableControllers(parent int) bool {
	if controllersEnabled(parent) {
		return true
	}
	fd, err := unix.Openat(parent, "cgroup.subtree_control", unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	const ask = "+cpu +memory +pids"
	n, err := unix.Write(fd, []byte(ask))
	return unix.Close(fd) == nil && err == nil && n == len(ask) && controllersEnabled(parent)
}

func (g *jobGroup) read(name string) string {
	fd, err := unix.Openat(g.fd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return ""
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(data) > 4096 {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func (g *jobGroup) set(name, value string) bool {
	fd, err := unix.Openat(g.fd, name, unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	n, err := unix.Write(fd, []byte(value))
	return unix.Close(fd) == nil && err == nil && n == len(value) && g.read(name) == value
}

func (g *jobGroup) close() error {
	defer unix.Close(g.parent)
	if g.kill >= 0 {
		defer unix.Close(g.kill)
	}
	if g.fd < 0 {
		return ErrIsolation
	}
	defer unix.Close(g.fd)
	// A changed pathname is a failed cleanup. Only the original empty cgroup
	// may be removed. Never walk or recursively remove children.
	var opened, current unix.Stat_t
	if unix.Fstat(g.fd, &opened) != nil ||
		unix.Fstatat(g.parent, g.name, &current, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		opened.Ino != current.Ino || opened.Dev != current.Dev ||
		unix.Unlinkat(g.parent, g.name, unix.AT_REMOVEDIR) != nil {
		return ErrIsolation
	}
	return nil
}

func metric(data, key string) (uint64, error) {
	for line := range strings.SplitSeq(data, "\n") {
		if value, ok := strings.CutPrefix(line, key+" "); ok {
			return strconv.ParseUint(value, 10, 64)
		}
	}
	return 0, ErrIsolation
}

func (g *jobGroup) account(cmd *exec.Cmd, usage *processUsage) error {
	if cmd.Process == nil {
		return nil
	}
	if cmd.ProcessState == nil {
		return ErrIsolation
	}
	ru, ok := cmd.ProcessState.SysUsage().(*syscall.Rusage)
	if !ok || ru.Maxrss <= 0 {
		return ErrIsolation
	}
	// Linux reports per-process peak RSS in KiB. The cgroup peak is bytes
	// and includes memory charged to the group beyond resident private pages.
	usage.PeakRSSBytes = uint64(ru.Maxrss) * 1024
	deadline := time.Now().Add(500 * time.Millisecond)
	for g.read("pids.current") != "0" {
		if !time.Now().Before(deadline) {
			return ErrIsolation
		}
		time.Sleep(5 * time.Millisecond)
	}
	var e1, e2, e3 error
	usage.PeakMemoryBytes, e1 = strconv.ParseUint(g.read("memory.peak"), 10, 64)
	usage.CPUUsec, e2 = metric(g.read("cpu.stat"), "usage_usec")
	usage.OOMKills, e3 = metric(g.read("memory.events"), "oom_kill")
	if e1 != nil || e2 != nil || e3 != nil {
		return ErrIsolation
	}
	return nil
}

// memory is what this launch reserved. Zero means the least reservation.
func attachLimits(ctx context.Context, cmd *exec.Cmd, usage *processUsage, memory uint64) (func() error, error) {
	if ctx.Err() != nil || cmd == nil || cmd.SysProcAttr == nil || cmd.Cancel == nil || usage == nil {
		return nil, ErrIsolation
	}
	parent, err := delegation()
	if err != nil {
		return nil, ErrIsolation
	}
	if !enableControllers(parent) {
		unix.Close(parent)
		return nil, ErrIsolation
	}
	var id [16]byte
	rand.Read(id[:])
	g := &jobGroup{parent: parent, name: "worker-" + hex.EncodeToString(id[:]), fd: -1, kill: -1}
	if unix.Mkdirat(parent, g.name, 0o700) != nil {
		unix.Close(parent)
		return nil, ErrIsolation
	}
	ready := false
	defer func() {
		if !ready {
			_ = g.close()
		}
	}()
	g.fd, err = unix.Openat(parent, g.name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	var group unix.Stat_t
	if err != nil || unix.Fstat(g.fd, &group) != nil || group.Uid != uint32(os.Geteuid()) ||
		g.read("pids.current") != "0" || g.read("cgroup.procs") != "" {
		return nil, ErrIsolation
	}
	g.kill, err = unix.Openat(g.fd, "cgroup.kill", unix.O_WRONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	// The kernel keeps whole pages and would round a ceiling down, so a
	// reservation that ends inside a page gets that page.
	page := uint64(os.Getpagesize())
	ceiling := (max(memory, workerReservation) + page - 1) / page * page
	if err != nil || !g.set("memory.max", strconv.FormatUint(ceiling, 10)) ||
		!g.set("memory.swap.max", "0") || !g.set("memory.oom.group", "1") ||
		!g.set("cpu.max", "100000 100000") || !g.set("pids.max", "32") ||
		g.read("pids.current") != "0" || g.read("memory.peak") == "" || ctx.Err() != nil {
		return nil, ErrIsolation
	}
	// CLONE_INTO_CGROUP enforces the ceilings from the first instruction.
	cmd.SysProcAttr.UseCgroupFD = true
	cmd.SysProcAttr.CgroupFD = g.fd
	killLeader := cmd.Cancel
	cmd.Cancel = func() error {
		// If membership changed, kill only our owned PID namespace leader.
		if g.read("cgroup.procs") == strconv.Itoa(cmd.Process.Pid) {
			if n, err := unix.Write(g.kill, []byte("1")); err == nil && n == 1 {
				return nil
			}
		}
		return killLeader()
	}
	ready = true
	return func() error { return errors.Join(g.account(cmd, usage), g.close()) }, nil
}
