//go:build linux && bunker_vm_paper_init

// Guest-only PID 1. All tests run at UID and GID 1000 in a delegated cgroup.
package main

import (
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
	"strings"
	"syscall"
	"time"
)

const (
	group    = "/sys/fs/cgroup"
	parent   = group + "/bunker"
	control  = parent + "/control"
	identity = 1000
)

func main() {
	if len(os.Args) != 2 || os.Getpid() != 1 || os.Geteuid() != 0 ||
		(os.Args[1] != "paper-kvm" && os.Args[1] != "paper-prerequisites") {
		os.Exit(1)
	}
	marker, err := os.ReadFile("/bunker-test-only")
	if err != nil || string(marker) != "bunker-vm-smoke-v1" {
		os.Exit(1)
	}
	fmt.Println("BUNKER_VM_START", runtime.GOARCH, os.Args[1])
	if reason := run(os.Args[1] == "paper-kvm"); reason != "" {
		fmt.Println("BUNKER_VM_FAIL", reason)
	} else {
		fmt.Println("BUNKER_VM_PASS", runtime.GOARCH, os.Args[1])
	}
	_ = syscall.Reboot(syscall.LINUX_REBOOT_CMD_RESTART)
	select {}
}

func verifyImages(full bool) bool {
	names := []string{"init", "runtime.test"}
	if full {
		names = append(names, "bunkerd.test", ".build/bin/bunker", ".build/bin/bunkerd",
			"target/debug/bunker-worker", "target/paper-index.component.wasm",
			"target/runtime-probe.component.wasm", "tests/fixtures/papers.json")
	} else {
		names = append(names, "probe")
	}
	var manifest map[string]string
	data, err := os.ReadFile("/digests.json")
	if err != nil || len(data) > 4096 || json.Unmarshal(data, &manifest) != nil || len(manifest) != len(names) {
		return false
	}
	for _, name := range names {
		f, err := os.Open("/" + name)
		if err != nil {
			return false
		}
		hash := sha256.New()
		size, err := io.Copy(hash, f)
		if f.Close() != nil || err != nil || size == 0 || hex.EncodeToString(hash.Sum(nil)) != manifest[name] {
			return false
		}
	}
	return true
}

func run(full bool) string {
	if !verifyImages(full) {
		return "image"
	}
	flags := uintptr(syscall.MS_NOSUID | syscall.MS_NODEV)
	if syscall.Mount("tmpfs", "/tmp", "tmpfs", flags, "mode=1777,size=512m") != nil {
		return "tmpfs"
	}
	flags |= syscall.MS_NOEXEC
	if syscall.Mount("proc", "/proc", "proc", flags, "") != nil ||
		syscall.Mount("sysfs", "/sys", "sysfs", flags, "") != nil {
		return "telemetry-mount"
	}
	if _, err := os.ReadDir("/sys/class/power_supply"); err != nil {
		return "power-telemetry"
	}
	if syscall.Mount("none", group, "cgroup2", flags, "") != nil {
		return "cgroup-mount"
	}
	controllers := []byte("+cpu +memory +pids")
	if os.WriteFile(group+"/cgroup.subtree_control", controllers, 0o600) != nil ||
		os.Mkdir(parent, 0o755) != nil || os.Mkdir(control, 0o755) != nil ||
		os.WriteFile(parent+"/cgroup.subtree_control", controllers, 0o600) != nil {
		return "cgroup-create"
	}
	for _, entry := range []string{"", "/cgroup.procs", "/cgroup.threads", "/cgroup.subtree_control"} {
		if os.Chown(parent+entry, identity, identity) != nil {
			return "cgroup-owner"
		}
	}
	fmt.Println("BUNKER_VM_PAPER_SETUP")
	if !full {
		if why := suite("TestPaperGuestCapacity", false); why != "" {
			return why
		}
		return suite("TestLinuxBoundary", false)
	}
	if why := suite("TestNativeLinuxWorker", true); why != "" {
		return why
	}
	return suite("TestPaperWorkflow", true)
}

type result struct {
	log      bytes.Buffer
	overflow bool
}

func (r *result) Write(data []byte) (int, error) {
	n := min(len(data), 16384-r.log.Len())
	r.overflow = r.overflow || n != len(data)
	r.log.Write(data[:n])
	return len(data), nil
}

func (r *result) reason(name string) string {
	// Report a location or a bounded fixture category. Do not copy raw test
	// output, randomized profile paths or process details to the host.
	for _, cause := range []string{"mandatory native worker isolation failed", "host not ready", "unexpected worker outcome", "incorrect decision", "resource leak", "daemon start failed", "control resource limit reached"} {
		if strings.Contains(r.log.String(), cause) {
			return name + "-" + strings.ReplaceAll(cause, " ", "-")
		}
	}
	match := regexp.MustCompile(`fixture ([a-z0-9-]{1,48})|([a-z_]{1,60}\.go:[0-9]{1,5}):`).FindString(r.log.String())
	return name + "-" + match
}

func suite(name string, full bool) string {
	binary, dir := "/runtime.test", "/node/internal/runtime"
	if name == "TestPaperWorkflow" {
		binary, dir = "/bunkerd.test", "/node/cmd/bunkerd"
	}
	groupFD, err := os.Open(control)
	if err != nil {
		return "control-group"
	}
	defer groupFD.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 70*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "-test.v", "-test.count=1", "-test.run=^"+name+"$", "-test.timeout=65s")
	cmd.Dir = dir
	cmd.Env = []string{"TMPDIR=/tmp", "GOMAXPROCS=2"}
	if full {
		cmd.Env = append(cmd.Env, "BUNKER_NATIVE_LINUX=1")
	} else {
		cmd.Env = append(cmd.Env, "BUNKER_VM_ISOLATION=enabled")
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential:  &syscall.Credential{Uid: identity, Gid: identity},
		UseCgroupFD: true, CgroupFD: int(groupFD.Fd()),
	}
	cmd.WaitDelay = time.Second
	var output result
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return "timeout-" + name
		}
		return output.reason(name)
	}
	text := output.log.String()
	if output.overflow || !strings.Contains(text, "\n--- PASS: "+name+" (") ||
		strings.Contains(text, "--- SKIP:") || !strings.HasSuffix(text, "\nPASS\n") {
		return "missing-pass-" + name
	}
	entries, err := os.ReadDir(parent)
	if err != nil {
		return "group-inspection"
	}
	for _, entry := range entries {
		if entry.IsDir() && entry.Name() != "control" {
			return "residual-worker-group"
		}
	}
	fmt.Println("BUNKER_VM_PAPER_TEST", name)
	return ""
}
