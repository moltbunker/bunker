//go:build linux && bunker_vm_isolation

// PID 1 exclusively for the disposable, offline Linux isolation image.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"syscall"
	"time"
)

func main() {
	if os.Getpid() != 1 || os.Geteuid() != 0 || len(os.Args) != 2 || os.Args[1] != "bunker-vm-isolation" {
		os.Exit(1)
	}
	marker, err := os.ReadFile("/bunker-test-only")
	if err != nil || string(marker) != "bunker-vm-smoke-v1" {
		os.Exit(1)
	}
	fmt.Println("BUNKER_VM_START", runtime.GOARCH)
	if failed := exercise(); failed != "" {
		fmt.Println("BUNKER_VM_FAIL", failed)
	} else {
		fmt.Println("BUNKER_VM_PASS", runtime.GOARCH)
	}
	_ = syscall.Reboot(syscall.LINUX_REBOOT_CMD_RESTART)
	select {}
}

func exercise() string {
	var digests map[string]string
	manifest, err := os.ReadFile("/bunker-test-digests")
	if err != nil || json.Unmarshal(manifest, &digests) != nil {
		return "manifest"
	}
	for _, name := range []string{"init", "runtime.test", "probe"} {
		data, err := os.ReadFile("/" + name)
		sum := sha256.Sum256(data)
		if err != nil || hex.EncodeToString(sum[:]) != digests[name] {
			return "image"
		}
	}
	flags := uintptr(syscall.MS_NOSUID | syscall.MS_NODEV)
	if syscall.Mount("proc", "/proc", "proc", flags|syscall.MS_NOEXEC, "") != nil ||
		syscall.Mount("tmpfs", "/tmp", "tmpfs", flags, "mode=1777,size=64m") != nil {
		return "mount"
	}
	const root = "/sys/fs/cgroup"
	const parent = root + "/bunker"
	if os.MkdirAll(root, 0o755) != nil ||
		syscall.Mount("none", root, "cgroup2", flags|syscall.MS_NOEXEC, "") != nil ||
		os.WriteFile(root+"/cgroup.subtree_control", []byte("+cpu +memory +pids"), 0o600) != nil ||
		os.Mkdir(parent, 0o755) != nil || os.Mkdir(parent+"/control", 0o755) != nil ||
		os.WriteFile(parent+"/cgroup.subtree_control", []byte("+cpu +memory +pids"), 0o600) != nil {
		return "mount-cgroup"
	}
	for _, file := range []string{"", "/cgroup.procs", "/cgroup.threads", "/cgroup.subtree_control"} {
		if os.Chown(parent+file, 1000, 1000) != nil {
			return "delegation"
		}
	}
	if why := suite("unqualified", "^TestMissingDelegation$"); why != "" {
		return why
	}
	fmt.Println("BUNKER_VM_UNQUALIFIED_OK")
	if why := suite("enabled", "^Test(Linux|Deny|Decision|Quarantine|RejectStaleWorker)"); why != "" {
		return why
	}
	fmt.Println("BUNKER_VM_ISOLATION_OK")
	// Exercise the real unavailable-user-namespace path only in this throwaway VM.
	if os.WriteFile("/proc/sys/user/max_user_namespaces", []byte("0\n"), 0o600) != nil {
		return "disable-namespaces"
	}
	if why := suite("disabled", "^TestNamespacesUnavailable$"); why != "" {
		return why
	}
	fmt.Println("BUNKER_VM_DENIAL_OK")
	return ""
}

type bounded struct{ b bytes.Buffer }

func (out *bounded) Write(p []byte) (int, error) {
	out.b.Write(p[:min(len(p), 16384-out.b.Len())])
	return len(p), nil
}

func suite(mode, filter string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 65*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/runtime.test", "-test.timeout=60s", "-test.count=1", "-test.v", "-test.run="+filter)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 1000, Gid: 1000}}
	if mode != "unqualified" {
		f, err := os.Open("/sys/fs/cgroup/bunker/control")
		if err != nil {
			return "control-group"
		}
		defer f.Close()
		cmd.SysProcAttr.UseCgroupFD = true
		cmd.SysProcAttr.CgroupFD = int(f.Fd())
	}
	cmd.Env = []string{"GOMAXPROCS=2", "TMPDIR=/tmp", "BUNKER_VM_ISOLATION=" + mode}
	cmd.WaitDelay = time.Second
	var output bounded
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Run(); err != nil {
		// Only return a bounded test name and a synthetic failure code.
		why := regexp.MustCompile(`(?m)^--- FAIL: (Test[A-Za-z]{1,60})\b`).FindSubmatch(output.b.Bytes())
		code := regexp.MustCompile(`(?m)fixture ([a-z0-9-]{1,40})`).FindSubmatch(output.b.Bytes())
		failed := mode
		if len(why) == 2 {
			failed += "-" + string(why[1])
		}
		if len(code) == 2 {
			failed += "-" + string(code[1])
		}
		return failed
	}
	for _, test := range map[string][]string{
		"enabled": {
			"TestLinuxBoundary", "TestLinuxCancel", "TestLinuxSupervisorExit", "TestLinuxInvalidParent",
			"TestLinuxUnexpectedFile", "TestLinuxGroupLimits", "TestLinuxSubstitutedGroup", "TestDenyUnpinnedAndUnsafeImage",
			"TestLinuxProtocolQuarantine", "TestDecisionGuards", "TestDecisionAdmission", "TestDecisionDuplicateReplies",
			"TestDecisionFailureCategories", "TestDecisionMemoryPressure", "TestQuarantineExpiryAndScope", "TestQuarantineBounded",
			"TestQuarantineConcurrent", "TestRejectStaleWorker",
		},
		"disabled":    {"TestNamespacesUnavailable"},
		"unqualified": {"TestMissingDelegation"},
	}[mode] {
		if !bytes.Contains(output.b.Bytes(), []byte("--- PASS: "+test+" (")) {
			return "missing-" + test
		}
	}
	return ""
}
