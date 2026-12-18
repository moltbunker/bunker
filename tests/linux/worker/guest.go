//go:build linux && bunker_vm_worker

// Guest-only cgroup v2 prerequisites. This file is never part of a daemon.
package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	root    = "/sys/fs/cgroup"
	base    = root + "/bunker"
	control = base + "/control"
	job     = base + "/job"
	uid     = 1000
)

func main() {
	if len(os.Args) != 2 {
		os.Exit(1)
	}
	marker, err := os.ReadFile("/bunker-test-only")
	if err != nil || string(marker) != "bunker-vm-smoke-v1" {
		os.Exit(1)
	}
	if os.Geteuid() == uid && os.Getegid() == uid {
		switch os.Args[1] {
		case "--delegate":
			if why := delegate(); why != "" {
				fmt.Println(why)
				os.Exit(1)
			}
			fmt.Println("ok")
			return
		case "--accounting":
			if !member(job) {
				os.Exit(1)
			}
			var usage syscall.Rusage
			if syscall.Getrusage(syscall.RUSAGE_SELF, &usage) != nil || usage.Maxrss <= 0 {
				os.Exit(1)
			}
			fmt.Println(usage.Maxrss)
			time.Sleep(25 * time.Second)
			os.Exit(1)
		}
	}
	if os.Getpid() != 1 || os.Geteuid() != 0 || os.Args[1] != "bunker-vm-worker" {
		os.Exit(1)
	}
	fmt.Println("BUNKER_VM_START", runtime.GOARCH)
	if why := boot(); why != "" {
		fmt.Println("BUNKER_VM_FAIL", why)
	} else {
		fmt.Println("BUNKER_VM_PASS", runtime.GOARCH)
	}
	_ = syscall.Reboot(syscall.LINUX_REBOOT_CMD_RESTART)
	select {}
}

func boot() string {
	var digests map[string]string
	data, err := os.ReadFile("/bunker-test-digests")
	if err != nil || json.Unmarshal(data, &digests) != nil {
		return "manifest"
	}
	for _, name := range []string{"init", "bunker-worker"} {
		if name == "bunker-worker" && digests[name] == "" {
			continue
		}
		f, err := os.Open("/" + name)
		if err != nil {
			return "missing-image"
		}
		h := sha256.New()
		_, err = io.Copy(h, f)
		if f.Close() != nil || err != nil || hex.EncodeToString(h.Sum(nil)) != digests[name] {
			return "digest"
		}
	}
	flags := uintptr(syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC)
	if syscall.Mount("proc", "/proc", "proc", flags, "") != nil ||
		os.MkdirAll(root, 0o755) != nil || syscall.Mount("none", root, "cgroup2", flags, "") != nil {
		return "mount-cgroup2"
	}
	for _, c := range []string{"cpu", "memory", "pids"} {
		if !strings.Contains(" "+read(root+"/cgroup.controllers")+" ", " "+c+" ") {
			return "missing-" + c
		}
	}
	if !write(root+"/cgroup.subtree_control", "+cpu +memory +pids") ||
		os.Mkdir(base, 0o755) != nil || os.Mkdir(control, 0o755) != nil {
		return "subtree"
	}
	// Delegate only the subtree. PID 1 remains outside it and all controller
	// ceilings at the delegation boundary remain owned by guest root.
	for _, name := range []string{"", "/cgroup.procs", "/cgroup.threads", "/cgroup.subtree_control"} {
		if os.Chown(base+name, uid, uid) != nil {
			return "delegate"
		}
	}
	f, err := os.Open(control)
	if err != nil {
		return "control-group"
	}
	defer f.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	cmd := inGroup(ctx, f, "/init", "--delegate")
	cmd.SysProcAttr.Credential = &syscall.Credential{Uid: uid, Gid: uid}
	out, err := cmd.Output()
	if err != nil || string(out) != "ok\n" {
		why := strings.TrimSpace(string(out))
		if len(why) == 0 || len(why) > 48 || strings.Trim(why, "abcdefghijklmnopqrstuvwxyz-0123456789") != "" {
			return "delegate-process"
		}
		return why
	}
	fmt.Println("BUNKER_VM_CGROUP_OK")
	if digests["bunker-worker"] != "" {
		fmt.Println("BUNKER_VM_WORKER_VERSION_OK")
	}
	return ""
}

func inGroup(ctx context.Context, group *os.File, name, arg string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, name, arg)
	cmd.Env = []string{}
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(group.Fd())}
	cmd.WaitDelay = time.Second
	return cmd
}

func read(path string) string {
	data, _ := os.ReadFile(path)
	return strings.TrimSpace(string(data))
}

func write(path string, value string) bool {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return false
	}
	_, err = io.WriteString(f, value+"\n")
	return f.Close() == nil && err == nil
}

func positive(path string) bool {
	n, err := strconv.ParseUint(read(path), 10, 64)
	return err == nil && n > 0
}

func member(dir string) bool {
	return read("/proc/self/cgroup") == "0::"+strings.TrimPrefix(dir, root)
}

func delegate() string {
	if !member(control) || !write(base+"/cgroup.subtree_control", "+cpu +memory +pids") {
		return "delegated-controllers"
	}
	if os.Mkdir(job, 0o700) != nil {
		return "create-job"
	}
	for _, setting := range [][2]string{
		{"memory.max", "100663296"}, {"pids.max", "32"}, {"cpu.max", "50000 100000"}, {"memory.oom.group", "1"},
	} {
		path := job + "/" + setting[0]
		if !write(path, setting[1]) || read(path) != setting[1] {
			return "write-" + strings.ReplaceAll(setting[0], ".", "-")
		}
	}
	f, err := os.Open(job)
	if err != nil {
		return "job-open"
	}
	defer f.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := os.Stat("/bunker-worker"); err == nil {
		out, err := inGroup(ctx, f, "/bunker-worker", "--version").Output()
		if err != nil || string(out) != "bunker-worker 0.1.0\n" {
			return "worker-version"
		}
	} else if !os.IsNotExist(err) {
		return "worker-file"
	}
	cmd := inGroup(ctx, f, "/init", "--accounting")
	out, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return "clone-into-cgroup"
	}
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	line, err := bufio.NewReaderSize(out, 64).ReadSlice('\n')
	rss, parseErr := strconv.ParseUint(strings.TrimSpace(string(line)), 10, 64)
	if err != nil || parseErr != nil || rss == 0 || !positive(job+"/memory.current") ||
		!positive(job+"/memory.peak") || !positive(job+"/pids.current") {
		return "accounting"
	}
	if !write(job+"/cgroup.kill", "1") || cmd.Wait() == nil ||
		cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL ||
		ctx.Err() != nil || !member(control) {
		return "kill"
	}
	for read(job+"/pids.current") != "0" && ctx.Err() == nil {
		time.Sleep(10 * time.Millisecond)
	}
	if ctx.Err() != nil || os.Remove(job) != nil {
		return "cleanup"
	}
	return ""
}
