//go:build linux && bunker_vm_probe

// The only executable ever staged by the disposable Linux isolation fixture.
package main

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

func main() {
	if len(os.Args) != 2 || os.Args[0] != "/worker" || os.Args[1] != "--stdio" ||
		len(os.Environ()) != 0 || os.Getpid() != 1 || os.Getppid() != 0 ||
		os.Getuid() == 0 || os.Getgid() == 0 || os.Geteuid() == 0 || os.Getegid() == 0 {
		os.Exit(10)
	}
	// Any fixture descriptor a parent forgot to mark CLOEXEC must also be gone.
	for fd := uintptr(3); fd < 1024; fd++ {
		flags, err := unix.FcntlInt(fd, unix.F_GETFD, 0)
		if !errors.Is(err, unix.EBADF) && (err != nil || flags&unix.FD_CLOEXEC == 0) {
			os.Exit(11)
		}
	}
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var caps [2]unix.CapUserData
	if unix.Capget(&hdr, &caps[0]) != nil || caps != ([2]unix.CapUserData{}) {
		os.Exit(12)
	}
	nnp, _, errno := unix.Syscall6(unix.SYS_PRCTL, unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0, 0)
	if errno != 0 || nnp != 1 {
		os.Exit(13)
	}
	if entries, err := os.ReadDir("/"); err != nil || len(entries) != 1 || entries[0].Name() != "worker" {
		os.Exit(14)
	}
	if cwd, err := os.Getwd(); err != nil || cwd != "/" {
		os.Exit(15)
	}
	if _, err := os.Stat("/proc"); !os.IsNotExist(err) {
		os.Exit(16)
	}
	filter, _, errno := unix.Syscall6(unix.SYS_PRCTL, unix.PR_GET_SECCOMP, 0, 0, 0, 0, 0)
	if errno != 0 || filter != unix.SECCOMP_MODE_FILTER {
		os.Exit(26)
	}
	for _, family := range []int{unix.AF_UNIX, unix.AF_INET, unix.AF_INET6} {
		if _, err := unix.Socket(family, unix.SOCK_STREAM, 0); !errors.Is(err, unix.EPERM) {
			os.Exit(27)
		}
	}
	if err := os.WriteFile("/unapproved", []byte("public-canary"), 0o600); !errors.Is(err, unix.EPERM) {
		os.Exit(28)
	}
	for _, prot := range []int{unix.PROT_EXEC, unix.PROT_READ | unix.PROT_EXEC, unix.PROT_WRITE | unix.PROT_EXEC} {
		if _, err := unix.Mmap(-1, 0, 4096, prot, unix.MAP_ANON|unix.MAP_PRIVATE); !errors.Is(err, unix.EPERM) {
			os.Exit(29)
		}
	}
	page, err := unix.Mmap(-1, 0, 4096, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
	if err != nil || !errors.Is(unix.Mprotect(page, unix.PROT_READ|unix.PROT_EXEC), unix.EPERM) || unix.Munmap(page) != nil {
		os.Exit(31)
	}
	fmt.Println("ready")
	input := bufio.NewScanner(os.Stdin)
	if !input.Scan() {
		os.Exit(17)
	}
	switch input.Text() {
	case "wait":
		time.Sleep(20 * time.Second)
		os.Exit(18)
	case "allocate":
		// The parent deliberately lowers this one synthetic cgroup to 48 MiB.
		// Fault in 96 MiB of private memory, still far below guest RAM.
		data := make([]byte, 96<<20)
		for i := 0; i < len(data); i += 4096 {
			data[i] = 1
		}
		runtime.KeepAlive(data)
		os.Exit(30)
	case "boundary":
		for range 2 {
			if !input.Scan() {
				os.Exit(19)
			}
			if _, err := os.ReadFile(input.Text()); !os.IsNotExist(err) {
				os.Exit(20)
			}
		}
		if !input.Scan() || !errors.Is(os.WriteFile(input.Text(), []byte("fixture"), 0o600), unix.EPERM) {
			os.Exit(21)
		}
		for range 3 {
			if !input.Scan() {
				os.Exit(22)
			}
			conn, err := net.DialTimeout("unix", input.Text(), time.Second)
			if err == nil {
				conn.Close()
				os.Exit(23)
			}
			if !errors.Is(err, unix.EPERM) {
				os.Exit(24)
			}
		}
		fmt.Println("isolated")
	case "others":
		// Host process IDs of another worker and of the node. None of them
		// exists in this process namespace, and nothing but this process
		// does, so there is nobody to signal.
		for input.Scan() {
			pid, err := strconv.Atoi(input.Text())
			if err != nil || pid <= 1 || !errors.Is(unix.Kill(pid, 0), unix.ESRCH) {
				os.Exit(32)
			}
		}
		if !errors.Is(unix.Kill(-1, unix.SIGKILL), unix.ESRCH) {
			os.Exit(33)
		}
		fmt.Println("alone")
	default:
		os.Exit(25)
	}
}
