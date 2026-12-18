//go:build linux && bunker_mesh

// PID 1 for the disposable test image. No host paths or network adapters.
package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func main() {
	if os.Getpid() != 1 || os.Geteuid() != 0 || len(os.Args) != 2 || os.Args[1] != "bunker-vm-mesh" {
		os.Exit(1)
	}
	marker, err := os.ReadFile("/bunker-test-only")
	if err != nil || string(marker) != "bunker-vm-smoke-v1" {
		os.Exit(1)
	}
	stage := exercise()
	if stage != "" {
		fmt.Printf("\nBUNKER_MESH_FAIL %s\n", stage)
	} else {
		fmt.Println("\nBUNKER_MESH_CLEAN")
	}
	_ = unix.IoctlSetInt(1, unix.TCSBRK, 1)
	_ = syscall.Reboot(syscall.LINUX_REBOOT_CMD_RESTART)
	select {}
}

func exercise() string {
	term, err := unix.IoctlGetTermios(0, unix.TCGETS)
	if err != nil {
		return "console"
	}
	term.Lflag = 0
	term.Iflag = 0
	term.Oflag = 0
	term.Cc[unix.VMIN] = 1
	term.Cc[unix.VTIME] = 0
	if unix.IoctlSetTermios(0, unix.TCSETS, term) != nil {
		return "console-mode"
	}
	if err := loopback(); err != nil {
		return "loopback"
	}
	if os.Chmod("/tmp", os.ModeSticky|0o777) != nil {
		return "tmp"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/mesh", "--private-mesh")
	cmd.Env = []string{"TMPDIR=/tmp", "GOMAXPROCS=2"}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 1000, Gid: 1000}}
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		return "peer"
	}
	return ""
}

func loopback() error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	link, err := unix.NewIfreq("lo")
	if err != nil {
		return err
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, link); err != nil {
		return err
	}
	flags := link.Uint16()
	if flags&unix.IFF_LOOPBACK == 0 {
		return unix.EINVAL
	}
	link.SetUint16(flags | unix.IFF_UP)
	if err := unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, link); err != nil {
		return err
	}
	if err := link.SetInet4Addr([]byte{127, 0, 0, 1}); err != nil {
		return err
	}
	return unix.IoctlIfreq(fd, unix.SIOCSIFADDR, link)
}
