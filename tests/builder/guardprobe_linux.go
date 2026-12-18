//go:build ignore

// Built by explicit filename for the disposable HVF controller-loss test.
// This init has no project input, compiler, artifact or result protocol.
package main

import (
	"encoding/hex"
	"os"
	"syscall"
	"time"
)

func main() {
	if os.Getpid() != 1 || os.Geteuid() != 0 || len(os.Args) != 4 ||
		os.Args[1] != "bunker-build-v2" || len(os.Args[2]) != 64 || len(os.Args[3]) != 64 {
		os.Exit(1)
	}
	rev, err := hex.DecodeString(os.Args[3])
	if err != nil || [32]byte(rev) != [32]byte{1} {
		os.Exit(1)
	}
	if _, err := hex.DecodeString(os.Args[2]); err != nil {
		os.Exit(1)
	}
	console, err := os.OpenFile("/dev/console", os.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_NOCTTY, 0)
	if err == nil {
		_, err = console.WriteString("BUNKER_GUARD_PROBE_READY\n")
		_ = console.Close()
		if err == nil {
			time.Sleep(12 * time.Second)
		}
	}
	// Backstop if the guardian fails. The fixed VM command uses -no-reboot.
	_ = syscall.Reboot(syscall.LINUX_REBOOT_CMD_RESTART)
}
