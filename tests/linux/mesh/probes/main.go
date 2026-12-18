//go:build linux && bunker_mesh

// A fixed, unprivileged guest runner. No arguments or network addresses are
// passed through to the test binaries and no raw logs leave the guest.
package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"time"
)

type output struct{ data bytes.Buffer }

func (w *output) Write(p []byte) (int, error) {
	w.data.Write(p[:min(len(p), 16384-w.data.Len())])
	return len(p), nil
}

func main() {
	if os.Geteuid() != 1000 || os.Getppid() != 1 || len(os.Args) != 2 || os.Args[1] != "--private-mesh" {
		os.Exit(1)
	}
	marker, err := os.ReadFile("/bunker-test-only")
	if err != nil || string(marker) != "bunker-vm-smoke-v1" {
		os.Exit(1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 32*time.Second)
	defer cancel()
	suites := []string{"discovery", "p2p", "provider", "scheduler"}
	if _, err := os.Stat("/leases.test"); err == nil {
		suites = []string{"leases", "storage"}
	}
	for _, name := range suites {
		cmd := exec.CommandContext(ctx, "/"+name+".test", "-test.timeout=22s", "-test.count=1", "-test.v")
		if name == "storage" {
			cmd.Args = append(cmd.Args, "-test.run=Lease")
		}
		cmd.WaitDelay = time.Second
		var logs output
		cmd.Stdout, cmd.Stderr = &logs, &logs
		if err := cmd.Run(); err != nil {
			failed := regexp.MustCompile(`(?m)^--- FAIL: (Test[A-Za-z0-9_]{1,60})\b`).FindSubmatch(logs.data.Bytes())
			test := "unknown"
			if len(failed) == 2 {
				test = string(failed[1])
			}
			source := regexp.MustCompile(`(?m)^\s+([a-z0-9_]{1,60}_test\.go:[0-9]{1,5}):`).FindSubmatch(logs.data.Bytes())
			line := "unknown"
			if len(source) == 2 {
				line = string(source[1])
			}
			if bytes.Contains(logs.data.Bytes(), []byte(`direct QUIC: "tcp"`)) {
				line += "-tcp-won"
			}
			fmt.Printf("\nBUNKER_VM_FAIL %s %s %s\n", name, test, line)
			os.Exit(1)
		}
		fmt.Printf("\nBUNKER_VM_PASS %s\n", name)
	}
}
