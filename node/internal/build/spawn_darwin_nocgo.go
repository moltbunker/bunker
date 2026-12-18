//go:build darwin && !cgo

package build

import (
	"os"
	"os/exec"
)

// os/exec alone cannot exclude ambient non-CLOEXEC descriptors.
func spawnBoot(*exec.Cmd, *os.File) (*os.Process, error) {
	return nil, ErrEnvironment
}

func spawnBootGuard(*exec.Cmd, *os.File, *os.File) (*os.Process, error) {
	return nil, ErrEnvironment
}

// No guardian can be launched without the atomic Darwin spawn boundary.
func finishBootSession(*os.Process, <-chan struct{}) {}
