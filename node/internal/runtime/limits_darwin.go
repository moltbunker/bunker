package runtime

import (
	"context"
	"os/exec"
	"syscall"
	"time"
)

// Darwin Rusage.Maxrss is bytes. This observes the exited process and cannot
// establish a hard limit on physical memory during execution.
func attachLimits(ctx context.Context, cmd *exec.Cmd, usage *processUsage, _ uint64) (func() error, error) {
	if ctx.Err() != nil || cmd == nil || usage == nil {
		return nil, ErrIsolation
	}
	return func() error {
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
		usage.PeakRSSBytes = uint64(ru.Maxrss)
		usage.CPUUsec = uint64((cmd.ProcessState.SystemTime() + cmd.ProcessState.UserTime()) / time.Microsecond)
		return nil
	}, nil
}
