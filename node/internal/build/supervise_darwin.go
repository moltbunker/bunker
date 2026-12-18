//go:build darwin

package build

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"os"
	"syscall"
	"time"

	"bunker.local/node/internal/build/vmimage"
	"golang.org/x/sys/unix"
)

const maxBootTime = 120 * time.Second

// One pipe copy goroutine owns this writer until it is joined. Overrun
// must abort the boot even if the guest stops writing but never shuts down.
type bootOutput struct {
	console   *vmimage.Console
	stop      context.CancelFunc
	remaining int
	overflow  bool
}

func (w *bootOutput) Write(p []byte) (int, error) {
	if len(p) <= w.remaining {
		if n, err := w.console.Write(p); err == nil && n == len(p) {
			w.remaining -= n
			return n, nil
		}
	}
	w.overflow = true
	w.stop()
	return 0, vmimage.ErrOutput
}

// Observe the child without reaping it. On Darwin a signal concurrent
// with Wait can race PID reuse. Only this goroutine may signal or reap the
// direct child. Never signal a whole process group or detached PID.
func bootExitWhile(ctx context.Context, pid int, live func() bool) error {
	syscall.ForkLock.RLock()
	fd, err := unix.Kqueue()
	if err == nil {
		unix.CloseOnExec(fd)
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return ErrEnvironment
	}
	defer unix.Close(fd)
	watch := unix.Kevent_t{Ident: uint64(pid), Filter: unix.EVFILT_PROC, Flags: unix.EV_ADD | unix.EV_ONESHOT, Fflags: unix.NOTE_EXIT}
	if _, err := unix.Kevent(fd, []unix.Kevent_t{watch}, nil, nil); err != nil {
		// The command may have exited before the watch was installed.
		if errors.Is(err, unix.ESRCH) {
			return nil
		}
		return ErrEnvironment
	}
	var events [1]unix.Kevent_t
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if live != nil && !live() {
			return ErrEnvironment
		}
		// Bound cancellation latency without another asynchronous signal
		// handler sharing the event descriptor or child's lifetime.
		timeout := unix.NsecToTimespec((25 * time.Millisecond).Nanoseconds())
		n, err := unix.Kevent(fd, nil, events[:], &timeout)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return ErrEnvironment
		}
		if n == 0 {
			continue
		}
		event := events[0]
		if event.Ident != watch.Ident || event.Filter != watch.Filter || event.Flags&unix.EV_ERROR != 0 || event.Fflags&unix.NOTE_EXIT == 0 {
			return ErrEnvironment
		}
		return nil
	}
}

// Never trust an exit status without EOF. An inherited writer must not
// keep the supervisor waiting or turn a partial record into a success.
func joinBootOutput(ctx context.Context, reader *os.File, copied <-chan error) error {
	select {
	case err := <-copied:
		return err
	case <-ctx.Done():
	case <-time.After(time.Second):
	}
	_ = reader.Close()
	<-copied
	return ErrEnvironment
}

func collectBoot(parent context.Context, console *vmimage.Console, outputLimit uint32, supervise func(context.Context, *bootOutput) error) (*vmimage.Result, error) {
	if outputLimit == 0 || outputLimit > 2<<20 || !console.Fresh() {
		return nil, vmimage.ErrOutput
	}
	timeout, expire := context.WithTimeout(parent, maxBootTime)
	defer expire()
	ctx, stop := context.WithCancel(timeout)
	defer stop()
	// Bound the encoded record for smaller policy budgets as well as the
	// Console's absolute ceiling. Finish enforces the exact decoded length.
	frameMax := len("BUNKER_BUILD_CORE ") + 2*(2*sha256.Size+1) + base64.StdEncoding.EncodedLen(int(outputLimit)) + 2
	out := &bootOutput{console: console, stop: stop, remaining: frameMax}
	err := supervise(ctx, out)
	// The copy goroutine has joined. Invalidate partial data on
	// any failure, including a complete valid record followed by a crash.
	if err != nil || timeout.Err() != nil || out.overflow {
		console.Discard()
		if err := timeout.Err(); err != nil {
			return nil, err
		}
		if out.overflow {
			return nil, vmimage.ErrOutput
		}
		return nil, ErrEnvironment
	}
	// A quiet process cannot attest to a record already in the console.
	if out.remaining == frameMax {
		console.Discard()
		return nil, vmimage.ErrOutput
	}
	result, err := console.Finish(timeout, outputLimit)
	if canceled := timeout.Err(); canceled != nil {
		console.Discard()
		return nil, canceled
	}
	if err != nil {
		return nil, err
	}
	return result, nil
}
