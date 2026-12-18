//go:build darwin || linux

package main

import (
	"context"
	"encoding/hex"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

func approvalPipeFlags(fd uintptr) (int, bool) {
	var stat unix.Stat_t
	if unix.Fstat(int(fd), &stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFIFO ||
		stat.Uid != uint32(os.Geteuid()) || !anonymousApprovalPipe(int(fd), &stat) {
		return 0, false
	}
	flags, err := unix.FcntlInt(fd, unix.F_GETFL, 0)
	return flags, err == nil && flags&unix.O_ACCMODE == unix.O_RDONLY
}

// validApprovalPipe checks stdin before emitting a signable request. It
// reads no input and does not change the descriptor's flags.
func validApprovalPipe(in io.Reader) bool {
	file, ok := in.(*os.File)
	if !ok || file == nil {
		return false
	}
	conn, err := file.SyscallConn()
	if err != nil {
		return false
	}
	var valid bool
	err = conn.Control(func(fd uintptr) { _, valid = approvalPipeFlags(fd) })
	return err == nil && valid
}

// readBuildApproval requires a dedicated anonymous pipe from the approving process.
// The CLI is the sole reader. Its caller owns the descriptor and must clear
// the returned bytes when done.
func readBuildApproval(ctx context.Context, in io.Reader) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	file, ok := in.(*os.File)
	if !ok || file == nil {
		return nil, errInput
	}
	// File.Fd can change a pollable pipe to blocking mode. Use the raw
	// read callback to keep the descriptor valid and preserve its mode.
	conn, err := file.SyscallConn()
	if err != nil {
		return nil, errInput
	}
	var approval []byte
	var readErr error
	if err := conn.Read(func(fd uintptr) bool {
		approval, readErr = readApprovalPipe(ctx, fd)
		return true
	}); err != nil {
		return nil, errInput
	}
	return approval, readErr
}

func readApprovalPipe(ctx context.Context, fd uintptr) ([]byte, error) {
	flags, valid := approvalPipeFlags(fd)
	if !valid {
		return nil, errInput
	}
	if flags&unix.O_NONBLOCK != 0 {
		return pollBuildApproval(ctx, int(fd))
	}
	// A readiness notification may become stale before read. Never block
	// there, and restore the shared open-file-description flags on return.
	if _, err := unix.FcntlInt(fd, unix.F_SETFL, flags|unix.O_NONBLOCK); err != nil {
		return nil, errInput
	}
	approval, err := pollBuildApproval(ctx, int(fd))
	if _, restore := unix.FcntlInt(fd, unix.F_SETFL, flags); restore != nil {
		clear(approval)
		return nil, errInput
	}
	return approval, err
}

func pollBuildApproval(ctx context.Context, fd int) ([]byte, error) {
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	// Reserve one byte for LF and another for detecting trailing input.
	var line [2*maxApprovalBytes + 2]byte
	defer clear(line[:])
	used := 0
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		n, err := unix.Poll(poll, 20)
		if err == unix.EINTR || (err == nil && n == 0) {
			continue
		}
		if err != nil || n != 1 || poll[0].Revents&(unix.POLLERR|unix.POLLNVAL) != 0 ||
			poll[0].Revents&(unix.POLLIN|unix.POLLHUP) == 0 {
			return nil, errInput
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		n, err = unix.Read(fd, line[used:])
		if err == unix.EINTR || err == unix.EAGAIN {
			continue
		}
		if err != nil || used+n >= len(line) {
			return nil, errInput
		}
		if n == 0 {
			if used == 0 || line[used-1] != '\n' {
				return nil, errInput
			}
			decoded := make([]byte, (used-1)/2)
			if _, err := hex.Decode(decoded, line[:used-1]); err != nil {
				clear(decoded)
				return nil, errInput
			}
			return decoded, nil
		}
		if used > 0 && line[used-1] == '\n' {
			return nil, errInput
		}
		for i := used; i < used+n; i++ {
			b := line[i]
			if b == '\n' {
				if i == 0 || i%2 != 0 || i != used+n-1 {
					return nil, errInput
				}
				break
			}
			if i >= 2*maxApprovalBytes || !('0' <= b && b <= '9' || 'a' <= b && b <= 'f') {
				return nil, errInput
			}
		}
		used += n
	}
}
