//go:build darwin && arm64 && cgo

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/identity"
	"bunker.local/node/internal/privatefs"
	"bunker.local/node/internal/records"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"golang.org/x/sys/unix"
)

// A restore can create only the standard owner folder, never a hierarchy.
// A custom parent must already exist and satisfy the same private checks.
func recoveryDirectory(dir string) bool {
	if privatefs.RuntimeDir(dir) {
		return true
	}
	if filepath.Base(dir) != ".bunker-owner" {
		return false
	}
	parent, err := privatefs.OpenDir(filepath.Dir(dir))
	if err != nil {
		return false
	}
	defer unix.Close(parent)
	var st unix.Stat_t
	return unix.Fstat(parent, &st) == nil && st.Uid == uint32(os.Geteuid()) && st.Mode&0022 == 0 &&
		unix.Mkdirat(parent, ".bunker-owner", 0700) == nil && privatefs.RuntimeDir(dir)
}

func (s *ownerService) recoveryTarget(req *v1.RecoveryKitRequest) (string, string, os.FileInfo, error) {
	path, err := s.ownerPath(req.Selection, true)
	if err != nil {
		return "", "", nil, err
	}
	switch req.Action {
	case v1.RecoveryKitRequest_ACTION_MAKE, v1.RecoveryKitRequest_ACTION_CHECK:
		file, ok := ownerFile(path)
		if !ok {
			return "", "", nil, api.ErrOwnerRefused
		}
		action := "kit-check"
		if req.Action == v1.RecoveryKitRequest_ACTION_MAKE {
			action = "kit-make"
		}
		return path, action, file, nil
	case v1.RecoveryKitRequest_ACTION_RESTORE:
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) && recoveryDirectory(filepath.Dir(path)) {
			return path, "kit-restore", nil, nil
		}
	}
	return "", "", nil, api.ErrOwnerRefused
}

// The signed helper execs its own pinned authority with the verified terminal
// as fd 0. No prompts, words or passphrases pass through a pipe or the RPC.
func (s *ownerService) Recover(ctx context.Context, req *v1.RecoveryKitRequest, term *os.File) ([32]byte, error) {
	var zero [32]byte
	if !s.busy.TryLock() {
		return zero, api.ErrAgentBusy
	}
	defer s.busy.Unlock()
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	tool, err := pinnedSibling(ctx, "bunker-owner", macOwnerPin)
	if err != nil {
		return zero, err
	}
	before, err := unix.IoctlGetTermios(int(term.Fd()), unix.TIOCGETA)
	if err != nil {
		return zero, api.ErrOwnerRefused
	}
	path, action, file, err := s.recoveryTarget(req)
	if err != nil {
		return zero, err
	}
	// Leave room inside the four-minute call to reap a stopped authority and
	// restore terminal state even if the signer could not run its own cleanup.
	ctx, cancel := context.WithTimeout(ctx, 230*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, tool, action, path)
	var output ownerOutput
	cmd.Env, cmd.Dir, cmd.Stdin, cmd.Stdout = []string{}, "/", term, &output
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 3 * time.Second
	if err := cmd.Run(); err != nil {
		if cmd.ProcessState != nil && !cmd.ProcessState.Exited() {
			fd := int(term.Fd())
			_ = unix.IoctlSetTermios(fd, unix.TIOCSETAF, before)
			if unix.SetNonblock(fd, true) == nil {
				_, _ = unix.Write(fd, []byte("\x1b[2J\x1b[H\x1b[?1049l"))
			}
		}
		return zero, api.ErrOwnerRefused
	}
	raw, err := identity.DecodeApproval(output.buf.Bytes())
	after, ok := ownerFile(path)
	if err != nil || !records.ValidIssuer(raw) || ctx.Err() != nil || !ok || (file != nil && !os.SameFile(file, after)) {
		return zero, api.ErrOwnerRefused
	}
	return [32]byte(raw), nil
}
