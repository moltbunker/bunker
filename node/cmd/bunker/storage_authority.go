//go:build darwin || linux

package main

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"

	"bunker.local/node/internal/agentdata"
	"bunker.local/node/internal/privatefs"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/storageauth"
	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"
)

// A packaged CLI selects its pinned sibling. No action accepts an executable
// path from a request, the environment or the daemon.
var storageSigner func(context.Context, []string) (*exec.Cmd, error)

var errStorageSigner = errors.New("the owner signer did not confirm storage access")

func storageTerminal(cmd *cobra.Command) (*os.File, *unix.Termios, error) {
	in, ok := cmd.InOrStdin().(*os.File)
	saved, termErr := unix.IoctlGetTermios(0, ioctlGetTermios)
	group, groupErr := unix.IoctlGetInt(0, unix.TIOCGPGRP)
	flags, flagErr := unix.FcntlInt(0, unix.F_GETFL, 0)
	var st unix.Stat_t
	if !ok || in.Fd() != 0 || termErr != nil || groupErr != nil || group != unix.Getpgrp() ||
		flagErr != nil || flags&unix.O_ACCMODE != unix.O_RDWR || unix.Fstat(0, &st) != nil ||
		st.Mode&unix.S_IFMT != unix.S_IFCHR || st.Uid != uint32(os.Geteuid()) {
		return nil, nil, errors.New("storage access requires your foreground terminal")
	}
	return in, saved, nil
}

// Both storage operations require the owner's foreground terminal even
// when --yes is set. The authority owns all prompts and private input.
func storageAnswer(cmd *cobra.Command, vault string, owner, agent [32]byte, reply []byte, grant ...string) (int, error) {
	if storageSigner == nil || !records.ValidIssuer(owner[:]) || agent == [32]byte{} {
		return 0, errStorageSigner
	}
	in, saved, err := storageTerminal(cmd)
	if err != nil {
		return 0, err
	}
	if vault == "" {
		home, err := os.UserHomeDir()
		if err != nil || !filepath.IsAbs(home) {
			return 0, errStorageSigner
		}
		vault = filepath.Join(home, ".bunker-owner", "owner.vault")
	}
	path, err := filepath.Abs(vault)
	if err != nil || filepath.Base(path) != "owner.vault" || !privatefs.RuntimeDir(filepath.Dir(path)) {
		return 0, errors.New("select an owner.vault in its own private directory with --vault")
	}
	pin, id := hex.EncodeToString(owner[:]), hex.EncodeToString(agent[:])
	args := []string{"storage-access", path, pin, id}
	if len(grant) != 0 {
		args = append([]string{"approve-data", path, pin, "wasm", id}, grant...)
	}
	ctx, cancel := context.WithTimeout(cmd.Context(), 4*time.Minute)
	defer cancel()
	child, err := storageSigner(ctx, args)
	if err != nil {
		return 0, errStorageSigner
	}
	for _, f := range child.ExtraFiles {
		defer f.Close()
	}
	child.Dir, child.Env, child.Stdin = "/", []string{}, in
	out, err := child.StdoutPipe()
	if err != nil {
		return 0, errStorageSigner
	}
	defer out.Close()
	if child.Start() != nil {
		return 0, errStorageSigner
	}
	// Avoid string conversions and the unbounded buffers of Output().
	// One byte of space beyond the protocol maximum detects extra data.
	n, readErr := io.ReadFull(out, reply)
	if !errors.Is(readErr, io.ErrUnexpectedEOF) {
		cancel()
	}
	if child.Wait() != nil || ctx.Err() != nil {
		_ = unix.IoctlSetTermios(0, ioctlSetTermios, saved)
		return 0, errStorageSigner
	}
	return n, nil
}

func storageAuthority(cmd *cobra.Command, vault string, owner, agent [32]byte) (*storageauth.Access, error) {
	var buf [storageauth.MaxReply + 1]byte
	defer clear(buf[:])
	n, err := storageAnswer(cmd, vault, owner, agent, buf[:])
	if err != nil {
		return nil, err
	}
	return storageauth.Consume(buf[:n], owner, agent)
}

func storageGrant(cmd *cobra.Command, vault string, owner, agent [32]byte, epoch, issued uint64, holders string) ([]byte, error) {
	if epoch == 0 || issued == 0 || holders == "" || len(holders) > 64*agentdata.MaxHolders {
		return nil, errStorageSigner
	}
	var buf [2*agentdata.MaxReply + 2]byte
	defer clear(buf[:])
	n, err := storageAnswer(cmd, vault, owner, agent, buf[:], strconv.FormatUint(epoch, 10), strconv.FormatUint(issued, 10), holders)
	if err != nil {
		return nil, err
	}
	if n < 3 || buf[n-1] != '\n' || n%2 == 0 {
		return nil, errStorageSigner
	}
	raw := make([]byte, n/2)
	if _, err = hex.Decode(raw, buf[:n-1]); err != nil {
		return nil, errStorageSigner
	}
	signed, wraps, err := agentdata.Split(raw)
	if err != nil {
		return nil, errStorageSigner
	}
	r, _, err := agentdata.Verify(signed, owner)
	if err != nil || r.Agent != agent || r.Network != "wasm" || r.Epoch != epoch ||
		uint64(r.Issued) != issued || len(wraps) != len(r.Holders) || agentdata.HolderArg(r.Holders) != holders {
		return nil, errStorageSigner
	}
	return raw, nil
}
