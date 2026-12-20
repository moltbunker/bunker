package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"bunker.local/node/internal/identity"
	"bunker.local/node/internal/privatefs"
	"bunker.local/node/internal/records"
	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"
)

// Set by the Linux package, independently of any daemon configuration.
var linuxAuthorityPin string

func linuxDefaultVault() string {
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return ""
	}
	return filepath.Join(home, ".bunker-owner", "owner.vault")
}

var errLinuxVault = errors.New("choose an owner.vault in a private folder with mode 0700 using --vault")

func linuxOwnerVault(path string, create bool) (string, error) {
	if path == "" || filepath.Base(path) != "owner.vault" {
		return "", errLinuxVault
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return "", errLinuxVault
	}
	dir := filepath.Dir(path)
	if create {
		parent, err := privatefs.OpenDir(filepath.Dir(dir))
		if err != nil {
			return "", errLinuxVault
		}
		defer unix.Close(parent)
		if err := unix.Mkdirat(parent, filepath.Base(dir), 0700); err != nil && !errors.Is(err, unix.EEXIST) {
			return "", errLinuxVault
		}
	}
	if !privatefs.RuntimeDir(dir) {
		return "", errLinuxVault
	}
	return path, nil
}

// The authority owns all secret input and all recovery screens. Show the
// decision on the very same foreground terminal, even with redirected JSON.
// Neither --yes, a pipe, nor a background process may approve a signature.
func linuxAuthority(cmd *cobra.Command, vault, action, review string, args ...string) ([]byte, error) {
	in, ok := cmd.InOrStdin().(*os.File)
	saved, termErr := unix.IoctlGetTermios(0, ioctlGetTermios)
	group, groupErr := unix.IoctlGetInt(0, unix.TIOCGPGRP)
	flags, flagErr := unix.FcntlInt(0, unix.F_GETFL, 0)
	var st unix.Stat_t
	if !ok || in.Fd() != 0 || termErr != nil || groupErr != nil || group != unix.Getpgrp() ||
		flagErr != nil || flags&unix.O_ACCMODE != unix.O_RDWR || unix.Fstat(0, &st) != nil ||
		st.Mode&unix.S_IFMT != unix.S_IFCHR || st.Uid != uint32(os.Geteuid()) {
		return nil, errors.New("the owner signer needs your foreground terminal")
	}
	file, err := linuxPinnedTool(cmd.Context(), "bunker-authority", linuxAuthorityPin)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	path, err := linuxOwnerVault(vault, action == "setup" || action == "kit-restore")
	if err != nil {
		return nil, err
	}
	if action == "setup" {
		action = "public-key"
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			action = "init"
		}
	}
	if review != "" {
		if _, err := fmt.Fprintln(in, review); err != nil {
			return nil, errors.New("could not display the owner decision")
		}
	}
	ctx, cancel := context.WithTimeout(cmd.Context(), 4*time.Minute)
	defer cancel()
	child := exec.CommandContext(ctx, "/proc/self/fd/3", append([]string{action, path}, args...)...)
	child.ExtraFiles = []*os.File{file}
	child.Env = []string{}
	child.Stdin = in
	out, err := child.Output()
	defer clear(out)
	if err != nil {
		// In particular, SIGKILL on timeout bypasses the signer's cleanup.
		_ = unix.IoctlSetTermios(0, ioctlSetTermios, saved)
		return nil, errors.New("the owner signer did not confirm this action")
	}
	if action == "wallet-address" {
		if !bytes.HasPrefix(out, []byte("0x")) {
			return nil, errors.New("invalid wallet address from the owner signer")
		}
		out = out[2:]
	}
	raw, err := identity.DecodeApproval(out)
	if err != nil || action == "wallet-address" && len(raw) != 20 || action == "wallet-sign" && len(raw) != 65 && len(raw) != 130 {
		return nil, errors.New("invalid response from the owner signer")
	}
	return raw, nil
}

func linuxOwnerKey(cmd *cobra.Command, vault, action string) ([]byte, error) {
	owner, err := linuxAuthority(cmd, vault, action, "")
	if err != nil {
		return nil, err
	}
	if !records.ValidIssuer(owner) {
		return nil, errors.New("the signer returned an invalid owner key")
	}
	return owner, nil
}

func linuxInitializeOwner(cmd *cobra.Command, vault string) ([]byte, error) {
	return linuxOwnerKey(cmd, vault, "setup")
}

func linuxKitCommand(p *product) *cobra.Command {
	var vault string
	root := &cobra.Command{
		Use: "kit make|check|restore", GroupID: groupKeys, Short: "Make or use your recovery kit",
		Long:    "The twelve words restore your owner key. Anyone with them can sign as you. Keep them offline. The signer handles the words directly in your terminal, even with --json.",
		Example: "bunker kit make\tWrite down the words and check them\nbunker kit check\tConfirm an existing kit\nbunker kit restore\tRecover the key on a new computer",
		Args:    noArgs, RunE: func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	root.PersistentFlags().StringVar(&vault, "vault", linuxDefaultVault(), "Encrypted owner.vault in its own private folder")
	for _, step := range []struct{ name, help, done string }{
		{"make", "Show the twelve words and confirm three of them", "Keep the confirmed kit offline."},
		{"check", "Check the twelve words against this owner", "Your kit restores this owner key."},
		{"restore", "Create a new vault from the kit without replacing an existing key", "Owner key restored. Run bunker setup to start your node."},
	} {
		root.AddCommand(&cobra.Command{
			Use: step.name, Short: step.help, Args: noArgs,
			Example: "bunker kit " + step.name + "\t" + step.help,
			RunE: func(cmd *cobra.Command, _ []string) error {
				key, err := linuxOwnerKey(cmd, vault, "kit-"+step.name)
				if err != nil {
					return err
				}
				if p.json {
					return p.emit(cmd, map[string]string{"owner": hex.EncodeToString(key), "kit": step.name})
				}
				_, err = fmt.Fprintln(cmd.OutOrStdout(), step.done)
				return err
			},
		})
	}
	return root
}
