//go:build darwin

package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/records"
	pb "bunker.local/node/internal/rpc/controlv1"
	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"
)

// The words of a kit never reach this program. The signer shows them and
// reads them at the terminal itself, and answers with the public owner key.
// It also tells the person there why it refused, so the messages here only
// say what did not happen.
func kitCommand(p *product) *cobra.Command {
	var vault string
	root := &cobra.Command{Use: "kit make|check|restore", GroupID: groupKeys,
		Short: "Make or use your recovery kit",
		Long: "The kit is twelve words that bring your owner key back on another computer. Write them down and keep them away from this Mac. Anyone who has them can sign as you, and nobody can reset them for you.\n\n" +
			"The words are shown and typed in this terminal only, on a screen that is cleared afterwards. The signer closes within four minutes.",
		Example: "bunker kit make\tShow the kit and check it\nbunker kit check\tIs my kit still right?\nbunker kit restore\tSet up a new computer from a kit"}
	root.PersistentFlags().StringVar(&vault, "vault", "", "Your encrypted owner vault (default: ~/.bunker-owner/owner.vault)")
	_ = root.PersistentFlags().MarkHidden("vault")
	root.Args = cobra.ArbitraryArgs
	root.RunE = func(cmd *cobra.Command, args []string) error {
		if len(args) == 0 {
			return cmd.Help()
		}
		return errors.New("kit takes make, check or restore. For example: bunker kit make")
	}
	step := func(use, short, long string, action pb.RecoveryKitRequest_Action, done, failed string) *cobra.Command {
		return &cobra.Command{Use: use, Short: short, Long: long + " The signer closes within four minutes.", Args: noArgs, Example: "bunker kit " + use + "\t" + short,
			RunE: func(cmd *cobra.Command, _ []string) error {
				owner, err := p.control().kitSigner(cmd.Context(), action, vault)
				if err != nil {
					if errors.Is(err, errKitRefused) {
						return errors.New(failed)
					}
					return err
				}
				if p.json {
					return p.emit(cmd, map[string]string{"owner": owner, "kit": use})
				}
				_, err = fmt.Fprintln(cmd.OutOrStdout(), done)
				return err
			}}
	}
	root.AddCommand(
		step("make", "Show the kit and check it",
			"Shows the twelve words after your passphrase, then asks for three of them to check that you wrote them down. You can run it again whenever you want to see the words.",
			pb.RecoveryKitRequest_ACTION_MAKE, "Keep the kit away from this Mac. On another computer: bunker kit restore",
			"the kit was not checked. Nothing was changed"),
		step("check", "Is my kit still right?",
			"Asks for your passphrase and the twelve words, and says whether they are the kit for the owner key on this Mac.",
			pb.RecoveryKitRequest_ACTION_CHECK, "Your kit brings this owner key back.",
			"the kit is not confirmed"),
		step("restore", "Set up a new computer from a kit",
			"Asks for the twelve words and a new passphrase, and puts your owner key on this Mac. It only works on a computer that has no owner key yet.",
			pb.RecoveryKitRequest_ACTION_RESTORE, "Your owner key is back on this Mac. Next: bunker setup",
			"the restore was not confirmed. Check the owner key before trying again"))
	return root
}

var errKitRefused = errors.New("the signer refused")

// The device number narrows the daemon's own inspection of our authenticated
// process. Neither a terminal path nor the kit travels on the control socket.
func (c agentControl) kitSigner(ctx context.Context, action pb.RecoveryKitRequest_Action, selection string) (string, error) {
	fd := int(os.Stdin.Fd())
	var st unix.Stat_t
	_, termErr := unix.IoctlGetTermios(fd, ioctlGetTermios)
	fg, fgErr := unix.IoctlGetInt(fd, unix.TIOCGPGRP)
	flags, flagErr := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	if fd != 0 || termErr != nil || fgErr != nil || fg != unix.Getpgrp() || flagErr != nil || flags&unix.O_ACCMODE != unix.O_RDWR ||
		unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFCHR || st.Uid != uint32(os.Geteuid()) {
		return "", errors.New("the recovery kit needs your foreground terminal. Its words are shown and typed there")
	}
	if selection == "" && c.dir != defaultProfile() {
		home, err := os.UserHomeDir()
		if err != nil || !filepath.IsAbs(home) {
			return "", errors.New("choose your owner vault with --vault")
		}
		selection = filepath.Join(home, ".bunker-owner", "owner.vault")
	}
	if selection != "" {
		path, err := filepath.Abs(selection)
		if err != nil || filepath.Base(path) != "owner.vault" {
			return "", errors.New("select an owner.vault file in its own private folder")
		}
		selection = path
	}
	if err := c.ensure(ctx); err != nil {
		return "", err
	}
	var owner string
	err := c.call(ctx, func(ctx context.Context, client *api.Client) error {
		status, err := client.GetStatus(ctx, &pb.StatusRequest{Header: client.Header("")})
		if err != nil {
			return err
		}
		q := &pb.RecoveryKitRequest{Header: client.Header(""), Generation: status.Generation, Action: action, TerminalDevice: uint32(st.Rdev), Selection: selection}
		r, err := client.RecoveryKit(ctx, q)
		if err != nil {
			return err
		}
		if r.GetRequestId() != q.Header.RequestId || !records.ValidIssuer(r.GetOwner()) {
			return errKitRefused
		}
		owner = hex.EncodeToString(r.Owner)
		return nil
	})
	switch {
	case errors.Is(err, errNoAgents):
		return "", errors.New("this node cannot request a recovery kit. Restart it with the updated Bunker app")
	case errors.Is(err, errAgentState), errors.Is(err, context.Canceled):
		return "", errKitRefused
	case errors.Is(err, context.DeadlineExceeded):
		return "", errors.New("the four-minute recovery window ended. Check your owner key before trying again")
	}
	return owner, err
}
