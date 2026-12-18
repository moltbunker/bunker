package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"bunker.local/node/internal/release"
	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"
)

var errUpdate = errors.New("release update rejected")

// A diagnostic may read only the operator's supplied approvals and the
// stopped installation. It never opens the routing database or a peer.
func checkUpdateCommand() *cobra.Command {
	var opts paperOptions
	var dir, current, rollback string
	cmd := &cobra.Command{
		Use: "check-update", Short: "Test a signed successor against a stopped paper-index installation",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, cancel := context.WithTimeout(cmd.Context(), 20*time.Second)
			defer cancel()
			var pin, source [32]byte
			if !readerDigest(current, &pin) || rollback != "" && !readerDigest(rollback, &source) {
				return errUpdate
			}
			in, err := opts.verifyRelease(ctx, "research")
			if err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				return errUpdate
			}
			kind, err := in.history.CheckChange(in.release, pin, source, time.Now())
			if err != nil {
				return errUpdate
			}
			if _, err := checkProvider(ctx, dir, in.worker, in.validator, &in.release); err != nil {
				return err
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			if _, err := in.history.CheckChange(in.release, pin, source, time.Now()); err != nil {
				return errUpdate
			}
			component := in.release.Component()
			err = json.NewEncoder(cmd.OutOrStdout()).Encode(struct {
				Change     release.ChangeKind `json:"change"`
				Generation uint64             `json:"generation,string"`
				Current    string             `json:"current_release_sha256"`
				Release    string             `json:"release_sha256"`
				Component  string             `json:"component_sha256"`
				Source     string             `json:"rollback_to,omitempty"`
				Routes     []string           `json:"routes_checked"`
				Activated  bool               `json:"activated"`
			}{kind, in.release.Pin().Generation, current, opts.digest, hex.EncodeToString(component[:]), rollback, []string{"search", "document"}, false})
			if err != nil {
				return errCheckOutput
			}
			return nil
		},
	}
	cmd.SetFlagErrorFunc(func(*cobra.Command, error) error { return errUpdate })
	bind := paperFlags(cmd, "", errUpdate)
	opts.flags(bind)
	bind("profile", &dir, unix.PathMax-1, "Stopped profile with the installed reference component and verified tools")
	bind("current-release", &current, 64, "Independently pinned current release SHA-256, immediately preceding the candidate")
	bind("rollback-to", &rollback, 64, "Prior release SHA-256 whose component bytes should be restored")
	return cmd
}
