package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"bunker.local/node/internal/profile"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/storage"
	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"
)

var (
	errPrefetchArgs    = errors.New("expected exact release and reservation pins for one stopped provider")
	errPrefetch        = errors.New("staging decision unavailable")
	errPrefetchOutcome = errors.New("staging withdrawal outcome uncertain")
)

type prefetchOptions struct {
	paperOptions
	retire                                                     bool
	certificate                                                string
	signed                                                     []byte
	dir, provider, requester, receipt, deployment, lease, slot string
}

func inspectStagingCommand() *cobra.Command {
	o := new(prefetchOptions)
	cmd := &cobra.Command{
		Use: "inspect-staging", Short: "Inspect a staged reservation and recover its local receipt hash",
		Long: "Inspect one reservation before this provider signs any readiness or retention claim. Requires the original public release and exact provider, requester, deployment, slot and lease. Only a cleanly stopped provider can inspect its own unexpired reservation. The command never contacts the requester or changes any reservation.",
		RunE: o.inspect,
	}
	o.bind(cmd)
	return cmd
}

func releaseStagingCommand() *cobra.Command {
	o := new(prefetchOptions)
	cmd := &cobra.Command{
		Use: "release-staging", Short: "Withdraw one staged reservation before signing readiness or retention",
		Long: "Release exactly one signed slot 2 or 3 reservation on this stopped provider. Supply the trusted public release chain and receipt SHA-256 from inspect-staging or reserve-placement. Only an unexpired hold with an intact record that no proof was issued is eligible. The slot stays fenced for this generation. This command never contacts the requester or removes artifacts.",
		RunE: o.withdraw,
	}
	o.bind(cmd)
	bind := paperFlags(cmd, "", errPrefetchArgs)
	bind("receipt-sha256", &o.receipt, 64, "SHA-256 of this slot's signed receipt in lowercase hex")
	return cmd
}

func retirementCommand(inspect bool) *cobra.Command {
	o := &prefetchOptions{retire: true}
	cmd := &cobra.Command{
		Use: "retire-staging", Short: "Apply an owner retirement and free one stopped provider's reservation",
		Long: "Permanently revoke the exact unactivated release on this profile. Release only the named unexpired reservation, including one that signed readiness or retention. Slot one also cancels the local deployment intent. Each other provider requires its own operator decision.",
		RunE: o.withdraw,
	}
	if inspect {
		cmd.Use = "inspect-retirement"
		cmd.Short = "Check the owner's retirement decision and recover the local receipt hash"
		cmd.Long = "Inspect a single unexpired reservation under its release retirement certificate. This checks eligibility without revoking the local release, cancelling a deployment or changing the reservation."
		cmd.RunE = o.inspect
	}
	o.bind(cmd)
	bind := paperFlags(cmd, "", errPrefetchArgs)
	bind("retirement", &o.certificate, release.MaxRetirement*2, "Signed retire-release record in lowercase hex")
	if !inspect {
		bind("receipt-sha256", &o.receipt, 64, "SHA-256 of this slot's signed receipt in lowercase hex")
	}
	return cmd
}

func (o *prefetchOptions) bind(cmd *cobra.Command) {
	cmd.Args = func(_ *cobra.Command, args []string) error {
		if len(args) != 0 {
			return errPrefetchArgs
		}
		return nil
	}
	cmd.SetFlagErrorFunc(func(*cobra.Command, error) error { return errPrefetchArgs })
	bind := paperFlags(cmd, "", errPrefetchArgs)
	o.releaseFlags(bind)
	bind("profile", &o.dir, unix.PathMax-1, "Absolute path to the stopped provider profile")
	bind("provider", &o.provider, 64, "Local provider public key in lowercase hex")
	bind("requester", &o.requester, 64, "Expected requester public key in lowercase hex")
	bind("deployment", &o.deployment, 36, "Expected deployment ID")
	bind("lease", &o.lease, 128, "Expected lease ID")
	slots := "Remote slot number (2 or 3)"
	if o.retire {
		slots = "Hybrid slot (1) or remote slot (2 or 3)"
	}
	bind("slot", &o.slot, 1, slots)
}

func (o *prefetchOptions) inspect(cmd *cobra.Command, _ []string) error {
	var status storage.PrefetchStatus
	err := o.withProfile(cmd.Context(), func(ctx context.Context, dir string, v release.Verified, pin storage.PrefetchPin) error {
		var err error
		if o.retire {
			status, err = storage.InspectRetirement(ctx, dir, v, pin, o.signed)
		} else {
			status, err = storage.InspectPrefetch(ctx, dir, v, pin)
		}
		if err != nil {
			return errPrefetch
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, errPrefetchOutcome) {
			return errPrefetch
		}
		return err
	}
	if err := json.NewEncoder(cmd.OutOrStdout()).Encode(struct {
		Receipt  string `json:"receipt_sha256"`
		Released bool   `json:"released"`
		Start    int64  `json:"starts_ms,string"`
	}{hex.EncodeToString(status.Receipt[:]), status.Released, status.StartsMS}); err != nil {
		return errCheckOutput
	}
	return nil
}

func (o *prefetchOptions) withdraw(cmd *cobra.Command, _ []string) error {
	var receipt [32]byte
	if !readerDigest(o.receipt, &receipt) {
		return errPrefetchArgs
	}
	var replay bool
	err := o.withProfile(cmd.Context(), func(ctx context.Context, dir string, v release.Verified, pin storage.PrefetchPin) error {
		var err error
		pin.Receipt = receipt
		if o.retire {
			replay, err = storage.RetireStaging(ctx, dir, v, pin, o.signed)
		} else {
			replay, err = storage.ReleasePrefetch(ctx, dir, v, pin)
		}
		if errors.Is(err, storage.ErrLeaseCommit) {
			return errPrefetchOutcome
		}
		if err != nil {
			return errPrefetch
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err := json.NewEncoder(cmd.OutOrStdout()).Encode(struct {
		Receipt  string `json:"receipt_sha256"`
		Released bool   `json:"released"`
		Replay   bool   `json:"already_released"`
		Retired  bool   `json:"retired,omitempty"`
	}{o.receipt, true, replay, o.retire}); err != nil {
		return errPrefetchOutcome
	}
	return nil
}

func (o *prefetchOptions) withProfile(parent context.Context, operate func(context.Context, string, release.Verified, storage.PrefetchPin) error) (result error) {
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	if o.retire {
		signed, err := hex.DecodeString(o.certificate)
		if err != nil || len(signed) == 0 || len(signed) > release.MaxRetirement || hex.EncodeToString(signed) != o.certificate {
			return errPrefetchArgs
		}
		o.signed = signed
	}
	pin := storage.PrefetchPin{Deployment: o.deployment, Lease: o.lease, Slot: uint32(stageNumber(o.slot))}
	if !filepath.IsAbs(o.dir) || filepath.Clean(o.dir) != o.dir || o.dir == "/" ||
		len(o.deployment) != 36 || o.lease == "" || (o.slot != "2" && o.slot != "3" && !(o.retire && o.slot == "1")) ||
		!readerDigest(o.provider, &pin.Provider) || !records.ValidIssuer(pin.Provider[:]) ||
		!readerDigest(o.requester, &pin.Requester) || !records.ValidIssuer(pin.Requester[:]) ||
		(pin.Provider == pin.Requester) != (o.slot == "1") {
		return errPrefetchArgs
	}
	verified, err := o.verifyRelease(ctx, "research")
	if err != nil || verified.release.Pin().Owner == pin.Provider || verified.release.Pin().Owner == pin.Requester {
		return errPrefetchArgs
	}
	before, err := os.Lstat(o.dir)
	if err != nil || before.Mode() != os.ModeDir|0700 {
		return errProfile
	}
	p, err := profile.OpenExisting(o.dir)
	if errors.Is(err, profile.ErrLocked) {
		return profile.ErrLocked
	}
	if err != nil {
		return errProfile
	}
	defer func() {
		if err := p.Close(); err != nil {
			result = errPrefetchOutcome
		}
	}()
	identical := func() bool {
		current, err := os.Lstat(p.Dir())
		return err == nil && os.SameFile(before, current) && current.Mode() == os.ModeDir|0700
	}
	if !identical() {
		return errProfile
	}
	result = operate(ctx, p.Dir(), verified.release, pin)
	if !identical() {
		return errPrefetchOutcome
	}
	return result
}
