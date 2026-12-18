package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"time"

	"bunker.local/node/internal/monitor"
	"bunker.local/node/internal/profile"
	"bunker.local/node/internal/provider"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/runtime"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/settings"
	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"
)

var (
	errCheckArgs      = errors.New("invalid provider check arguments")
	errCheckCapacity  = errors.New("insufficient paper provider capacity")
	errCheckTelemetry = errors.New("incomplete host telemetry")
	errCheckOutput    = errors.New("provider check output unavailable")
)

func checkProviderCommand() *cobra.Command {
	var dir, workerPin, validatorPin string
	var bundle bool
	cmd := &cobra.Command{
		Use:   "check-provider",
		Short: "Check paper-index capacity for a stopped profile or the Apple silicon bundle",
		Long: "Run the pinned validator and worker against the installed public reference. " +
			"Choose a stopped --profile or use --bundle to test a temporary budget of " +
			"4 jobs, 2 GiB memory, 512 MiB storage and 1 MiB/s on an Apple silicon Mac. " +
			"This local check opens no network, grants no permissions and reserves no lease.",
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) != 0 || bundle == (dir != "") {
				return errCheckArgs
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, cancel := context.WithTimeout(cmd.Context(), 15*time.Second)
			defer cancel()
			var lease settings.Limits
			var err error
			if bundle {
				lease, err = checkBundledProvider(ctx, workerPin, validatorPin)
			} else {
				lease, err = checkProvider(ctx, dir, workerPin, validatorPin, nil)
			}
			if err != nil {
				return err
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			// Publish only the fixed result and the final admission ceiling.
			// No profile lock remains held while writing to the caller.
			err = json.NewEncoder(cmd.OutOrStdout()).Encode(struct {
				Check                 string `json:"check"`
				InstallationVerified  bool   `json:"installation_verified"`
				NetworkEnabled        bool   `json:"network_enabled"`
				PermissionsGranted    bool   `json:"permissions_granted"`
				Jobs                  uint32 `json:"lease_jobs"`
				MemoryBytes           uint64 `json:"lease_memory_bytes,string"`
				StorageBytes          uint64 `json:"lease_storage_bytes,string"`
				TrafficBytesPerSecond uint64 `json:"lease_traffic_bytes_per_second,string"`
			}{
				Check: "paper-index", InstallationVerified: true,
				Jobs: lease.MaxJobs, MemoryBytes: lease.MemoryBytes,
				StorageBytes: lease.StorageBytes, TrafficBytesPerSecond: lease.TrafficBytesPerSecond,
			})
			if err != nil {
				return errCheckOutput
			}
			return nil
		},
	}
	cmd.SetFlagErrorFunc(func(*cobra.Command, error) error { return errCheckArgs })
	bind := func(name string, target *string, usage string) {
		cmd.Flags().Func(name, usage, func(value string) error {
			if value == "" || *target != "" {
				return errCheckArgs
			}
			*target = value
			return nil
		})
	}
	cmd.Flags().BoolFunc("bundle", "Check the packaged Mac tools without opening a profile", func(value string) error {
		if bundle || value != "true" {
			return errCheckArgs
		}
		bundle = true
		return nil
	})
	bind("profile", &dir, "Existing private profile directory, absolute path (unless using --bundle)")
	bind("paper-worker-sha256", &workerPin, "Independently verified worker SHA-256 in lowercase hex (required)")
	bind("paper-validator-sha256", &validatorPin, "Independently verified validator SHA-256 in lowercase hex (required)")
	return cmd
}

func validProviderPins(workerPin, validatorPin string) bool {
	var worker, validator [32]byte
	return readerDigest(workerPin, &worker) && readerDigest(validatorPin, &validator) && worker != validator
}

type providerCheck struct {
	dir    string
	before os.FileInfo
	bundle bool
}

func (c providerCheck) unchanged() bool {
	current, err := os.Lstat(c.dir)
	return err == nil && os.SameFile(c.before, current) && current.Mode() == os.ModeDir|0700
}

// Launchers remove their own files. Remove only our original empty
// directory, even if a restrictive umask made it unusable for the check.
func (c providerCheck) removeScratch() bool {
	if !c.bundle {
		return false
	}
	current, err := os.Lstat(c.dir)
	return err == nil && os.SameFile(c.before, current) && unix.Rmdir(c.dir) == nil
}

func checkBundledProvider(ctx context.Context, workerPin, validatorPin string) (lease settings.Limits, result error) {
	if err := ctx.Err(); err != nil {
		return settings.Limits{}, err
	}
	if !validProviderPins(workerPin, validatorPin) {
		return settings.Limits{}, errCheckArgs
	}
	if goruntime.GOOS != "darwin" || goruntime.GOARCH != "arm64" || os.Geteuid() == 0 {
		return settings.Limits{}, errPaper
	}
	dir, err := os.MkdirTemp("/private/tmp", "bunker-provider-")
	if err != nil {
		return settings.Limits{}, errPaper
	}
	before, err := os.Lstat(dir)
	if err != nil {
		return settings.Limits{}, errShutdown
	}
	check := providerCheck{dir: dir, before: before, bundle: true}
	defer func() {
		if !check.removeScratch() {
			lease, result = settings.Limits{}, errShutdown
		}
	}()
	limits := settings.Limits{
		MaxJobs: 4, MemoryBytes: 2 << 30, StorageBytes: 512 << 20,
		TrafficBytesPerSecond: 1 << 20, ShutdownMS: 5000,
	}
	return check.run(ctx, limits, workerPin, validatorPin, nil)
}

func checkProvider(ctx context.Context, dir, workerPin, validatorPin string, candidate *release.Verified) (lease settings.Limits, result error) {
	if err := ctx.Err(); err != nil {
		return settings.Limits{}, err
	}
	if dir == "" || !validProviderPins(workerPin, validatorPin) {
		return settings.Limits{}, errCheckArgs
	}
	dir = strings.TrimRight(dir, "/")
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return settings.Limits{}, errProfile
	}
	// Only an existing profile is eligible. Recheck its identity under lock.
	before, err := os.Lstat(dir)
	if err != nil || !before.IsDir() {
		return settings.Limits{}, errProfile
	}
	p, err := profile.OpenExisting(dir)
	if errors.Is(err, profile.ErrLocked) {
		return settings.Limits{}, profile.ErrLocked
	}
	if err != nil {
		return settings.Limits{}, errProfile
	}
	defer func() {
		if p.Close() != nil {
			lease, result = settings.Limits{}, errShutdown
		}
	}()
	check := providerCheck{dir: p.Dir(), before: before}
	return check.run(ctx, p.Settings().Limits, workerPin, validatorPin, candidate)
}

func (c providerCheck) run(ctx context.Context, limits settings.Limits, workerPin, validatorPin string, candidate *release.Verified) (settings.Limits, error) {
	if !c.unchanged() {
		return settings.Limits{}, errProfile
	}
	// A disabled or undersized profile cannot qualify even on an idle host.
	if _, err := provider.PaperCapacity(limits); err != nil {
		return settings.Limits{}, errCheckCapacity
	}
	capacity, err := scheduler.New(limits)
	if err != nil {
		return settings.Limits{}, errProfile
	}
	sample := func() (settings.Limits, error) {
		if err := monitor.SampleOnce(ctx, c.dir, capacity); err != nil {
			if ctx.Err() != nil {
				return settings.Limits{}, ctx.Err()
			}
			return settings.Limits{}, errCheckTelemetry
		}
		free, _ := capacity.Remaining()
		available, err := provider.PaperCapacity(free)
		if err != nil || capacity.Stats().ActiveJobs != 0 {
			return settings.Limits{}, errCheckCapacity
		}
		return available, nil
	}
	if _, err := sample(); err != nil {
		return settings.Limits{}, err
	}
	var replica *runtime.PaperReplica
	var check *runtime.PaperValidator
	var reference []byte
	switch {
	case c.bundle && candidate != nil:
		return settings.Limits{}, errCheckArgs
	case c.bundle:
		replica, check, reference, err = runtime.OpenBundledPaperInstallation(ctx, c.dir, workerPin, validatorPin, capacity)
	case candidate != nil:
		replica, check, reference, err = runtime.OpenPaperReleaseInstallation(ctx, c.dir, workerPin, validatorPin, capacity, *candidate)
	default:
		replica, check, reference, err = runtime.OpenPaperInstallation(ctx, c.dir, workerPin, validatorPin, capacity)
	}
	if err == nil {
		guest, memory, _ := runtime.PaperRequirements()
		err = replica.CheckInstallation(ctx, capacity, check, guest, memory, reference)
	}
	if err == nil && candidate != nil {
		err = replica.CheckDocument(ctx, capacity, *candidate, reference)
	}
	if ctx.Err() != nil {
		return settings.Limits{}, ctx.Err()
	}
	if err != nil {
		return settings.Limits{}, errPaper
	}
	lease, err := sample()
	if !c.unchanged() {
		return settings.Limits{}, errProfile
	}
	return lease, err
}
