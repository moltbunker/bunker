//go:build bunker_fixture && darwin && cgo

package main

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	worker "bunker.local/node/internal/runtime"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/settings"
)

type fixtureOptions struct {
	dir     string
	control *os.Root
	paper   *worker.PaperFixture
}

func (f *fixtureOptions) flags(c *cobra.Command) {
	c.Flags().StringVar(&f.dir, "fixture-control", "", "Private directory for the three desktop test triggers")
}

func (o *runOptions) prepareFixture(ctx context.Context, l *settings.Limits, profile string) (func(), error) {
	f := &o.fixture
	real, err := filepath.EvalSymlinks(f.dir)
	if !o.desktopLifecycle || o.owner != "" || o.authorityNetwork != "" || o.network != "" || o.paperPin != "" ||
		err != nil || !filepath.IsAbs(f.dir) || real != f.dir || profile == real {
		return nil, errProfile
	}
	root, err := os.OpenRoot(real)
	if err != nil {
		return nil, errProfile
	}
	st, err := root.Stat(".")
	if err != nil || st.Mode() != os.ModeDir|0o700 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		root.Close()
		return nil, errProfile
	}
	paper, err := worker.NewPaperFixture(ctx, real)
	if err != nil {
		root.Close()
		return nil, err
	}
	f.control, f.paper = root, paper
	*l = settings.Limits{MaxJobs: 1, MemoryBytes: 512 << 20, StorageBytes: 128 << 20, ShutdownMS: l.ShutdownMS}
	return func() { paper.Close(); root.Close() }, nil
}

func (f fixtureOptions) marker(name string) (bool, error) {
	st, err := f.control.Lstat(name)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0o022 != 0 || st.Size() != 0 {
		return false, errProfile
	}
	sys := st.Sys().(*syscall.Stat_t)
	if sys.Nlink != 1 || sys.Uid != uint32(os.Geteuid()) {
		return false, errProfile
	}
	return true, nil
}

func (f fixtureOptions) start(ctx context.Context, capacity *scheduler.Scheduler, log *slog.Logger) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		check := time.NewTicker(50 * time.Millisecond)
		defer check.Stop()
		for i := 1; i <= 3; i++ {
			if err := f.once(ctx, capacity, check, strconv.Itoa(i)); err != nil {
				if ctx.Err() == nil {
					log.ErrorContext(ctx, "desktop_fixture_failed", slog.Int("job", i))
				}
				return
			}
		}
	}()
	return done
}

func (f fixtureOptions) once(ctx context.Context, capacity *scheduler.Scheduler, check *time.Ticker, n string) error {
	if done, err := f.marker("done-" + n); err != nil || done {
		return err
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-check.C:
		}
		start, err := f.marker("start-" + n)
		if err != nil {
			return err
		}
		if start {
			break
		}
	}
	if err := capacity.Update(scheduler.Sample{
		ObservedAt: time.Now(), PowerKnown: true, PressureKnown: true, SleepKnown: true,
		FreeDiskBytes: 1 << 30, FreeMemoryBytes: 1 << 30,
	}); err != nil {
		return err
	}
	if err := f.paper.Run(ctx, capacity, "desktop-"+n); err != nil {
		return err
	}
	if stats := capacity.Stats(); stats.ActiveJobs != 0 || stats.MemoryBytes != 0 || stats.StorageBytes != 0 {
		return errShutdown
	}
	file, err := f.control.OpenFile("done-"+n, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	return file.Close()
}
