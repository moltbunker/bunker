//go:build darwin && arm64 && cgo && builder_vm

package main

import (
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"time"

	"bunker.local/node/internal/build"
	"bunker.local/node/internal/monitor"
	"bunker.local/node/internal/profile"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/storage"
	"github.com/spf13/cobra"
)

func init() { build.EnterBuilderChild() }

func qualifyBuild(cmd *cobra.Command, paper *build.VerifiedPaper, dir, workspace, output string, media build.CompilerMedia) error {
	ctx, cancel := context.WithTimeout(cmd.Context(), 7*time.Minute)
	defer cancel()
	var result build.LocalResult
	err := withBuildProfile(ctx, dir, func(p *profile.Profile, db *storage.Store) error {
		limits := p.Settings().Limits
		if limits.MaxJobs < 1 || limits.MemoryBytes < 4<<30 || limits.StorageBytes < 512<<20 {
			return errors.New("builder requires custom node.toml limits of at least one job, 4 GiB memory and 512 MiB storage")
		}
		capacity, err := scheduler.New(limits)
		if err != nil || monitor.SampleOnce(ctx, p.Dir(), capacity) != nil {
			return errors.New("builder requires current Mac capacity and power readings")
		}
		live, stop := context.WithCancel(ctx)
		done := monitor.Start(live, p.Dir(), capacity, slog.New(slog.DiscardHandler))
		defer func() { stop(); <-done }()
		result, err = paper.Qualify(live, db, buildClock{}, build.Qualification{
			Profile: p.Dir(), Workspace: workspace, Output: output, Media: media, Capacity: capacity,
		})
		if err == nil {
			return nil
		}
		if errors.Is(err, build.ErrConsumed) {
			return errors.New("build attempt already spent. No replacement ticket was issued")
		}
		var stage *build.QualificationError
		if errors.As(err, &stage) {
			return stage
		}
		return errBuildHead
	})
	if err != nil {
		return err
	}
	return writeBuildOutput(cmd, struct {
		Kind      string `json:"kind"`
		Directory string `json:"directory"`
		Component string `json:"component_sha256"`
		Record    string `json:"record_sha256"`
	}{"local-unsigned", filepath.Base(result.Directory), buildHex(result.Component), buildHex(result.Record)})
}
