//go:build darwin && arm64 && cgo && builder_vm

package main

import (
	"context"
	"errors"
	"log/slog"
	"path/filepath"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/build"
	"bunker.local/node/internal/monitor"
	"bunker.local/node/internal/profile"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/storage"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func qualifyStoppedPaper(ctx context.Context, p *profile.Profile, db *storage.Store, paper *build.VerifiedPaper, q *v1.ApplyPaperBuildRequest, out *v1.PaperBuildResult) error {
	media, err := api.PaperCompilerMedia(ctx, q.Media)
	if err != nil {
		return status.Error(codes.OutOfRange, "builder media rejected")
	}
	limits := p.Settings().Limits
	if limits.MaxJobs < 1 || limits.MemoryBytes < 4<<30 || limits.StorageBytes < 512<<20 {
		return status.Error(codes.ResourceExhausted, "insufficient builder capacity")
	}
	capacity, err := scheduler.New(limits)
	if err != nil || monitor.SampleOnce(ctx, p.Dir(), capacity) != nil {
		return status.Error(codes.Unavailable, "missing builder readings")
	}
	live, stop := context.WithCancel(ctx)
	done := monitor.Start(live, p.Dir(), capacity, slog.New(slog.DiscardHandler))
	defer func() { stop(); <-done }()
	result, err := paper.Qualify(live, db, paperClock{}, build.Qualification{Profile: p.Dir(), Workspace: q.Workspace, Output: q.Output, Media: media, Capacity: capacity})
	if errors.Is(err, build.ErrConsumed) {
		return status.Error(codes.AlreadyExists, "build attempt spent")
	}
	var stage *build.QualificationError
	if errors.As(err, &stage) {
		return status.Error(codes.Aborted, stage.Error())
	}
	if err != nil {
		return status.Error(codes.PermissionDenied, "build policy rejected")
	}
	out.Directory, out.Component, out.Record = filepath.Base(result.Directory), result.Component[:], result.Record[:]
	return nil
}
