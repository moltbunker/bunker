//go:build !darwin || !arm64 || !cgo || !builder_vm

package main

import (
	"bunker.local/node/internal/build"
	"bunker.local/node/internal/profile"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/storage"
	"context"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func qualifyStoppedPaper(context.Context, *profile.Profile, *storage.Store, *build.VerifiedPaper, *v1.ApplyPaperBuildRequest, *v1.PaperBuildResult) error {
	return status.Error(codes.Unimplemented, "builder unavailable")
}
