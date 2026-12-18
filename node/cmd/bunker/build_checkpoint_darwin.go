package main

import (
	"context"
	"errors"
	"time"

	"bunker.local/node/internal/build"
	"bunker.local/node/internal/profile"
	"bunker.local/node/internal/storage"
	"github.com/spf13/cobra"
)

var (
	errBuildProfile = errors.New("builder requires an enrolled, stopped local profile with a current database")
	errBuildClose   = errors.New("could not finish the local builder session. Check the profile and output before retrying")
	errBuildHead    = errors.New("build policy rejected. Check the enrolled controller, owner, generation, previous checkpoint and expiry")
)

// Hold the same directory lock as bunkerd. Never create an empty profile,
// bind an identity or open the owner's signing vault here.
func withBuildProfile(ctx context.Context, dir string, act func(*profile.Profile, *storage.Store) error) (err error) {
	p, err := profile.OpenExisting(dir)
	if errors.Is(err, profile.ErrLocked) {
		return profile.ErrLocked
	}
	if err != nil {
		return errBuildProfile
	}
	defer func() {
		if p.Close() != nil {
			err = errBuildClose
		}
	}()
	db, err := storage.OpenExisting(ctx, p.Dir())
	if err != nil {
		return errBuildProfile
	}
	defer func() {
		shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if db.Shutdown(shutdown) != nil {
			err = errBuildClose
		}
	}()
	return act(p, db)
}

func acceptBuildHead(cmd *cobra.Command, paper *build.VerifiedPaper, dir string) error {
	ctx, cancel := context.WithTimeout(cmd.Context(), 15*time.Second)
	defer cancel()
	err := withBuildProfile(ctx, dir, func(_ *profile.Profile, db *storage.Store) error {
		if err := paper.AcceptCheckpoint(ctx, db, buildClock{}); err != nil {
			return errBuildHead
		}
		return nil
	})
	if err != nil {
		return err
	}
	a := paper.Checkpoint()
	return writeBuildOutput(cmd, struct {
		Accepted   bool   `json:"checkpoint_accepted"`
		Generation uint64 `json:"generation,string"`
		Head       string `json:"head_sha256"`
	}{true, a.Generation, buildHex(a.Head)})
}
