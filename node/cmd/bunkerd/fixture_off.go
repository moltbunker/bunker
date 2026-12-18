//go:build !bunker_fixture || !darwin || !cgo

package main

import (
	"context"
	"log/slog"

	"github.com/spf13/cobra"

	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/settings"
)

type fixtureOptions struct{}

func (fixtureOptions) flags(*cobra.Command) {}

func (*runOptions) prepareFixture(context.Context, *settings.Limits, string) (func(), error) {
	return nil, nil
}

func (fixtureOptions) start(context.Context, *scheduler.Scheduler, *slog.Logger) <-chan struct{} {
	return nil
}
