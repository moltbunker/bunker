package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"bunker.local/node/internal/buildinfo"
	"bunker.local/node/internal/profile"
	worker "bunker.local/node/internal/runtime"
)

func main() {
	worker.MaybeEnterLauncher()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	root := buildinfo.Command("bunkerd", "Run a local Bunker node")
	root.AddCommand(runCommand(), watchCommand(), checkProviderCommand(), checkUpdateCommand(), inspectStagingCommand(), releaseStagingCommand(), retirementCommand(true), retirementCommand(false))
	root.AddCommand(platformCommands()...)
	root.AddCommand(storageNodeCommand())
	root.AddCommand(walletSimulationCommand(), localCheckerCommand())
	limits := providerLimitsCommand()
	if profile.ManagedLimitsSupported {
		root.AddCommand(limits, providerControlCommand(), readerControlCommand(), paperControlCommand())
	}
	selected, err := root.ExecuteContextC(ctx)
	stop()
	if err != nil {
		// Cobra and filesystem errors can contain arguments, paths or settings.
		if selected == limits {
			fmt.Fprintln(os.Stderr, limitsFailure(err))
			os.Exit(1)
		}
		slog.New(slog.NewJSONHandler(os.Stderr, nil)).Error("failed", "reason", failureReason(err))
		os.Exit(1)
	}
}
