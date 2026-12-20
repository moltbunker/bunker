package main

import (
	"strconv"

	"bunker.local/node/internal/checker"
	"github.com/spf13/cobra"
)

func localCheckerCommand() *cobra.Command {
	var dir, index string
	var schedule checker.Schedule
	c := &cobra.Command{
		Use: "local-checker", Short: "Check signed WASM deployments in a disposable local EVM fleet",
		Long: "Use an empty, dedicated profile and a trusted local input pipe. The first output line contains the peer key and temporary voting address. Send one approved service hour per line. The coordinator supplies the hour and payout assignments. Each checker waits locally between observations and signs a slot only after every probe agrees. Closing the pipe discards the voting key.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			i, err := strconv.Atoi(index)
			if err != nil || strconv.Itoa(i) != index {
				return errProfile
			}
			return checker.ServeScheduled(cmd.Context(), dir, i, cmd.InOrStdin(), cmd.OutOrStdout(), schedule, nil)
		},
	}
	c.Flags().StringVar(&dir, "profile", "", "Absolute path of a fresh checker profile")
	c.Flags().StringVar(&index, "index", "", "Checker position from 0 to 2")
	c.Flags().IntVar(&schedule.Observations, "observations", 1, "Probe rounds per service hour, from 1 through 12")
	c.Flags().DurationVar(&schedule.Interval, "interval", 0, "Wait between rounds, at least 1s for repeated probes. Allow 30s per round within one hour")
	return c
}
