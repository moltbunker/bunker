// Package buildinfo reports local executable compatibility without starting a node.
package buildinfo

import (
	"fmt"
	"runtime"

	"github.com/spf13/cobra"
)

const Version = "0.1.0-dev"

// Command provides the same diagnostics for each executable, including offline use.
func Command(name, summary string) *cobra.Command {
	cmd := &cobra.Command{
		Use: name, Short: summary, Version: Version,
		SilenceErrors: true, SilenceUsage: true,
		Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, args []string) error {
			return c.Help()
		},
	}
	cmd.CompletionOptions.DisableDefaultCmd = true
	cmd.AddCommand(&cobra.Command{
		Use: "version", Short: "Print local build and platform", Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, args []string) error {
			_, err := fmt.Fprintf(c.OutOrStdout(), "%s %s %s/%s %s\n", name, Version, runtime.GOOS, runtime.GOARCH, runtime.Version())
			return err
		},
	})
	return cmd
}
