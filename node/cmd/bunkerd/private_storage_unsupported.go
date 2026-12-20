//go:build (!darwin || !cgo) && !linux

package main

import (
	"bunker.local/node/internal/api"
	"github.com/spf13/cobra"
)

func storageNodeCommand() *cobra.Command {
	return &cobra.Command{Use: "storage-node", Hidden: true, RunE: func(*cobra.Command, []string) error { return errStorage }}
}
func configureStorage(*api.Config, string, string) (func(), error) { return nil, errStorage }
