//go:build !linux && (!darwin || !cgo)

package api

import "context"

func reportFolders(string) []string                        { return nil }
func reportRecords(context.Context, string) []reportRecord { return nil }
