//go:build !cgo

package runtime

import (
	"context"
	"os"
	"os/exec"
)

func MaybeEnterLauncher() {
	if len(os.Args) > 1 && os.Args[1] == "--bunker-private-darwin-launcher" {
		os.Exit(126)
	}
}
func validLauncherFiles(*exec.Cmd, bool) bool                            { return false }
func isolatedCommand(context.Context, string, string) (*exec.Cmd, error) { return nil, ErrIsolation }
func privateFile(*os.File) bool                                          { return false }
func privateDir(string) bool                                             { return false }
func (workerImage) stageMatches(string, os.FileInfo, bool) bool          { return false }
