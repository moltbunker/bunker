//go:build !darwin || !cgo

package workflow

import "os"

// The private connector boundary is qualified only on Apple silicon with
// native descriptor checks. Never silently omit the local trust checks.
func privateFile(*os.File) bool    { return false }
func privateDirectory(string) bool { return false }
func peerOwned(int) bool           { return false }
