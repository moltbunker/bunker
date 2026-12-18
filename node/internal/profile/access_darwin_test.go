//go:build darwin && arm64 && cgo

package profile

import (
	"context"
	"os/exec"
	"testing"
	"time"
)

func chmod(t *testing.T, args ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/chmod", args...)
	cmd.Env = []string{"LC_ALL=C"}
	must(t, cmd.Run())
}

// grantOthers adds an access entry that the mode does not show.
func grantOthers(t *testing.T, target string) {
	t.Helper()
	chmod(t, "+a", "everyone allow read", target)
}

func clearGrant(t *testing.T, target string) {
	t.Helper()
	chmod(t, "-N", target)
}
