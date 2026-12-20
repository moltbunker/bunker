//go:build integration && linux

package agentstore

import (
	"os"
	"os/signal"
	"syscall"
	"testing"
	"time"

	"bunker.local/node/internal/privatefs"
)

// A test executable only. Never change host time, certificate checks, Raft
// deadlines or the packaged daemon's clock for the retention exercise.
func TestStorageRetentionVoter(t *testing.T) {
	if os.Getenv("BUNKER_TEST_STORAGE") != "1" {
		t.Skip("requires disposable storage voter")
	}
	if os.Geteuid() == 0 || os.Getenv("HOME") != "/lab" || os.Getenv("TMPDIR") != "/lab" || !privatefs.RuntimeDir("/lab") {
		t.Fatal("expected a disposable unprivileged voter")
	}
	var delta time.Duration
	switch os.Getenv("BUNKER_TEST_ELAPSED") {
	case "30":
		delta = 30 * 24 * time.Hour
	case "32":
		delta = 32 * 24 * time.Hour
	default:
		t.Fatal("expected a test time")
	}
	ctx, stop := signal.NotifyContext(t.Context(), syscall.SIGTERM)
	defer stop()
	if err := serve(ctx, "/lab/conf", "/lab/db", false, func() time.Time { return time.Now().Add(delta + time.Minute) }); err != nil {
		t.Fatal("retention voter failed")
	}
}
