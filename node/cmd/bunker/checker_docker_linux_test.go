//go:build integration && linux

package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"testing"

	"bunker.local/node/internal/checker"
)

type checkerRequest struct {
	Owner, Agent, Release, Signed, Approval string
}

// The two other witnesses use the daemon's unmodified local-checker command.
// Keep this one simulated dissent inside the disposable process that signs it.
func TestDockerChecker(t *testing.T) {
	if os.Getenv("BUNKER_TEST_CHECKER") != "1" {
		t.Skip("requires isolated checker driver")
	}
	dissent := func(slot int, evidence string) string {
		if slot == 0 {
			return fmt.Sprintf("0x%x", sha256.Sum256([]byte("dissent|"+evidence)))
		}
		return evidence
	}
	if err := checker.Serve(t.Context(), "/lab/checker", 1, os.Stdin, os.Stdout, dissent); err != nil {
		t.Fatal("checker failed")
	}
}
