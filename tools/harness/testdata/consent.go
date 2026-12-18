// This file replaces the native preflight only when compiling the isolated
// harness test daemon. It cannot grant a release or activation.
package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var fixtureNode, fixtureActor, fixtureLanguage, fixtureSource string

func harnessConsent(ctx context.Context, dir string, detail string) bool {
	work := filepath.Dir(dir)
	if ctx.Err() != nil || dir != fixtureNode || filepath.Base(dir) != "node" ||
		filepath.Dir(work) != "/private/tmp" || !strings.HasPrefix(filepath.Base(work), "bunker-package-") ||
		fixtureActor != "codex" && fixtureActor != "claude-code" {
		return false
	}
	var action string
	switch {
	case detail == fmt.Sprintf("Approve two offline builds and a sandbox test for %s?\n\nPublic %s source • route upper • zero spend\nSource SHA-256\n%s\nTest input SHA-256\n%x\nExpected reply SHA-256\n%x\n\nNo deployment or signing is included.",
		fixtureActor, fixtureLanguage, fixtureSource, sha256.Sum256([]byte("Bunker 2.0")), sha256.Sum256([]byte("BUNKER 2.0"))):
		action = "build"
	case strings.HasPrefix(detail, "Prepare a public deployment for "+fixtureActor+" on this Mac?\n\n"+fixtureLanguage+" • upper • 15 minutes • zero spend • no effects\n") &&
		regexp.MustCompile("\nComponent SHA-256\n[0-9a-f]{64}\nReceipt SHA-256\n[0-9a-f]{64}$").MatchString(detail):
		action = "deploy"
	case regexp.MustCompile("^Stop all three local replicas and recovery for " + fixtureActor + "\\?\n\n[0-9a-f]{64}$").MatchString(detail):
		action = "stop"
	default:
		return false
	}
	// A repeated consent request is a test failure.
	f, err := os.OpenFile(filepath.Join(work, "consent-"+action), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	return err == nil && f.Close() == nil
}
