//go:build darwin && arm64 && cgo && builder_vm

package main

import (
	"strings"
	"testing"
)

func TestBuildCLIQualify(t *testing.T) {
	checkControllerArgs(t, "qualify-build", []string{
		"--profile", t.TempDir(), "--workspace", t.TempDir(), "--output", t.TempDir(), "--media", t.TempDir(),
		"--kernel", strings.Repeat("a1", 32), "--base", strings.Repeat("a2", 32),
		"--host", strings.Repeat("a3", 32), "--inventory", strings.Repeat("a4", 32),
	})
}
