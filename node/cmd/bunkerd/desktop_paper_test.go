package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDesktopPaperBootRestrictions(t *testing.T) {
	dir := testDirectory(t)
	pin := strings.Repeat("a", 64)
	const flag = "--desktop-paper-worker-sha256"
	options := []string{"--profile", dir, "--desktop-lifecycle", flag, pin}
	expectRefusal(t, dir, "paper_unavailable", "--profile", dir, flag, pin)
	expectRefusal(t, dir, "paper_unavailable", append(options, "--paper-worker-sha256", pin)...)
	expectRefusal(t, dir, "paper_unavailable", append(options, "--owner", pin)...)
	expectRefusal(t, dir, "paper_unavailable", append(options, flag, pin)...)
	expectRefusal(t, dir, "paper_unavailable", "--profile", dir, flag, strings.Repeat("0", 64))
	settings := filepath.Join(dir, "node.toml")
	if err := os.WriteFile(settings, []byte("version=1\n[limits]\nmax_jobs=0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	expectRefusal(t, dir, "paper_unavailable", options...)
	if _, err := os.Lstat(filepath.Join(dir, "node.sqlite")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("refusal must precede profile state initialization")
	}
}
