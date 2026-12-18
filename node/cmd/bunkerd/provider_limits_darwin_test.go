//go:build darwin && arm64 && cgo

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bunker.local/node/internal/buildinfo"
	"bunker.local/node/internal/profile"
)

func TestProviderLimitsCommand(t *testing.T) {
	dir := filepath.Join(testDirectory(t), "sensitive-marker")
	run := func(reason string, args ...string) profile.ProviderLimits {
		t.Helper()
		root := buildinfo.Command("bunkerd", "test")
		sub := providerLimitsCommand()
		root.AddCommand(sub)
		root.SetArgs(append([]string{"provider-limits", "--profile", dir}, args...))
		var out, logs bytes.Buffer
		root.SetOut(&out)
		root.SetErr(&logs)
		selected, err := root.ExecuteContextC(t.Context())
		if selected != sub || logs.Len() != 0 {
			t.Fatal("command or error routing")
		}
		if reason != "" {
			if err == nil || limitsFailure(err) != reason || out.Len() != 0 {
				t.Fatal("expected redacted failure", reason)
			}
			return profile.ProviderLimits{}
		}
		var result profile.ProviderLimits
		if err != nil || json.Unmarshal(out.Bytes(), &result) != nil || len(result.Revision) != 64 ||
			out.String() != `{"preset":"`+result.Preset+`","revision":"`+result.Revision+`"}`+"\n" {
			t.Fatal("invalid command output")
		}
		return result
	}
	initial := run("")
	if initial.Preset != "unset" {
		t.Fatal("missing profile")
	}
	for _, args := range [][]string{
		{"--unknown", "sensitive-marker"}, {"--profile", dir}, {"extra"}, {"--preset", "paused"},
		{"--expect", initial.Revision}, {"--preset", "unset", "--expect", initial.Revision},
		{"--preset", "local", "--expect", strings.ToUpper(initial.Revision)},
		{"--preset", "local", "--expect", ""}, {"--preset", "local", "--preset", "expanded", "--expect", initial.Revision},
		{"--preset", "expanded", "--expect", initial.Revision, "--expect", initial.Revision},
	} {
		run("invalid_limits", args...)
	}
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("preflight or invalid input created state")
	}
	saved := run("", "--preset", "paused", "--expect", initial.Revision)
	if saved.Preset != "paused" || run("") != saved {
		t.Fatal("paused preset lost")
	}
	run("limits_conflict", "--preset", "local", "--expect", initial.Revision)
	p, err := profile.OpenExisting(dir)
	if err != nil {
		t.Fatal(err)
	}
	run("profile_busy")
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	opts := []string{"--profile", dir, "--desktop-lifecycle", "--desktop-paper-worker-sha256", strings.Repeat("a", 64)}
	expectRefusal(t, dir, "paper_unavailable", opts...)
	if _, err := os.Lstat(filepath.Join(dir, "node.sqlite")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("paused paper start created state")
	}
	if err := os.WriteFile(filepath.Join(dir, "node.toml"), []byte("version=1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	run("operator_settings")
	run("operator_settings", "--preset", "expanded", "--expect", saved.Revision)
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	run("limits_unavailable")
}
