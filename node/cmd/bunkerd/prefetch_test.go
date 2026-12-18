package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/profile"
)

func TestPrefetchArguments(t *testing.T) {
	dir := testDirectory(t)
	cfg, shared := signedStageArgs(t, time.Now().Unix(), 2, nil)
	args := []string{"--profile", dir, "--requester", hex.EncodeToString(cfg.Invited[0]), "--receipt-sha256", strings.Repeat("cd", 32)}
	for i := 0; i < len(shared); i += 2 {
		name := strings.TrimPrefix(shared[i], "--stage-")
		switch name {
		case "plan", "owner", "agent", "generation", "release", "release-approval", "history", "genesis", "provider", "deployment", "lease", "slot":
			args = append(args, "--"+name, shared[i+1])
		}
	}
	check := func(ctx context.Context, want error, flags []string) {
		t.Helper()
		cmd := releaseStagingCommand()
		cmd.SilenceUsage, cmd.SilenceErrors = true, true
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(flags)
		err := cmd.ExecuteContext(ctx)
		if !errors.Is(err, want) || out.Len() != 0 || strings.Contains(err.Error(), dir) {
			t.Fatalf("expected redacted %v, got %v", want, err)
		}
	}
	ctx := t.Context()
	inspect := func(flags []string, want error) {
		t.Helper()
		cmd := inspectStagingCommand()
		cmd.SilenceUsage, cmd.SilenceErrors = true, true
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(flags)
		if err := cmd.ExecuteContext(ctx); !errors.Is(err, want) || out.Len() != 0 {
			t.Fatal("unexpected inspection outcome", err)
		}
	}
	inspect(args, errPrefetchArgs)
	for _, readOnly := range []bool{false, true} {
		base := slices.Clone(args)
		if readOnly {
			base = slices.Delete(base, 4, 6)
		}
		for _, suffix := range [][]string{
			nil, {"--retirement", "0"}, {"--retirement", "FF"},
			{"--retirement", strings.Repeat("12", 257)}, {"--retirement", "ab", "--retirement", "cd"},
		} {
			cmd := retirementCommand(readOnly)
			cmd.SilenceUsage, cmd.SilenceErrors = true, true
			var out bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetErr(&out)
			cmd.SetArgs(append(slices.Clone(base), suffix...))
			if err := cmd.ExecuteContext(ctx); !errors.Is(err, errPrefetchArgs) || out.Len() != 0 {
				t.Fatal("accepted or logged invalid retirement", err)
			}
		}
	}
	check(ctx, errPrefetchArgs, append(slices.Clone(args), "--retirement", "ab"))
	inspect(slices.Delete(slices.Clone(args), 4, 6), errPrefetch)
	check(ctx, errPrefetch, args) // valid release, unenrolled directory
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatal("provisioned an empty directory", err)
	}
	held, err := profile.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	check(ctx, profile.ErrLocked, args)
	inspect(slices.Delete(slices.Clone(args), 4, 6), profile.ErrLocked)
	if err := held.Close(); err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	check(cancelled, context.Canceled, args)
	for i := 0; i < len(args); i += 2 {
		t.Run(args[i], func(t *testing.T) {
			check(ctx, errPrefetchArgs, slices.Delete(slices.Clone(args), i, i+2))
			check(ctx, errPrefetchArgs, append(slices.Clone(args), args[i:i+2]...))
		})
	}
	for name, value := range map[string]string{
		"--provider": readerKey(1), "--requester": readerKey(9), "--receipt-sha256": strings.Repeat("AB", 32),
		"--generation": "01", "--slot": "1", "--profile": dir + "/../profile", "--lease": "",
		"--release-approval": "-", "--history": "-", "--genesis": readerKey(3), "--release": readerKey(4),
	} {
		bad := slices.Clone(args)
		bad[slices.Index(bad, name)+1] = value
		check(ctx, errPrefetchArgs, bad)
	}
	missing := filepath.Join(dir, "missing", "node")
	check(ctx, errProfile, slices.Replace(slices.Clone(args), 1, 2, missing))
	if _, err := os.Lstat(filepath.Dir(missing)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("created path for missing profile", err)
	}
	for _, bad := range []string{"private-marker", "--unknown=private-marker", "--stage-slot=2"} {
		check(ctx, errPrefetchArgs, append(slices.Clone(args), bad))
	}
	for category, reason := range map[error]string{errPrefetchArgs: "invalid_staging_arguments", errPrefetch: "staging_decision_unavailable", errPrefetchOutcome: "staging_release_uncertain"} {
		if failureReason(category) != reason {
			t.Fatal("failure reason", category)
		}
	}
}
