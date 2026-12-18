package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/buildinfo"
	"bunker.local/node/internal/profile"
)

func diagnosticArgs(dir string) []string {
	return []string{"--profile", dir, "--paper-worker-sha256", strings.Repeat("ab", 32),
		"--paper-validator-sha256", strings.Repeat("cd", 32)}
}

func denyDiagnostic(t *testing.T, ctx context.Context, want string, args ...string) {
	t.Helper()
	root := buildinfo.Command("bunkerd", "")
	root.AddCommand(checkProviderCommand())
	root.SetArgs(append([]string{"check-provider"}, args...))
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	err := root.ExecuteContext(ctx)
	if err == nil || out.Len() != 0 || failureReason(err) != want {
		t.Fatalf("diagnostic failed to reject cleanly, want %s, got %v", want, err)
	}
	if strings.Contains(err.Error(), "sensitive-marker") || strings.Contains(err.Error(), strings.Repeat("ab", 32)) {
		t.Fatal("diagnostic disclosed arguments")
	}
}

func TestProviderCheckRejectsAmbiguousArguments(t *testing.T) {
	args := diagnosticArgs(filepath.Join(testDirectory(t), "sensitive-marker"))
	reject := func(call ...string) {
		t.Helper()
		denyDiagnostic(t, t.Context(), "invalid_command", call...)
	}
	reject()
	for i := 0; i < len(args); i += 2 {
		reject(slices.Delete(slices.Clone(args), i, i+2)...)
		reject(append(slices.Clone(args), args[i:i+2]...)...)
		call := slices.Clone(args)
		call[i+1] = ""
		reject(call...)
	}
	for _, index := range []int{3, 5} {
		for _, bad := range []string{"sensitive-marker", strings.Repeat("a", 63), strings.Repeat("b", 65),
			strings.Repeat("0", 64), strings.Repeat("FF", 32), strings.Repeat("xz", 32)} {
			call := slices.Clone(args)
			call[index] = bad
			reject(call...)
		}
	}
	equal := slices.Clone(args)
	equal[5] = equal[3]
	reject(equal...)
	for _, extra := range []string{"sensitive-marker", "--listen=sensitive-marker", "--invite=sensitive-marker",
		"--network=research", "--desktop-lifecycle", "--owner=sensitive-marker"} {
		reject(append(slices.Clone(args), extra)...)
	}
}

func TestProviderCheckBundleArguments(t *testing.T) {
	dir := testDirectory(t)
	profileArgs := diagnosticArgs(dir)
	args := append([]string{"--bundle"}, profileArgs[2:]...)
	reject := func(call ...string) {
		t.Helper()
		denyDiagnostic(t, t.Context(), "invalid_command", call...)
	}
	reject("--bundle")
	reject(append([]string{"--bundle"}, profileArgs...)...)
	reject(append(profileArgs, "--bundle")...)
	for _, bad := range []string{"--bundle", "--bundle=true", "--bundle=false", "--bundle=", "--bundle=1", "--bundle=sensitive-marker", "extra"} {
		reject(append(slices.Clone(args), bad)...)
	}
	for _, bad := range []string{"--bundle=false", "--bundle=", "--bundle=1", "--bundle=sensitive-marker"} {
		reject(append([]string{bad}, args[1:]...)...)
	}
	for _, i := range []int{1, 3} {
		reject(slices.Delete(slices.Clone(args), i, i+2)...)
		reject(append(slices.Clone(args), args[i:i+2]...)...)
		for _, bad := range []string{"", strings.Repeat("0", 64), strings.Repeat("FF", 32), "sensitive-marker"} {
			call := slices.Clone(args)
			call[i+1] = bad
			reject(call...)
		}
	}
	equal := slices.Clone(args)
	equal[4] = equal[2]
	reject(equal...)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	denyDiagnostic(t, ctx, "startup_cancelled", args...)
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatal("bundle check wrote to a profile")
	}
}

func TestProviderCheckScratchCleanup(t *testing.T) {
	dir := filepath.Join(testDirectory(t), "scratch")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	before, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}
	check := providerCheck{dir: dir, before: before}
	if !check.unchanged() || check.removeScratch() {
		t.Fatal("profile is ineligible for scratch cleanup")
	}
	check.bundle = true
	if err := os.Rename(dir, dir+"-old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if check.unchanged() || check.removeScratch() {
		t.Fatal("accepted a replacement directory")
	}
	check.dir = dir + "-old"
	file := filepath.Join(check.dir, "unexpected")
	if err := os.WriteFile(file, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if check.removeScratch() {
		t.Fatal("accepted leftover files")
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if !check.removeScratch() || check.unchanged() {
		t.Fatal("original scratch directory survived cleanup")
	}
}

func TestProviderCheckRequiresExistingStoppedProfile(t *testing.T) {
	ctx := t.Context()
	dir := testDirectory(t)
	missing := filepath.Join(dir, "sensitive-marker", "profile")
	for _, path := range []string{"relative", "/", missing, dir + "/../sensitive-marker"} {
		denyDiagnostic(t, ctx, "invalid_profile", diagnosticArgs(path)...)
	}
	if _, err := os.Lstat(filepath.Dir(missing)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("diagnostic created a profile")
	}
	alias := filepath.Join(testDirectory(t), "sensitive-marker")
	if err := os.Symlink(dir, alias); err != nil {
		t.Fatal(err)
	}
	denyDiagnostic(t, ctx, "invalid_profile", diagnosticArgs(alias)...)
	if err := os.Chmod(dir, 0750); err != nil {
		t.Fatal(err)
	}
	denyDiagnostic(t, ctx, "invalid_profile", diagnosticArgs(dir)...)
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	p, err := profile.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	args := diagnosticArgs(dir)
	denyDiagnostic(t, ctx, "profile_locked", args...)
	canceled, stop := context.WithCancel(ctx)
	stop()
	denyDiagnostic(t, canceled, "startup_cancelled", args...)
	late, cancel := context.WithDeadline(ctx, time.Unix(1, 0))
	defer cancel()
	denyDiagnostic(t, late, "startup_timeout", args...)
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		denyDiagnostic(t, ctx, "provider_capacity_unavailable", args...)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatal("diagnostic provisioned state")
	}
	if err := os.WriteFile(filepath.Join(dir, "node.toml"), []byte("sensitive-marker=true"), 0600); err != nil {
		t.Fatal(err)
	}
	denyDiagnostic(t, ctx, "invalid_profile", args...)
}

func TestProviderCheckRejectsInsufficientLimits(t *testing.T) {
	dir := testDirectory(t)
	for i := range 4 {
		limits := [4]uint64{4, 2 << 30, (256 << 20) + 29083, 328017}
		limits[i]--
		text := fmt.Sprintf("version=1\n[limits]\nmax_jobs=%d\nmemory_bytes=%d\nstorage_bytes=%d\ntraffic_bytes_per_second=%d\n",
			limits[0], limits[1], limits[2], limits[3])
		if err := os.WriteFile(filepath.Join(dir, "node.toml"), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		denyDiagnostic(t, t.Context(), "provider_capacity_unavailable", diagnosticArgs(dir)...)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 || entries[0].Name() != "node.toml" {
		t.Fatal("diagnostic provisioned state")
	}
}
