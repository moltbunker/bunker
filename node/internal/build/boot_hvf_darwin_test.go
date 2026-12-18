package build

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"bunker.local/node/internal/build/vmimage"
)

func TestHVFPrivateCommand(t *testing.T) {
	dir := testBootRoot(t)
	root, err := hvfTempDir(dir)
	if !bootACLAvailable {
		if err != ErrEnvironment || root != "" {
			t.Fatal("boot directory accepted without ACL verification")
		}
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
			t.Fatal("unverified boot directory left behind", err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(root)
	if err != nil || info.Mode() != os.ModeDir|0700 {
		t.Fatal("private boot directory")
	}
	c, other := vmimage.NewConsole(), vmimage.NewConsole()
	revision := sha256.Sum256([]byte("exact public revision"))
	cmd := hvfProcess(root, c.Challenge(), revision, baseProfile)
	if !c.Fresh() || c.Challenge() == other.Challenge() {
		t.Fatal("shared challenge")
	}
	exe := filepath.Join(root, "qemu-system-aarch64")
	want := []string{exe, "-no-user-config", "-nodefaults", "-no-reboot", "-accel", "hvf", "-machine", "virt", "-cpu", "host",
		"-smp", "2", "-m", "1536M", "-nic", "none", "-display", "none", "-monitor", "none", "-serial", "stdio",
		"-kernel", "kernel", "-initrd", "boot.cpio", "-append",
		"console=ttyAMA0,115200 rootfstype=ramfs rdinit=/init quiet loglevel=0 panic=1 oops=panic -- bunker-build-v2 " + c.Challenge() + " " + hex.EncodeToString(revision[:])}
	if cmd.Path != exe || cmd.Dir != root || !slices.Equal(cmd.Args, want) ||
		!slices.Equal(cmd.Env, []string{"HOME=" + root, "TMPDIR=" + root, "LC_ALL=C"}) ||
		cmd.Stdin != nil || cmd.Stdout != nil || cmd.Stderr != nil || cmd.SysProcAttr != nil || len(cmd.ExtraFiles) != 0 {
		t.Fatal("changed VM command, environment or descriptors")
	}
	m := measuredBoot{kernel: []byte("kernel"), base: []byte("base"), host: hostFixture(), launchInput: launchInput{payload: []byte("data")}}
	p := &bootPermit{kernel: sha256.Sum256(m.kernel), base: sha256.Sum256(m.base), host: sha256.Sum256(m.host), payload: sha256.Sum256(m.payload)}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	stage, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer stage.Close()
	if err := m.stage(ctx, p, stage); err != context.Canceled {
		t.Fatal("cancellation", err)
	}
	if err := m.stage(t.Context(), p, stage); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		data []byte
		mode os.FileMode
	}{
		{"kernel", m.kernel, 0400}, {"boot.cpio", []byte("basedata"), 0400}, {"qemu-system-aarch64", m.host, 0500},
	} {
		path := filepath.Join(root, tc.name)
		info, err := os.Lstat(path)
		if err != nil || info.Mode() != tc.mode {
			t.Fatal("wrong media mode")
		}
		data, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(data, tc.data) {
			t.Fatal("wrong staged bytes")
		}
	}
	if err := m.stage(t.Context(), p, stage); err != ErrEnvironment {
		t.Fatal("overwrote existing files")
	}
	if err := os.Chmod(dir, 0777); err != nil {
		t.Fatal(err)
	}
	if path, err := hvfTempDir(dir); err != ErrEnvironment || path != "" {
		t.Fatal("unsafe temporary parent")
	}
}

func TestHVFCompactRecipe(t *testing.T) {
	b := Budget{CPUs: 2, MemoryBytes: 1024 << 20, ScratchBytes: 128 << 20, OutputBytes: 2 << 20, WallSeconds: 70}
	if d, err := profileDeadline(b, compactProfile); err != nil || d != 70*time.Second {
		t.Fatal("compact recipe budget", err)
	}
	if _, err := hvfDeadline(b); err != ErrEnvironment {
		t.Fatal("compact budget accepted by default")
	}
	b.MemoryBytes = 1536 << 20
	if _, err := profileDeadline(b, compactProfile); err != ErrEnvironment {
		t.Fatal("expanded compact VM")
	}
	def := hvfProcess("/tmp", "test", [32]byte{}, toolProfile)
	small := hvfProcess("/tmp", "test", [32]byte{}, compactProfile)
	i := slices.Index(def.Args, "-m")
	if i < 0 || def.Args[i+1] != "1536M" {
		t.Fatal("base RAM")
	}
	def.Args[i+1] = "1024M"
	if !slices.Equal(def.Args, small.Args) {
		t.Fatal("unexpected compact VM parameters")
	}
}

func TestHVFBudgets(t *testing.T) {
	b := Budget{CPUs: 2, MemoryBytes: 1536 << 20, ScratchBytes: 1536 << 20, OutputBytes: 2 << 20, WallSeconds: 600}
	if d, err := hvfDeadline(b); err != nil || d != 120*time.Second {
		t.Fatal("supervisor limit")
	}
	for _, change := range []func(*Budget){
		func(b *Budget) { b.CPUs-- }, func(b *Budget) { b.MemoryBytes-- }, func(b *Budget) { b.ScratchBytes-- },
		func(b *Budget) { b.OutputBytes++ }, func(b *Budget) { b.OutputBytes = 0 },
		func(b *Budget) { b.WallSeconds++ }, func(b *Budget) { b.WallSeconds = 0 },
	} {
		v := b
		change(&v)
		if _, err := hvfDeadline(v); err != ErrEnvironment {
			t.Fatal("unsupported budget")
		}
	}
	b.WallSeconds = 1
	if d, err := hvfDeadline(b); err != nil || d != time.Second {
		t.Fatal("recipe deadline")
	}
	for _, at := range []int{0, 4, 12} {
		blob := hostFixture()
		blob[at] ^= 1
		if arm64Host(blob) {
			t.Fatal("incompatible host")
		}
	}
	if arm64Host([]byte("#!/bin/sh")) {
		t.Fatal("interpreter")
	}
}
