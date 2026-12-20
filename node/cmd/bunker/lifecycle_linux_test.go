package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/profile"
	pb "bunker.local/node/internal/rpc/controlv1"
)

func TestLinuxPinnedTool(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bunkerd")
	data := []byte("a stand-in for this version of the node")
	pin := buildHex(sha256.Sum256(data))
	if err := os.WriteFile(path, data, 0500); err != nil {
		t.Fatal(err)
	}
	reject := func(path, pin string) {
		t.Helper()
		if f, err := linuxOpenPinned(t.Context(), path, pin); !errors.Is(err, errLinuxTool) {
			_ = f.Close()
			t.Fatal("accepted an untrusted program")
		}
	}
	reject(path, "")
	reject(path, buildHex(sha256.Sum256(nil)))
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	reject(link, pin)
	f, err := linuxOpenPinned(t.Context(), path, pin)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("new"), 0500); err != nil {
		t.Fatal(err)
	}
	reject(path, pin)
	info, err := f.Stat()
	if err != nil || info.Size() != int64(len(data)) {
		t.Fatal("lost the verified file after replacement")
	}
	if err := os.Chmod(path+".old", 0700); err != nil {
		t.Fatal(err)
	}
	reject(path+".old", pin)
	if err := os.Chmod(path+".old", 0500); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(path+".old", filepath.Join(dir, "hardlink")); err != nil {
		t.Fatal(err)
	}
	reject(path+".old", pin)
}

func TestLinuxNodeLease(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "node")
	if state, err := linuxNodeStatus(t.Context(), agentControl{dir}); err != nil || state != "off" {
		t.Fatal(state, err)
	}
	if f, _, err := linuxNodeLease(dir, false); err != nil || f != nil {
		t.Fatal("an absent node should be off", err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a read or stop created a profile")
	}
	claim := func() {
		t.Helper()
		f, running, err := linuxNodeLease(dir, true)
		if err != nil || running || f == nil {
			t.Fatal("could not claim the idle profile", err)
		}
		_ = f.Close()
	}
	reject := func(path string) {
		t.Helper()
		if f, _, err := linuxNodeLease(path, true); !errors.Is(err, errLinuxProfile) {
			_ = f.Close()
			t.Fatal("claimed a foreign or unsafe profile", err)
		}
	}
	claim()
	claim()
	manual, err := profile.OpenExisting(dir)
	if err != nil {
		t.Fatal(err)
	}
	reject(dir)
	_ = manual.Close()
	link := filepath.Join(parent, "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	reject(link)
	if err := os.WriteFile(filepath.Join(dir, "node.toml"), []byte("version = 1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	reject(dir)
	for _, file := range []string{"identity", linuxMarker, "node.toml"} {
		other := t.TempDir()
		if err := os.Chmod(other, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(other, file), []byte("version = 1\n"), 0600); err != nil {
			t.Fatal(err)
		}
		reject(other)
		if files, err := os.ReadDir(other); err != nil || len(files) != 1 {
			t.Fatal("changed an unrelated folder")
		}
	}
}

// Run with an installed, pinned bundle in an isolated Linux container. All
// profiles are disposable, including the separately started foreground node.
func TestDockerLinuxLifecycle(t *testing.T) {
	cli := os.Getenv("BUNKER_TEST_CLI")
	if cli == "" {
		t.Skip("requires a disposable Linux installation")
	}
	if !filepath.IsAbs(cli) || os.Geteuid() == 0 || os.Getegid() == 0 {
		t.Fatal("supply an absolute CLI path and run as a regular account")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	home := t.TempDir()
	dir := filepath.Join(home, "selected")
	control := agentControl{dir}
	check := func(want string, args ...string) {
		t.Helper()
		run := exec.CommandContext(ctx, cli, append([]string{"--json"}, args...)...)
		run.Env = []string{"HOME=" + home}
		out, err := run.CombinedOutput()
		var result struct{ Daemon, Error string }
		if json.Unmarshal(out, &result) != nil || result.Daemon != want ||
			(err == nil) != (want != "") || (result.Error != "") != (want == "") {
			t.Fatalf("unexpected CLI result for %v: %s (%v)", args, out, err)
		}
	}
	daemon := func(want string, args ...string) {
		t.Helper()
		check(want, append([]string{"--node", dir, "daemon"}, args...)...)
	}
	generation := func() uint64 {
		t.Helper()
		var boot uint64
		err := control.call(ctx, func(ctx context.Context, client *api.Client) error {
			status, err := client.GetStatus(ctx, &pb.StatusRequest{Header: client.Header("")})
			boot = status.GetGeneration()
			return err
		})
		if err != nil || boot == 0 {
			t.Fatal("could not verify node boot", err)
		}
		return boot
	}
	check("off", "daemon", "status")
	check("", "--node", "", "daemon", "start")
	daemon("off", "stop")
	daemon("off", "status")
	daemon("on", "start")
	defer func() {
		if api.Reachable(dir) {
			cmd := exec.CommandContext(ctx, cli, "--node", dir, "daemon", "stop")
			_ = cmd.Run()
		}
	}()
	before := generation()
	daemon("on", "start")
	daemon("on", "status")
	check("off", "daemon", "status")
	if generation() != before {
		t.Fatal("a repeated start replaced the node")
	}
	daemon("on", "restart", "--trace")
	if generation() <= before {
		t.Fatal("restart did not start a new boot")
	}
	daemon("off", "stop")
	daemon("off", "stop")
	daemon("on", "start")
	daemon("off", "stop")
	check("on", "daemon", "start")
	check("on", "daemon", "status")
	daemon("off", "status")
	check("off", "daemon", "stop")

	// A foreground service can start in a previously CLI-managed folder.
	// The lifetime lock must distinguish this boot from previous ones.
	manual := exec.CommandContext(ctx, filepath.Join(filepath.Dir(cli), "bunkerd"), "run", "--profile", dir)
	manual.Dir, manual.Env = "/", []string{}
	if err := manual.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = manual.Process.Signal(syscall.SIGTERM)
		_ = manual.Wait()
	}()
	ready, end := context.WithTimeout(ctx, 15*time.Second)
	defer end()
	for !nodeAnswers(ready, control) {
		if ready.Err() != nil {
			t.Fatal("foreground node did not start")
		}
		time.Sleep(100 * time.Millisecond)
	}
	before = generation()
	daemon("on", "status")
	daemon("", "stop")
	daemon("", "start")
	daemon("", "restart")
	if generation() != before {
		t.Fatal("changed an independently managed node")
	}
}
