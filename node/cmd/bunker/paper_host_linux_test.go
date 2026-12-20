//go:build integration && linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"bunker.local/node/internal/api"
	pb "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// The provider daemon has no owner signer. The Linux owner CLI invokes
// its separate terminal signer and submits the reviewed approvals.
// Always start a disposable daemon. Never use a pre-existing host profile.
func TestLinuxHostWithoutOwner(t *testing.T) {
	daemon, cli := os.Getenv("BUNKER_TEST_DAEMON"), os.Getenv("BUNKER_TEST_CLI")
	if os.Getenv("BUNKER_NATIVE_LINUX") != "1" || !filepath.IsAbs(daemon) || !filepath.IsAbs(cli) {
		t.Skip("requires a native Linux CLI and daemon")
	}
	root := projectNodeDir(t)
	dir := filepath.Join(root, "node")
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	node := exec.CommandContext(ctx, daemon, "run", "--profile", dir, "--agents")
	node.Env, node.Dir = []string{}, "/"
	if err := node.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if node.ProcessState == nil {
			_ = node.Process.Signal(syscall.SIGTERM)
			_ = node.Wait()
		}
	}()
	for !nodeAnswers(ctx, agentControl{dir}) {
		if ctx.Err() != nil {
			t.Fatal("daemon unavailable")
		}
		time.Sleep(100 * time.Millisecond)
	}
	client, err := api.Dial(ctx, dir, "cli")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := client.OpenOwner(ctx, &pb.OpenOwnerRequest{Header: client.Header(""), Action: pb.OpenOwnerRequest_ACTION_SETUP}); status.Code(err) != codes.Unimplemented {
		t.Fatal("owner setup", err)
	}
	decision := func() *pb.OwnerAgentRequest {
		return &pb.OwnerAgentRequest{Header: client.Header(""), Agent: bytes.Repeat([]byte{1}, 32), Release: bytes.Repeat([]byte{2}, 32), Owner: bytes.Repeat([]byte{3}, 32), Decision: bytes.Repeat([]byte{4}, 32)}
	}
	if _, err := client.ApproveAgentRelease(ctx, decision()); status.Code(err) != codes.Unimplemented {
		t.Fatal("release approval", err)
	}
	if _, err := client.ApproveAgentActivation(ctx, decision()); status.Code(err) != codes.Unimplemented {
		t.Fatal("activation approval", err)
	}
	manifest, err := filepath.Abs("../../../paper-index.yaml")
	if err != nil {
		t.Fatal(err)
	}
	run := func(success bool, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(ctx, cli, append([]string{"--node", dir, "--json"}, args...)...)
		cmd.Dir, cmd.Env = root, []string{"HOME=" + root}
		out, err := cmd.Output()
		if success && (err != nil || !json.Valid(out)) || !success && (err == nil || len(out) != 0) {
			t.Fatal(args[0], err)
		}
	}
	run(true, "validate", manifest)
	run(true, "doctor", "--export", "report.json")
	run(true, "new", "papercheck", "--lang", "c", "--id", "papercheck1")
	run(true, "ls")
	if err := node.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := node.Wait(); err != nil {
		t.Fatal(err)
	}
	run(false, "validate", manifest)
	run(false, "new", "offline", "--lang", "c")
	if _, err := os.Lstat(filepath.Join(root, "offline")); !os.IsNotExist(err) {
		t.Fatal("offline project creation")
	}
}
