//go:build integration

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/api"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Exercise actual local binaries in an empty environment. The daemon never
// receives the owner's vault path, passphrase or pipe.
func TestControlWorkflow(t *testing.T) {
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	dir := testDirectory(t)
	profile := filepath.Join(dir, "node")
	yaml := filepath.Join(root, "paper-index.yaml")
	secret := []byte(rand.Text() + "\n")
	defer clear(secret)
	cli := filepath.Join(root, ".build/bin/bunker")
	signer := filepath.Join(root, "target/debug/bunker-authority")
	vault := filepath.Join(dir, "owner.vault")
	call := func(want bool, exe string, stdin []byte, args ...string) []byte {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, exe, args...)
		cmd.Env = []string{}
		cmd.Dir = dir
		cmd.Stdin = bytes.NewReader(stdin)
		var logs bytes.Buffer
		cmd.Stderr = &logs
		out, err := cmd.Output()
		if ctx.Err() != nil || (err == nil) != want || (!want && len(out) > 0) {
			t.Fatalf("unexpected result for %s (%v)", args[0], err)
		}
		for _, v := range [][]byte{out, logs.Bytes()} {
			if bytes.Contains(v, bytes.TrimSpace(secret)) || bytes.Contains(v, []byte(dir)) {
				t.Fatal("sensitive input disclosure")
			}
		}
		return out
	}
	pub := strings.TrimSpace(string(call(true, signer, secret, "init", vault)))
	run := func(owner bool) *exec.Cmd {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		t.Cleanup(cancel)
		args := []string{"run", "--profile", profile}
		if owner {
			args = append(args, "--owner", pub, "--owner-network", "research")
		}
		cmd := exec.CommandContext(ctx, filepath.Join(root, ".build/bin/bunkerd"), args...)
		cmd.Env = []string{}
		cmd.Dir = dir
		out, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if cmd.ProcessState == nil {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
			}
		})
		line, err := bufio.NewReaderSize(out, 1024).ReadSlice('\n')
		if err != nil || !bytes.Contains(line, []byte(`"msg":"ready"`)) {
			t.Fatal("daemon failed to start")
		}
		return cmd
	}
	command := func(want bool, input []byte, args ...string) map[string]any {
		t.Helper()
		data := call(want, cli, input, append(args, "--profile", profile)...)
		var v map[string]any
		if want && json.Unmarshal(data, &v) != nil {
			t.Fatalf("invalid %s response", args[0])
		}
		return v
	}
	stop := func(cmd *exec.Cmd) {
		t.Helper()
		command(true, nil, "stop")
		if err := cmd.Wait(); err != nil {
			t.Fatal("unclean stop", err)
		}
	}
	cmd := run(false)
	first := command(true, nil, "status")
	if first["state"] != "STATE_READY" || first["generation"] != "1" {
		t.Fatal("bad status")
	}
	draft := command(true, nil, "plan", yaml)
	digest := draft["plan_sha256"].(string)
	until := strconv.FormatInt(time.Now().Add(10*time.Minute).Unix(), 10)
	signed := call(true, signer, secret, "approve-plan", vault, pub, "research", digest, until)
	command(false, signed, "approve", yaml, "-")
	stop(cmd)

	cmd = run(true)
	seen := command(true, nil, "watch", "--once", "--generation", "1", "--after-cursor", "1")
	if seen["generation"] != "2" {
		t.Fatal("snapshot missing after restart")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	desktop, err := api.Dial(ctx, profile, "desktop")
	if err != nil {
		t.Fatal(err)
	}
	defer desktop.Close()
	if _, err := desktop.GetStatus(ctx, &v1.StatusRequest{Header: desktop.Header("")}); err != nil {
		t.Fatal(err)
	}
	if _, err := desktop.Stop(ctx, &v1.StopRequest{Header: desktop.Header("")}); status.Code(err) != codes.PermissionDenied {
		t.Fatal("scope escalation", err)
	}
	if err := desktop.Close(); err != nil {
		t.Fatal(err)
	}
	// A preview is allowed for another network. Even a valid signature
	// under the daemon's pinned owner and network cannot authorize it.
	source, err := os.ReadFile(yaml)
	if err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "other.yaml")
	if err := os.WriteFile(other, bytes.ReplaceAll(source, []byte("research"), []byte("demo")), 0600); err != nil {
		t.Fatal(err)
	}
	otherDigest := command(true, nil, "plan", other)["plan_sha256"].(string)
	if otherDigest == digest {
		t.Fatal("manifest network did not change")
	}
	mismatched := call(true, signer, secret, "approve-plan", vault, pub, "research", otherDigest, until)
	command(false, mismatched, "approve", other, "-")
	approval := command(true, signed, "approve", yaml, "-")["approval_id"].(string)
	bad := bytes.Clone(signed)
	copy(bad[len(bad)-5:], "0000")
	if bytes.Equal(bad, signed) {
		copy(bad[len(bad)-5:], "ffff")
	}
	command(false, bad, "approve", yaml, "-")
	deploy := func(ok bool, id, d string) map[string]any {
		return command(ok, nil, "deploy", "--id", id, "--digest", d, "--approval", approval)
	}
	result := deploy(true, "request-1", digest)
	dep := result["deployment_id"].(string)
	if result["phase"] != "pending" || result["ready"] != float64(0) {
		t.Fatal("reported execution for pending intent")
	}
	if deploy(true, "request-1", digest)["deployment_id"] != dep {
		t.Fatal("duplicate intent")
	}
	deploy(false, "request-2", digest)
	deploy(false, "request-1", strings.Repeat("a", 64))
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err == nil {
		t.Fatal("expected abrupt exit")
	}

	cmd = run(true)
	if deploy(true, "request-1", digest)["deployment_id"] != dep {
		t.Fatal("lost intent across crash")
	}
	command(true, signed, "approve", yaml, "-")
	deploy(false, "request-2", digest)
	command(true, nil, "cancel", dep)
	command(true, nil, "cancel", dep)
	if command(true, nil, "inspect", dep)["phase"] != "cancelled" {
		t.Fatal("lost cancellation")
	}
	s := command(true, nil, "status")
	command(true, nil, "drain")
	observed := command(true, nil, "watch", "--once", "--generation", s["generation"].(string), "--after-cursor", s["cursor"].(string))
	if observed["state"] != "STATE_DRAINING" {
		t.Fatal("watch did not see drain")
	}
	command(false, nil, "watch", "--once", "--generation", observed["generation"].(string), "--after-cursor", observed["cursor"].(string), "--timeout", "100ms")
	command(false, signed, "approve", yaml, "-")
	stop(cmd)
	command(false, nil, "status")
	if _, err := os.Stat(filepath.Join(profile, "control.sock")); !os.IsNotExist(err) {
		t.Fatal("socket remains after stop")
	}
}
