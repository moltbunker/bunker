//go:build integration

package identity

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/testkit"
)

// Run an independently invoked signer in a disposable private directory. No
// daemon or guest receives the pipe, passphrase or vault descriptor.
func TestRustAuthority(t *testing.T) {
	bin, err := filepath.Abs("../../../target/debug/bunker-authority")
	if err != nil {
		t.Fatal(err)
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	vault := filepath.Join(dir, "fixture.vault")
	secret := []byte(rand.Text() + "\n")
	defer clear(secret)
	run := func(pass []byte, success bool, args ...string) []byte {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Dir = dir
		cmd.Env = []string{}
		cmd.Stdin = bytes.NewReader(pass)
		var logs bytes.Buffer
		cmd.Stderr = &logs
		out, err := cmd.Output()
		if (err == nil) != success || ctx.Err() != nil || (!success && len(out) > 0) {
			t.Fatalf("unexpected authority outcome for %s: %v", args[0], err)
		}
		for _, data := range [][]byte{logs.Bytes(), out} {
			for _, blocked := range [][]byte{bytes.TrimSpace(secret), bytes.TrimSpace(pass), []byte(vault)} {
				if len(blocked) > 0 && bytes.Contains(data, blocked) {
					t.Fatal("private input disclosed")
				}
			}
		}
		return out
	}
	pub := strings.TrimSuffix(string(run(secret, true, "init", vault)), "\n")
	if string(run(secret, true, "public-key", vault)) != pub+"\n" {
		t.Fatal("owner pin could not be recovered")
	}
	run([]byte(rand.Text()+"\n"), false, "public-key", vault)
	p, digest := sample(t)
	owner, err := PinOwner(p.Network.Alias, pub)
	if err != nil {
		t.Fatal(err)
	}
	run(secret, false, "init", vault)
	now := time.Now()
	end := now.Add(600 * time.Second).Unix()
	args := []string{"approve-plan", vault, pub, p.Network.Alias, hex.EncodeToString(digest[:]), strconv.FormatInt(end, 10)}
	run([]byte(rand.Text()+"\n"), false, args...)
	run(nil, false, args...)
	response := run(secret, true, args...)
	raw, err := DecodeApproval(response)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := owner.VerifyPlan(t.Context(), p, raw, time.Now()); err != nil || got != digest {
		t.Fatal("real approval failed", err)
	}
	cli, err := filepath.Abs("../../../.build/bin/bunker")
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := filepath.Abs("../../../paper-index.yaml")
	if err != nil {
		t.Fatal(err)
	}
	node := testkit.PaperNode(t, filepath.Join(filepath.Dir(cli), "bunkerd"))
	otherResponse := run(secret, true, "approve-plan", vault, pub, "fixture-2", args[4], args[5])
	for _, tc := range []struct {
		network  string
		response []byte
		valid    bool
	}{
		{p.Network.Alias, response, true},
		{"fixture-2", response, false},
		{"fixture-2", otherResponse, false},
	} {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		cmd := exec.CommandContext(ctx, cli, "--node", node, "verify-plan", "--owner", pub, "--network", tc.network, manifest, "-")
		cmd.Stdin = bytes.NewReader(tc.response)
		cmd.Dir = dir
		cmd.Env = []string{}
		out, err := cmd.Output()
		if ctx.Err() != nil {
			t.Fatal(ctx.Err())
		}
		cancel()
		if !tc.valid {
			if err == nil || len(out) > 0 {
				t.Fatal("CLI accepted wrong network")
			}
			continue
		}
		var verified struct {
			Verified bool   `json:"signature_verified"`
			Plan     string `json:"plan_sha256"`
		}
		if err != nil || json.Unmarshal(out, &verified) != nil || !verified.Verified || verified.Plan != args[4] {
			t.Fatalf("CLI failed to verify: %v", err)
		}
	}
	if _, err := owner.VerifyPlan(t.Context(), p, raw, time.Unix(end, 0)); err == nil {
		t.Fatal("expired approval")
	}
	other, _ := PinOwner("fixture-2", pub)
	if _, err := other.VerifyPlan(t.Context(), p, raw, now); err == nil {
		t.Fatal("cross-network acceptance")
	}
	p.Placement.DurationSeconds++
	if _, err := owner.VerifyPlan(t.Context(), p, raw, now); err == nil {
		t.Fatal("accepted changed deployment")
	}
	raw[len(raw)-1] ^= 1
	if _, err := owner.VerifyPlan(t.Context(), p, raw, now); err == nil {
		t.Fatal("accepted modified signature")
	}
}
