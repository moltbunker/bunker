//go:build integration && linux

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/chain/base"
	"bunker.local/node/internal/settlement"
)

// Only TestDockerFleet owns this ordered, single-request channel.
var decisionSequence int

func signDecision(t *testing.T, ctx context.Context, q walletDecision) string {
	t.Helper()
	fields := map[string]any{"decision": q.Decision}
	if q.Typed != nil {
		fields["typed_data"] = q.Typed
	}
	if q.Permit != nil {
		fields["permit_typed_data"] = q.Permit
	}
	decision, err := json.Marshal(fields)
	decisionSequence++
	path := fmt.Sprintf("/lab/wallet-request-%d", decisionSequence)
	if err != nil || len(decision) > 4096 || os.WriteFile(path+".tmp", decision, 0600) != nil || os.Rename(path+".tmp", path) != nil {
		t.Fatal("could not send wallet decision")
	}
	reply := fmt.Sprintf("/lab/wallet-signed-%d", decisionSequence)
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) && ctx.Err() == nil {
		if raw, err := os.ReadFile(reply); err == nil {
			if !regexp.MustCompile("^([0-9a-f]{130}){1,2}$").Match(raw) {
				t.Fatal("bad signer response")
			}
			if os.Remove(reply) != nil {
				t.Fatal("could not discard signature")
			}
			return string(raw)
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("no decision from isolated authority")
	return ""
}

type walletDecision struct {
	Typed                            json.RawMessage `json:"typed_data"`
	Permit                           json.RawMessage `json:"permit_typed_data"`
	Paired                           bool
	Sponsor, Decision, Digest, State string
	PermitDigest                     string `json:"permit_digest"`
}

func dockerWalletCommand(t *testing.T, ctx context.Context, dir string, ok bool, sig string, args ...string) walletDecision {
	t.Helper()
	cmd := exec.CommandContext(ctx, "/lab/bunker", append(append([]string{"wallet", "evm"}, args...), "--json", "--node", dir)...)
	if sig != "" {
		cmd.Stdin = strings.NewReader(sig + "\n")
	}
	out, err := cmd.Output()
	var r walletDecision
	if !ok {
		exit, refused := err.(*exec.ExitError)
		if !refused || exit.ExitCode() != 1 || !json.Valid(exit.Stderr) {
			t.Fatalf("expected refusal for %s", args[0])
		}
		return r
	}
	if err != nil {
		if exit, failed := err.(*exec.ExitError); failed && json.Valid(exit.Stderr) {
			t.Fatalf("wallet %s failed: %s", args[0], exit.Stderr)
		}
		t.Fatalf("wallet %s: %v", args[0], err)
	}
	if json.Unmarshal(out, &r) != nil || r.Sponsor == "" {
		t.Fatalf("missing sponsor for %s", args[0])
	}
	return r
}

func pairLocalWallet(t *testing.T, ctx context.Context, dir string) {
	t.Helper()
	if dockerWalletCommand(t, ctx, dir, true, "", "balance").Paired {
		t.Fatal("pairing survived restart")
	}
	pair := func() string {
		q := dockerWalletCommand(t, ctx, dir, true, "", "challenge")
		if q.Paired || q.Digest == "" || q.PermitDigest != "" {
			t.Fatal("invalid wallet challenge")
		}
		sig := signDecision(t, ctx, q)
		if len(sig) != 130 || !dockerWalletCommand(t, ctx, dir, true, sig, "pair", "--signature-stdin").Paired {
			t.Fatal("failed to pair account")
		}
		return sig
	}
	sig := pair()
	dockerWalletCommand(t, ctx, dir, false, sig, "pair", "--signature-stdin")
	if dockerWalletCommand(t, ctx, dir, true, "", "disconnect").Paired {
		t.Fatal("pairing not cleared")
	}
	dockerWalletCommand(t, ctx, dir, true, "", "challenge")
	dockerWalletCommand(t, ctx, dir, false, sig, "pair", "--signature-stdin")
	pair()
}

func authorizeWallet(t *testing.T, ctx context.Context, dir, id, release, action string, options ...string) {
	t.Helper()
	status := dockerWalletCommand(t, ctx, dir, true, "", "status", id, "--release", release)
	if action == "fund" && status.State == "funded" || action == "refund" && status.State == "refunded" {
		return
	}
	q := dockerWalletCommand(t, ctx, dir, true, "", append([]string{"prepare", id, "--release", release, "--for", action, "--typed-data"}, options...)...)
	permit := action == "fund" || action == "extend"
	if !q.Paired || q.Digest == "" || (q.PermitDigest != "") != permit || q.Typed == nil || (q.Permit != nil) != permit {
		t.Fatal("invalid prepared operation", action)
	}
	sig := signDecision(t, ctx, q)
	if (len(sig) == 260) != permit {
		t.Fatal("missing or unexpected permit")
	}
	if !dockerWalletCommand(t, ctx, dir, true, sig, "authorize", "--signature-stdin").Paired {
		t.Fatal("authorization failed")
	}
	dockerWalletCommand(t, ctx, dir, false, sig, "authorize", "--signature-stdin")
}

func authorizeFork(t *testing.T, ctx context.Context, w *settlement.Wallet, fund settlement.Request) {
	t.Helper()
	execute := func(q settlement.Request) settlement.Result {
		r, err := w.Execute(ctx, q)
		if err != nil {
			t.Fatal("fork approval", q.Action, err)
		}
		return r
	}
	pair := execute(settlement.Request{Action: "challenge"})
	execute(settlement.Request{Action: "pair", Signature: "0x" + signDecision(t, ctx, walletDecision{Decision: pair.Decision})})
	fund.Purpose, fund.Action = "fund", "prepare"
	r := execute(fund)
	auth, permit, err := base.TypedData(r.Decision, r.Cost, r.Digest, r.PermitDigest)
	if err != nil {
		t.Fatal("fork typed data", err)
	}
	sig := signDecision(t, ctx, walletDecision{Decision: r.Decision, Typed: auth, Permit: permit})
	if len(sig) != 260 {
		t.Fatal("fork funding requires permit")
	}
	execute(settlement.Request{Action: "authorize", Signature: "0x" + sig[:130], PermitSignature: "0x" + sig[130:]})
}
