//go:build integration && linux

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func linuxTestPayer(t *testing.T) string {
	t.Helper()
	var payer string
	for _, vault := range []string{linuxTestVault, linuxTestRestored} {
		raw := linuxTestCLI(t, func(expect func(string) string, enter func(string)) {
			expect("Owner passphrase: ")
			enter(linuxTestPhrase)
		}, "--json", "wallet", "evm", "address", "--vault", vault)
		var result struct{ Address string }
		if json.Unmarshal(raw, &result) != nil || len(result.Address) != 42 || payer != "" && result.Address != payer {
			t.Fatal("restored wallet does not match")
		}
		payer = result.Address
	}
	return payer
}

func paymentDialogue(words [12]string, prompts ...string) func(func(string) string, func(string)) {
	return func(expect func(string) string, enter func(string)) {
		for _, action := range prompts {
			expect("Type approve to sign: ")
			enter("approve")
			expect("Owner passphrase: ")
			enter(linuxTestPhrase)
			if action == "fund" || action == "extend" {
				expect("Word 1: ")
				enter(strings.Join(words[:], " "))
			}
		}
	}
}

// Use one fresh test container for the terminal, the isolated Anvil payer and
// the owner. Only public IDs, addresses and signed agent records leave it.
func runLinuxCheckout(t *testing.T, dir, owner string, words [12]string, put func(string, string), get func(string) []byte) agentView {
	t.Helper()
	pre := []string{"--json", "--node", dir, "deploy", "/lab/build", "--input", "xyz", "--name", "shift", "--days", "31", "--nodes"}
	raw := linuxTestCLI(t, nil, append(pre, "--plan")...)
	if !bytes.Contains(raw, []byte("216000 test BUNKER for 720 hours")) {
		t.Fatal("incorrect local EVM preview")
	}
	var a agentView
	if json.Unmarshal(linuxTestCLI(t, nil, append(pre, "--prepare-only", "--owner", owner)...), &a) != nil ||
		a.Owner != owner || a.State != "prepared" || len(a.ID) != 64 || len(a.Release) != 64 {
		t.Fatal("payment draft")
	}
	args := []string{"--json", "--node", dir, "wallet", "evm", "checkout", a.ID, "--release", a.Release, "--vault", linuxTestRestored}
	term := append(args, "--hours", "720")
	quote := linuxTestCLI(t, nil, append(term, "--plan")...)
	if !bytes.Contains(quote, []byte("216000000000000000000000")) {
		t.Fatal("expected 720-hour charge")
	}
	for _, amount := range []string{"1", "216000000000000000000000"} {
		if exec.CommandContext(t.Context(), "/lab/bunker", append(term, "--max-wei", amount, "--yes")...).Run() == nil {
			t.Fatal("charged a draft without wallet consent")
		}
	}
	t.Log("signed runtime preview, quote, cap and terminal controls checked")
	pay := append(term, "--max-wei", "216000000000000000000000")
	linuxTestCLI(t, paymentDialogue(words, "pair", "fund", "activate"), pay...)
	put("linux-funded", "0x"+a.ID+" 0x"+a.Release)
	get("linux-funded-ok")
	// The draft survives a missed activation approval. The previous funding
	// receipt leaves only the activation decision to review again.
	linuxTestCLI(t, paymentDialogue(words, "activate"), pay...)
	t.Log("funded once, reauthorized activation without another charge")
	var active agentView
	raw = linuxTestCLI(t, func(expect func(string) string, enter func(string)) {
		for range 2 {
			expect("Owner passphrase: ")
			enter(linuxTestPhrase)
		}
	}, "--json", "--node", dir, "resume", a.ID, "--release", a.Release, "--vault", linuxTestRestored)
	if json.Unmarshal(raw, &active) != nil || active.ID != a.ID || active.Release != a.Release || active.State != "serving" || active.ClonesAlive != 3 {
		t.Fatal("activation did not match the reviewed release")
	}
	put("linux-active", "ok")
	get("linux-active-ok")
	extend := append(args, "--hours", "722", "--max-wei", "600000000000000000000")
	linuxTestCLI(t, paymentDialogue(words, "extend"), extend...)
	linuxTestCLI(t, nil, extend...)
	dir = filepath.Join(dir, "agents", a.ID[:16])
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || len(b) == 0 || len(b) > 32768 {
			t.Fatal("missing public signed record")
		}
		return strings.TrimSpace(string(b))
	}
	request, err := json.Marshal(checkerRequest{Owner: owner, Agent: a.ID, Release: a.Release, Signed: read("release.hex"), Approval: read("activation.hex")})
	if err != nil {
		t.Fatal("checker handoff")
	}
	put("checker-request", string(request))
	t.Log("activated three clones and extended once to 722 hours")
	return a
}

func linuxTestRefund(t *testing.T, dir string, a agentView) {
	t.Helper()
	args := []string{"--json", "--node", dir, "wallet", "evm", "checkout", a.ID, "--release", a.Release, "--refund", "--vault", linuxTestRestored}
	linuxTestCLI(t, paymentDialogue([12]string{}, "pair", "refund"), args...)
	linuxTestCLI(t, nil, args...)
	t.Log("paired again after restart and retried refund without a second transfer")
}
