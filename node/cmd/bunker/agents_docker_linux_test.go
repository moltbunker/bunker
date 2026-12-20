//go:build integration && linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/chain/base"
	"bunker.local/node/internal/discovery"
	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/p2p/loopback"
	"bunker.local/node/internal/profile"
	"bunker.local/node/internal/records"
	pb "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/settlement"
	"bunker.local/node/internal/wasmapp"
)

// Only the coordinator controls provider processes. The container has no
// access to a Docker socket, host files or real signing material.
func TestDockerFleet(t *testing.T) {
	mode := os.Getenv("BUNKER_TEST_FLEET")
	if mode != "delegated" && mode != "restricted" {
		t.Skip("requires the isolated Docker fleet driver")
	}
	paid := os.Getenv("BUNKER_TEST_EVM") == "1"
	if paid && mode != "delegated" {
		t.Fatal("local escrow requires serving providers")
	}
	desktopMode, linuxCheckout := false, false
	var payerOwner string
	var payerWords [12]string
	timeout := 11 * time.Minute
	if paid {
		if _, err := os.Stat("/lab/desktop-mode"); err == nil {
			desktopMode = true
			timeout = 18 * time.Minute
		} else if !errors.Is(err, os.ErrNotExist) {
			t.Fatal("cannot read desktop mode", err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	put := func(name, value string) {
		t.Helper()
		if err := os.WriteFile("/lab/"+name, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	get := func(name string) []byte {
		t.Helper()
		wait := 90 * time.Second
		if name == "desktop-extended" || name == "desktop-refunded" {
			wait = 6 * time.Minute
		}
		for end := time.Now().Add(wait); ctx.Err() == nil && time.Now().Before(end); time.Sleep(150 * time.Millisecond) {
			if raw, err := os.ReadFile("/lab/" + name); err == nil {
				return raw
			}
		}
		t.Fatal("missing", name)
		return nil
	}
	start, stop, contact := daemonControls(t, ctx, "/lab/bunkerd")
	if paid && !desktopMode {
		if _, err := os.Stat("/lab/linux-checkout"); err == nil {
			linuxCheckout = true
			payerOwner, payerWords = linuxTestOwner(t)
			put("linux-payer", linuxTestPayer(t))
		}
	}
	owner := &testDaemon{name: "owner", dir: "/lab/owner", args: []string{"--agents", "--show-contact"}}
	defer stop(owner, syscall.SIGTERM)
	start(owner)
	key := contact(owner)
	stop(owner, syscall.SIGTERM)
	put("contact", key)
	issuer, issuerKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	list := discovery.Meeting{Network: "wasm", Generation: 1, Issuer: [32]byte(issuer)}
	for _, line := range strings.Split(strings.TrimSpace(string(get("points"))), "\n") {
		fields := strings.Fields(line)
		var pub [32]byte
		if len(fields) != 2 || !decodePin(fields[0], &pub) {
			t.Fatal("invalid contact")
		}
		list.Points = append(list.Points, discovery.Point{Public: pub, Addrs: fields[1:]})
	}
	if len(list.Points) != 4 {
		t.Fatal("need four different hosting nodes")
	}
	body, err := list.NodesPayload()
	if err != nil {
		t.Fatal(err)
	}
	signedList, err := records.Seal(issuerKey, body)
	if err != nil {
		t.Fatal(err)
	}
	if linuxCheckout {
		// The signer sees exactly the four invitations. Only a detached
		// signature returns to the CLI, which never receives the issuer key.
		key := hex.EncodeToString(issuer)
		const request = "/lab/hosts.bin"
		args := []string{"host-list", "prepare", "--issuer", key, "--generation", "1", "--out", request}
		for _, point := range list.Points {
			args = append(args, buildHex(point.Public)+"="+strings.Join(point.Addrs, ","))
		}
		linuxTestCLI(t, nil, args...)
		linuxTestCLI(t, nil, "host-list", "inspect", request, "--issuer", key)
		input, err := list.NodesSigningInput()
		if err != nil || !bytes.Equal(get("hosts.bin"), input) {
			t.Fatal("host list changed before approval")
		}
		put("hosts.sig", string(ed25519.Sign(issuerKey, input)))
		linuxTestCLI(t, nil, "host-list", "seal", request, "--issuer", key, "--signature", "/lab/hosts.sig", "--out", "/lab/nodes.cbor")
		linuxTestCLI(t, nil, "host-list", "verify", "/lab/nodes.cbor", "--issuer", key)
		if !bytes.Equal(get("nodes.cbor"), signedList) {
			t.Fatal("signed host list differs")
		}
		t.Log("operator verified four hosts and a detached issuer signature")
	} else {
		put("nodes.cbor", string(signedList))
	}
	owner.args = []string{"--agents", "--network", "wasm", "--reach", "network", "--nodes", "/lab/nodes.cbor", "--nodes-issuer", hex.EncodeToString(issuer)}
	var pins struct{ Payer, Token, Escrow string }
	if paid {
		if err := json.Unmarshal(get("evm.json"), &pins); err != nil || pins.Payer == "" || pins.Token == "" || pins.Escrow == "" {
			t.Fatal("missing local chain pins", err)
		}
		owner.args = append(owner.args, "--local-evm", "/lab/evm.json")
		if desktopMode {
			owner.args = append(owner.args, "--desktop-lifecycle")
		}
		checkers := strings.Fields(string(get("checker-peers")))
		if len(checkers) != 3 {
			t.Fatal("expected three independent checker peers")
		}
		for _, checker := range checkers {
			owner.args = append(owner.args, "--local-evm-checker", checker)
		}
	}
	start(owner)
	if paid && !desktopMode && !linuxCheckout {
		pairLocalWallet(t, ctx, owner.dir)
	}
	c := agentControl{owner.dir}
	run := func(ok bool, label string, args ...string) []byte {
		t.Helper()
		call, cancel := context.WithTimeout(ctx, 135*time.Second)
		defer cancel()
		cmd := exec.CommandContext(call, "/lab/bunker", args...)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if (err == nil) != ok || call.Err() != nil {
			t.Fatalf("%s: %v, %s", label, err, stderr.String())
		}
		if !ok {
			exit, exited := err.(*exec.ExitError)
			if !exited || exit.ExitCode() != 1 || !json.Valid(stderr.Bytes()) {
				t.Fatalf("%s did not return a CLI refusal: %v", label, err)
			}
			return stderr.Bytes()
		}
		if !json.Valid(out) {
			t.Fatalf("%s: expected JSON", label)
		}
		return out
	}
	cli := func(ok bool, args ...string) []byte {
		t.Helper()
		return run(ok, "agents "+args[0], append([]string{"agents", "--profile", owner.dir, "--json"}, args...)...)
	}
	type payment struct {
		Action, Agent, Release, State, Payer, Token, Escrow string

		Hours     uint32
		Chain     string `json:"chain_id"`
		Balance   string `json:"balance_wei"`
		Allowance string `json:"allowance_wei"`
		Cost      string `json:"cost_wei"`
		Deposited string `json:"deposited_wei"`
		Spent     string `json:"spent_wei"`
		Refunded  string `json:"refunded_wei"`
	}
	wallet := func(ok bool, action, id, release string, options ...string) payment {
		t.Helper()
		args := []string{"wallet", "evm", action, id, "--release", release, "--node", owner.dir, "--json"}
		if ok && (action == "fund" || action == "extend" || action == "refund") {
			authorizeWallet(t, ctx, owner.dir, id, release, action, options...)
		}
		out := run(ok, "wallet evm "+action, append(args, options...)...)
		var result payment
		if !ok {
			reason := "agent or escrow state"
			if action == "fund" {
				reason = "--max-wei limit"
			}
			if !bytes.Contains(out, []byte(reason)) {
				t.Fatalf("unexpected wallet %s refusal: %s", action, out)
			}
			return result
		}
		if err := json.Unmarshal(out, &result); err != nil || result.Action != action || result.Agent != id ||
			result.Release != release || result.Chain != "31337" || result.Payer != pins.Payer ||
			result.Token != pins.Token || result.Escrow != pins.Escrow || result.Allowance != "0" {
			t.Fatal("wallet returned unexpected local escrow details for", action, err)
		}
		if action == "status" || action == "refund" {
			desktop, err := api.Dial(ctx, owner.dir, "desktop")
			if err != nil {
				t.Fatal("desktop connection", err)
			}
			defer desktop.Close()
			agent, _ := hex.DecodeString(id)
			pin, _ := hex.DecodeString(release)
			s, err := desktop.LocalPayment(ctx, &pb.LocalPaymentRequest{Header: desktop.Header(""), Action: "status", Agent: agent, Release: pin})
			if err != nil || s.State != result.State || s.BalanceWei != result.Balance || s.DepositedWei != result.Deposited || s.SpentWei != result.Spent || s.RefundedWei != result.Refunded || s.Payer != result.Payer {
				t.Fatal("paired desktop and CLI disagree on payment", err)
			}
			b, err := desktop.LocalPayment(ctx, &pb.LocalPaymentRequest{Header: desktop.Header(""), Action: "balance"})
			var account payment
			raw := run(true, "wallet evm balance", "wallet", "evm", "balance", "--node", owner.dir, "--json")
			if err != nil || json.Unmarshal(raw, &account) != nil || b.BalanceWei != result.Balance || account.Balance != result.Balance || b.Payer != account.Payer || account.Payer != result.Payer {
				t.Fatal("wallet balance mismatch", err)
			}
		}
		return result
	}
	wei := func(tokens int) string {
		if tokens == 0 {
			return "0"
		}
		return fmt.Sprintf("%d000000000000000000", tokens)
	}
	initialTokens := 1_000_000
	check := func(p payment, state string, hours uint32, deposited, spent, refunded int) {
		t.Helper()
		if p.State != state || p.Hours != hours || p.Deposited != wei(deposited) || p.Spent != wei(spent) ||
			p.Refunded != wei(refunded) || p.Balance != wei(initialTokens-deposited+refunded) {
			t.Fatalf("unexpected %s result, got %s for %d hours, deposited %s, spent %s, refunded %s, balance %s",
				p.Action, p.State, p.Hours, p.Deposited, p.Spent, p.Refunded, p.Balance)
		}
	}
	pub, signer, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	component, receipt := sha256.Sum256(get("build/agent.wasm")), sha256.Sum256(get("build/receipt.json"))
	prepare := []string{"prepare", "/lab/build", "--name", "shift", "--request-id", "fleet1", "--public", "--nodes", "--owner", hex.EncodeToString(pub), "--sha256", buildHex(component), "--receipt-sha256", buildHex(receipt), "--input", "xyz"}
	if paid {
		prepare = append(prepare, "--days", "32")
	} else {
		prepare = append(prepare, "--minutes", "30")
	}
	if out := cli(false, prepare...); !bytes.Contains(out, []byte("fewer than four")) {
		t.Fatalf("unexpected refusal: %s", out)
	}
	if agents, err := c.list(ctx); err != nil || len(agents) != 0 {
		t.Fatal("refusal left a draft", err)
	}
	t.Log("three hosts refused without retaining a draft")
	put("join", "3")
	get("joined")
	wait := func(agent [32]byte) {
		t.Helper()
		if a, err := c.until(ctx, agent, pb.Agent_STATE_SERVING); err != nil || aliveClones(a) != 3 {
			t.Fatal("expected three serving clones", err)
		}
	}
	type deployment struct {
		record              wasmapp.Release
		release, activation [32]byte
		approval            []byte
		primary             int
	}
	deploy := func(name string) deployment {
		t.Helper()
		prepare[3], prepare[5] = name, "deployment-"+name
		raw := cli(true, prepare...)
		var draft struct {
			Agent   string
			Release string `json:"release_sha256"`
			Payload string `json:"release_hex"`
		}
		if err := json.Unmarshal(raw, &draft); err != nil {
			t.Fatal(err)
		}
		id, pin := draft.Agent, draft.Release
		payload, err := hex.DecodeString(draft.Payload)
		if err != nil || buildHex(sha256.Sum256(payload)) != pin {
			t.Fatal("wrong release digest")
		}
		if !bytes.Equal(raw, cli(true, prepare...)) {
			t.Fatal("prepare retry changed the release")
		}
		prepare[3] = "second"
		cli(false, prepare...)
		signed, err := records.Seal(signer, payload)
		if err != nil {
			t.Fatal(err)
		}
		r, err := wasmapp.VerifyRelease(signed, [32]byte(pub), sha256.Sum256(payload), time.Now())
		if err != nil || buildHex(r.Agent) != id || r.Component != component || r.Receipt != receipt || string(r.Probe) != "xyz" {
			t.Fatal("release mismatch", err)
		}
		if len(r.Endpoints) != 3 || len(r.Spares) != 3 {
			t.Fatal("wrong placement")
		}
		primary := -1
		used := map[int]bool{}
		for slot, endpoint := range r.Endpoints {
			matched := false
			for i, node := range list.Points {
				prefix, _, _ := strings.Cut(node.Addrs[0], "/tcp/")
				var port int
				if _, err := fmt.Sscanf(endpoint, prefix+"/tcp/%d", &port); err == nil && port > 42000+1000*i && port <= 42512+1000*i {
					if slot == 0 {
						primary = i
					}
					used[i], matched = true, true
				}
			}
			if !matched {
				t.Fatal("unrecognized placement")
			}
		}
		if len(used) != 3 {
			t.Fatal("clones share a node")
		}
		put("release.hex", hex.EncodeToString(signed))
		cli(false, "enroll", id, "--release", buildHex(component), "--approval", "/lab/release.hex")
		if paid {
			cli(false, "enroll", id, "--release", pin, "--approval", "/lab/release.hex")
			hours := 720
			if name == "failed" {
				hours = 2
			} else if name == "expired" {
				hours = 1
			}
			term, amount := strconv.Itoa(hours), hours*300
			quote := wallet(true, "quote", id, pin, "--hours", term)
			check(quote, "missing", uint32(hours), 0, 0, 0)
			if quote.Cost != wei(amount) {
				t.Fatal("unexpected three-provider quote")
			}
			wallet(false, "fund", id, pin, "--hours", term, "--max-wei", wei(amount-1))
			check(wallet(true, "status", id, pin), "missing", 0, 0, 0, 0)
			if name == "failed" {
				put("gas-test", "ready")
				get("gas-empty")
				dockerWalletCommand(t, ctx, owner.dir, false, "", "prepare", id, "--release", pin, "--for", "fund", "--hours", term, "--max-wei", quote.Cost)
				check(wallet(true, "status", id, pin), "missing", 0, 0, 0, 0)
				put("gas-refused", "ok")
				get("gas-restored")
				// Pairing by itself cannot authorize a transfer.
				dockerWalletCommand(t, ctx, owner.dir, false, "", "fund", id, "--release", pin, "--hours", term, "--max-wei", quote.Cost)
			}
			for range 2 {
				check(wallet(true, "fund", id, pin, "--hours", term, "--max-wei", quote.Cost), "funded", uint32(hours), amount, 0, 0)
			}
			put("funded-"+name, "0x"+id+" 0x"+pin)
			get("funded-ok-" + name)
		}
		cli(true, "enroll", id, "--release", pin, "--approval", "/lab/release.hex")
		if mode == "restricted" {
			cli(false, "prove", id, "--release", pin)
			cli(false, "ask", id, "xyz")
			t.Log("enrolled on four restricted hosts, no proof or pre-activation reply")
			return deployment{}
		}
		if _, err := c.until(ctx, r.Agent, pb.Agent_STATE_READY); err != nil {
			t.Fatal("ready", err)
		}
		var proof map[string]string
		if err := json.Unmarshal(cli(true, "prove", id, "--release", pin), &proof); err != nil {
			t.Fatal(err)
		}
		packet, err := hex.DecodeString(proof["evidence_hex"])
		activation, actErr := r.Activation(time.Now())
		digest := sha256.Sum256(activation)
		if err != nil || actErr != nil || proof["activation_sha256"] != buildHex(digest) || r.VerifyEvidence(signed, packet, digest, time.Now()) != nil {
			t.Fatal("invalid activation evidence")
		}
		cli(false, "activate", id, "--release", pin, "--approval", "/lab/release.hex")
		if paid && name == "failed" {
			// A valid activation envelope signed by the node-list issuer cannot
			// substitute for the release owner's separate approval.
			wrong, err := records.Seal(issuerKey, activation)
			if err != nil {
				t.Fatal(err)
			}
			put("wrong.hex", hex.EncodeToString(wrong))
			cli(false, "activate", id, "--release", pin, "--approval", "/lab/wrong.hex")
			cli(false, "ask", name, "xyz")
			cli(true, "stop", name)
			check(wallet(true, "status", id, pin), "funded", 2, 600, 0, 0)
			put("stopped-failed", "ok")
			get("stopped-ok-failed")
			check(wallet(true, "refund", id, pin), "refunded", 2, 600, 0, 600)
			put("refund-failed", "ok")
			get("refund-ok-failed")
			cli(true, "remove", name)
			t.Log("rejected activation after three proofs, stopped providers and recovered all 600 BUNKER")
			return deployment{}
		}
		approval, err := records.Seal(signer, activation)
		if err != nil {
			t.Fatal(err)
		}
		put("approval.hex", hex.EncodeToString(approval))
		if paid {
			authorizeWallet(t, ctx, owner.dir, id, pin, "activate")
		}
		cli(true, "activate", id, "--release", pin, "--approval", "/lab/approval.hex")
		wait(r.Agent)
		return deployment{r, sha256.Sum256(payload), digest, approval, primary}
	}
	ask := func(name string) {
		t.Helper()
		var result struct {
			Reply []byte `json:"reply_base64"`
			Slot  int
		}
		if json.Unmarshal(cli(true, "ask", name, "xyz"), &result) != nil || string(result.Reply) != "abc" || result.Slot < 1 || result.Slot > 3 {
			t.Fatal("wrong agent reply")
		}
	}
	if linuxCheckout {
		draft := runLinuxCheckout(t, owner.dir, payerOwner, payerWords, put, get)
		ask("shift")
		monitor := linuxTestCLI(t, nil, "--node", owner.dir, "--json", "monitor", "shift", "--nodes", "--duration", "3s", "--interval", "1s")
		lines := bytes.Split(bytes.TrimSpace(monitor), []byte{'\n'})
		var summary cloneSummary
		if len(lines) < 3 || json.Unmarshal(lines[len(lines)-1], &summary) != nil || summary.Unhealthy != 0 ||
			!summary.Complete || summary.LastState != "healthy" || bytes.Contains(monitor, []byte(draft.ID)) {
			t.Fatal("live monitoring did not report a healthy four-node deployment")
		}
		t.Logf("health monitor returned %d healthy samples", summary.Samples)
		check(wallet(true, "status", draft.ID, draft.Release), "active", 722, 216_600, 0, 0)
		stop(owner, syscall.SIGTERM)
		put("linux-offline", "ok")
		get("paid")
		start(owner)
		var id [32]byte
		if !decodePin(draft.ID, &id) {
			t.Fatal("invalid draft")
		}
		wait(id)
		ask("shift")
		cli(true, "stop", "shift")
		linuxTestRefund(t, owner.dir, draft)
		check(wallet(true, "status", draft.ID, draft.Release), "refunded", 722, 216_600, 300, 216_300)
		cli(true, "remove", "shift")
		put("linux-refunded", "ok")
		get("linux-refund-ok")
		return
	}
	if desktopMode {
		// The desktop performs every wallet operation, including the new
		// pairing after restart. Observe the same account through the CLI.
		put("desktop-ready", "ok")
		get("desktop-extended")
		agents, err := c.list(ctx)
		if err != nil {
			t.Fatal("cannot list desktop deployment", err)
		}
		shift := desktopShift(t, agents, component)
		id, pin := hex.EncodeToString(shift.Id), hex.EncodeToString(shift.Release)
		wait([32]byte(shift.Id))
		ask("shift")
		check(wallet(true, "status", id, pin), "active", 722, 216_600, 0, 0)
		t.Log("desktop deployed shift, three clones serving, CLI verified shift(xyz) = abc and 722 funded hours")
		stop(owner, syscall.SIGTERM)
		put("desktop-offline", "ok")
		get("paid")
		start(owner)
		put("desktop-restarted", "ok")
		get("desktop-refunded")
		check(wallet(true, "status", id, pin), "refunded", 722, 216_600, 300, 216_300)
		cli(false, "start", "shift")
		cli(true, "remove", "shift")
		if agents, err := c.list(ctx); err != nil || len(agents) != 0 {
			t.Fatal("refunded desktop deployment remains", err)
		}
		t.Log("CLI verified one paid hour and desktop refund of 216,300 BUNKER after restart")
		return
	}
	if paid {
		deploy("failed")
	}
	first := deploy("shift")
	if mode == "restricted" {
		return
	}
	r := first.record
	id := buildHex(r.Agent)
	pin := buildHex(first.release)
	ask("shift")
	t.Log("three independent clone proofs checked, signed activation accepted, shift(xyz) = abc")
	if paid {
		check(wallet(true, "status", id, pin), "active", 720, 216_000, 0, 0)
		put("active", "ok")
		get("active-ok")
		check(wallet(true, "extend", id, pin, "--hours", "722", "--max-wei", wei(600)), "active", 722, 216_600, 0, 0)
		wallet(false, "refund", id, pin)
		put("extended", "ok")
		get("extended-ok")
	}
	stop(owner, syscall.SIGTERM)
	func() {
		if paid {
			// Only public, signed material crosses the container boundary.
			request, err := json.Marshal(checkerRequest{
				Owner: buildHex(r.Owner), Agent: id, Release: pin,
				Signed: string(get("release.hex")), Approval: hex.EncodeToString(first.approval),
			})
			if err != nil {
				t.Fatal(err)
			}
			put("checker-request", string(request))
			get("paid")
			t.Log("owner offline, three checker peers verified all three providers")
			return
		}
		lock, err := profile.OpenExisting(filepath.Join(owner.dir, "agents", id[:16], "reader"))
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Close()
		readerID, err := peer.LoadExisting(lock.Dir())
		if err != nil {
			t.Fatal(err)
		}
		defer readerID.Close()
		cfg := p2p.Config{Enabled: true, Network: "wasm", OutboundOnly: true, Reach: loopback.Network}
		spare, _ := r.SpareFor(1)
		cfg.Invited = append(cfg.Invited, spare.Key[:])
		for i := range r.Providers {
			cfg.Invited = append(cfg.Invited, r.Providers[i][:])
		}
		reader, err := p2p.Start(ctx, readerID, cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer reader.Close()
		answers := func(k [32]byte, endpoint string) bool {
			call, done := context.WithTimeout(ctx, 5*time.Second)
			defer done()
			query := p2p.WasmRequest{Release: first.release, Activation: first.activation, Approval: first.approval, Route: "shift", Input: []byte("xyz")}
			reply, err := reader.QueryWasm(call, p2p.Contact{PublicKey: k[:], Addrs: []string{endpoint}}, query)
			return err == nil && string(reply) == "abc"
		}
		up := func(i int) bool {
			for range 4 {
				if answers(r.Providers[i], r.Endpoints[i]) {
					return true
				}
				time.Sleep(time.Second)
			}
			return false
		}
		if !up(0) || !up(1) || !up(2) || answers(spare.Key, spare.Endpoint) {
			t.Fatal("bad placement with owner stopped")
		}
		t.Log("owner offline, all three primaries answered and the spare was idle")
		put("down", fmt.Sprint(first.primary))
		get("offline")
		from := time.Now()
		for !answers(spare.Key, spare.Endpoint) {
			if time.Since(from) > 3*time.Minute || (!up(1) && !up(2)) {
				t.Fatal("lost agent during failover")
			}
			time.Sleep(2 * time.Second)
		}
		t.Log("cold spare replied after", time.Since(from).Round(time.Second))
		put("up", fmt.Sprint(first.primary))
		get("online")
		from = time.Now()
		for stable := 0; stable < 3; {
			if time.Since(from) > 5*time.Minute {
				t.Fatal("failed to hand back to primary")
			}
			if up(0) && !answers(spare.Key, spare.Endpoint) {
				stable++
			} else {
				stable = 0
			}
			time.Sleep(2 * time.Second)
		}
		t.Log("primary recovered and spare stepped down after", time.Since(from).Round(time.Second))
	}()
	start(owner)
	if paid {
		pairLocalWallet(t, ctx, owner.dir)
	}
	wait(r.Agent)
	ask("shift")
	cli(false, "remove", "shift")
	if paid {
		check(wallet(true, "status", id, pin), "active", 722, 216_600, 300, 0)
		wallet(false, "extend", id, pin, "--hours", "724", "--max-wei", wei(600))
		cli(true, "stop", "shift")
		cli(false, "ask", "shift", "xyz")
		cli(false, "remove", "shift")
		for range 2 {
			check(wallet(true, "refund", id, pin), "refunded", 722, 216_600, 300, 216_300)
		}
		put("refund-shift", "ok")
		get("refund-ok-shift")
		cli(false, "start", "shift")
		cli(true, "remove", "shift")
		if agents, err := c.list(ctx); err != nil || len(agents) != 0 {
			t.Fatal("refunded deployments remain", err)
		}
		t.Log("restarted owner verified one paid hour, refunded 216,300 BUNKER while paused and removed the stopped agent")
		initialTokens -= 300
		short := deploy("expired")
		ask("expired")
		put("active-expired", "ok")
		get("term-ended")
		deadline, done := context.WithTimeout(ctx, 40*time.Second)
		defer done()
		if _, err := c.until(deadline, short.record.Agent, pb.Agent_STATE_STOPPED); err != nil {
			t.Fatal("prepaid term did not stop", err)
		}
		cli(false, "start", "expired")
		cli(false, "ask", "expired", "xyz")
		check(wallet(true, "refund", buildHex(short.record.Agent), buildHex(short.release)), "refunded", 1, 300, 0, 300)
		put("refund-expired", "ok")
		get("refund-ok-expired")
		cli(true, "remove", "expired")
		t.Log("expired term stopped automatically, no checker votes and all 300 BUNKER returned")
		stop(owner, syscall.SIGTERM)
		checkOrphanedPayment(t, ctx, put, get)
		return
	}
	cli(true, "stop", "shift")
	cli(false, "ask", "shift", "xyz")
	cli(true, "start", "shift")
	wait(r.Agent)
	ask("shift")
	names := []string{"shift", "shift-2", "shift-3", "shift-4"}
	for _, name := range names[1:] {
		deploy(name)
	}
	for _, name := range names {
		ask(name)
	}
	agents, err := c.list(ctx)
	if err != nil || len(agents) != len(names) {
		t.Fatal("missing deployments", err)
	}
	for _, a := range agents {
		if a.State != pb.Agent_STATE_SERVING || aliveClones(a) != 3 {
			t.Fatal("missing a serving clone")
		}
	}
	t.Log("four concurrent deployments, twelve serving clones, all four replied")
	for _, name := range names {
		cli(true, "stop", name)
		cli(true, "remove", name)
		cli(false, "ask", name, "xyz")
	}
	if agents, err := c.list(ctx); err != nil || len(agents) != 0 {
		t.Fatal("removed deployments remain", err)
	}
	t.Log("owner restarted, verified another reply and removed all deployments")
}

// Keep the disputed journal separate. A real placed draft cannot be removed
// while the daemon cannot account for its funding receipt.
func checkOrphanedPayment(t *testing.T, ctx context.Context, put func(string, string), get func(string) []byte) {
	t.Helper()
	dir := t.TempDir()
	open := func() *settlement.Wallet {
		t.Helper()
		w, err := settlement.Open(ctx, dir, "/lab/evm.json")
		if err != nil {
			t.Fatal("open disposable settlement journal", err)
		}
		return w
	}
	w := open()
	q := settlement.Request{
		Action: "fund", Hours: 2, MaxWei: "600000000000000000000",
		Agent: sha256.Sum256([]byte("fork-test-agent")), Release: sha256.Sum256([]byte("fork-test-release")),
		Draft: true, Stopped: true, Expires: time.Now().Add(24 * time.Hour).Unix(),
	}
	put("fork-prepare", "0x"+buildHex(q.Agent)+" 0x"+buildHex(q.Release))
	get("fork-ready")
	authorizeFork(t, ctx, w, q)
	result, err := w.Execute(ctx, q)
	if err != nil || result.Summary.Status != 1 || result.Summary.Deposited != q.MaxWei || result.TxHash == "" {
		t.Fatal("missing reservation before chain rollback", err)
	}
	put("fork-funded", result.TxHash)
	get("fork-reverted")
	_, err = open().Execute(ctx, q)
	if !errors.Is(err, base.ErrPending) && !errors.Is(err, base.ErrReceipt) && !errors.Is(err, base.ErrConflict) {
		t.Fatal("expected a missing or displaced funding receipt after rollback", err)
	}
	put("fork-refused", "ok")
	get("fork-ok")
	t.Log("reopened settlement journal refused replay after funding receipt left the local chain")
}
