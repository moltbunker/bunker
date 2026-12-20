//go:build integration && linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/records"
	pb "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/wallet"
)

// Price a single synthetic order through the installed programs. The test
// issuer is generated in memory. Only the public pin goes to the simulator.
func TestSignedOfferCLI(t *testing.T) {
	if os.Getenv("BUNKER_TEST_FLEET") != "restricted" {
		t.Skip("requires isolated Docker test binaries")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "sim")
	start := func(extra ...string) func() {
		t.Helper()
		d := exec.CommandContext(ctx, "/lab/bunkerd", append([]string{"wallet-sim", "--profile", dir}, extra...)...)
		log := new(nodeLog)
		d.Stdout, d.Stderr = log, log
		if err := d.Start(); err != nil {
			t.Fatal(err)
		}
		for end := time.Now().Add(10 * time.Second); !log.has(`"msg":"ready"`); time.Sleep(50 * time.Millisecond) {
			if time.Now().After(end) {
				_ = d.Process.Kill()
				_ = d.Wait()
				t.Fatal("wallet simulator did not start", log.tail())
			}
		}
		return func() {
			if err := d.Process.Signal(syscall.SIGTERM); err != nil {
				t.Fatal(err)
			}
			if err := d.Wait(); err != nil {
				t.Fatal(err)
			}
		}
	}
	payer, payerKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	stop := start("--credit-units", "1000000", "--hourly-units", "300", "--offer-issuer", hex.EncodeToString(pub), "--payer", hex.EncodeToString(payer))
	type view struct {
		Account   string
		Payer     string
		Issuer    string `json:"offer_issuer"`
		Available string `json:"available_units"`
		Payment   struct {
			Digest   string `json:"terms_sha256"`
			Total    string `json:"total_units"`
			Limit    string `json:"max_units"`
			State    string
			Decision string
		}
	}
	run := func(ok bool, approval []byte, args ...string) view {
		t.Helper()
		cmd := exec.CommandContext(ctx, "/lab/bunker", append([]string{"--node", dir, "--json", "wallet"}, args...)...)
		if approval != nil {
			cmd.Stdin = bytes.NewBufferString(hex.EncodeToString(approval) + "\n")
		}
		out, err := cmd.Output()
		var got view
		if (err == nil) != ok || ctx.Err() != nil || ok && json.Unmarshal(out, &got) != nil {
			method := "balance"
			if len(args) > 0 {
				method = args[0]
			}
			t.Fatal("wallet command", method, err)
		}
		return got
	}
	cli := func(ok bool, args ...string) view { t.Helper(); return run(ok, nil, args...) }
	initial := cli(true)
	if initial.Issuer != hex.EncodeToString(pub) || initial.Payer != hex.EncodeToString(payer) {
		t.Fatal("wrong issuer or payer")
	}
	now := uint64(time.Now().Unix())
	price := wallet.PriceOffer{Domain: wallet.OfferDomain, Version: 1, Network: wallet.Network, Asset: wallet.Asset, Account: initial.Account,
		Operation: "op1", Order: "order1", Slots: 3, Hours: 720, HourlyUnits: 300, Issued: now, Expires: now + 120, Cancellation: wallet.UnservedHours}
	body, err := records.Canonical(price)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := records.Seal(key, body)
	if err != nil {
		t.Fatal(err)
	}
	quote := []string{"quote", "order1", "--id", "op1", "--hours", "720"}
	cli(false, quote...)
	cli(false, append(quote, "--offer", hex.EncodeToString(signed), "--max-units", "215999")...)
	q := cli(true, append(quote, "--offer", hex.EncodeToString(signed), "--max-units", "216000")...)
	if q.Payment.Total != "216000" || q.Payment.Limit != "216000" || q.Available != "1000000" {
		t.Fatal("quote or cap changed")
	}
	stop()
	stop = start()
	cli(false, "quote", "second", "--id", "op2", "--hours", "720")
	resp := cli(true, "request", "op1", "--digest", q.Payment.Digest)
	if resp.Payment.State != "reserved" || resp.Available != "784000" {
		t.Fatal("reservation")
	}
	old, err := hex.DecodeString(resp.Payment.Decision)
	if err != nil || len(old) == 0 {
		t.Fatal("missing payer decision")
	}
	stop()
	stop = start()
	defer stop()
	again := cli(true, "operation", "op1")
	fresh, err := hex.DecodeString(again.Payment.Decision)
	if err != nil || len(fresh) == 0 || bytes.Equal(old, fresh) || again.Payment.Digest != q.Payment.Digest {
		t.Fatal("missing new boot challenge for the original order")
	}
	decision, err := records.DecodeUnsigned[wallet.PaymentDecision](fresh)
	if err != nil || decision.Domain != wallet.DecisionDomain || decision.Version != 1 ||
		decision.Network != price.Network || decision.Asset != price.Asset || decision.Account != price.Account ||
		!bytes.Equal(decision.Payer, payer) || !bytes.Equal(decision.OfferIssuer, pub) ||
		decision.Operation != price.Operation || decision.Order != price.Order || decision.Hours != price.Hours ||
		decision.Slots != price.Slots || decision.TotalUnits != 216000 || decision.MaxUnits != 216000 ||
		decision.Renew || decision.Cancellation != price.Cancellation || decision.Expires != price.Expires ||
		hex.EncodeToString(decision.TermsSHA256) != q.Payment.Digest {
		t.Fatal("payer decision differs from the accepted offer")
	}
	submit := []string{"submit", "op1", "--digest", q.Payment.Digest, "--signature-stdin"}
	cli(false, submit[:4]...)
	run(false, ed25519.Sign(payerKey, old), submit...)
	run(false, ed25519.Sign(key, fresh), submit...)
	desktop, err := api.Dial(ctx, dir, "desktop")
	if err != nil {
		t.Fatal(err)
	}
	defer desktop.Close()
	read, err := desktop.GetWallet(ctx, &pb.WalletQuery{Header: desktop.Header(""), OperationId: "op1"})
	if err != nil || !bytes.Equal(read.Payment.SignedOffer, signed) || read.Payment.MaxUnits != 216000 ||
		hex.EncodeToString(read.Payment.TermsSha256) != q.Payment.Digest || read.AvailableUnits != 784000 {
		t.Fatal("desktop role disagrees", err)
	}
	approved := ed25519.Sign(payerKey, fresh)
	if pending := run(true, approved, submit...); pending.Payment.State != "pending" {
		t.Fatal("missing pending payment")
	}
	run(false, approved, submit...)
	for _, step := range []string{"settle", "reorg", "reconcile"} {
		cli(true, step, "op1", "--digest", q.Payment.Digest)
	}
	closed := cli(true, "refund", "op1", "--digest", q.Payment.Digest, "--served-hours", "24")
	if closed.Available != "992800" || closed.Payment.State != "closed" {
		t.Fatal("wrong signed order refund")
	}
	for _, step := range []string{"request", "settle", "reorg", "reconcile"} {
		replay := cli(true, step, "op1", "--digest", q.Payment.Digest)
		if replay.Available != closed.Available || replay.Payment.State != "closed" {
			t.Fatal("retry changed closed order")
		}
	}
	read, err = desktop.GetWallet(ctx, &pb.WalletQuery{Header: desktop.Header(""), OperationId: "op1"})
	if err != nil || read.Payment.RefundedUnits != 208800 || read.AvailableUnits != 992800 || !bytes.Equal(read.Payment.SignedOffer, signed) {
		t.Fatal("refund differs from desktop reader", err)
	}
	t.Log("independent issuer and payer, fresh boot decision, stale and repeated decisions denied, fork and refund matched desktop reader")
}
