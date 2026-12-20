package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/profile"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/storage"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func localPaymentNode(t *testing.T, handler func(context.Context, *v1.LocalPaymentRequest) (*v1.LocalPaymentReply, error)) string {
	t.Helper()
	dir := projectNodeDir(t)
	p, err := profile.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	db, err := storage.Open(t.Context(), p.Dir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	server, err := api.Start(api.Config{Dir: p.Dir(), State: db, LocalPayment: handler})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(ctx); err != nil {
			t.Error(err)
		}
	})
	return dir
}

func TestLocalPaymentCLI(t *testing.T) {
	const amount = "300000000000000000000"
	agent, release := strings.Repeat("a", 64), strings.Repeat("b", 64)
	dir := localPaymentNode(t, func(_ context.Context, q *v1.LocalPaymentRequest) (*v1.LocalPaymentReply, error) {
		r := &v1.LocalPaymentReply{Action: q.Action, State: "missing", ChainId: 31337,
			Agent: hex.EncodeToString(q.Agent), Release: hex.EncodeToString(q.Release), Hours: q.Hours,
			Payer: "0x" + strings.Repeat("1", 40), Token: "0x" + strings.Repeat("2", 40), Escrow: "0x" + strings.Repeat("3", 40),
			BalanceWei: "900719925474099300001", AllowanceWei: "0", CostWei: "0", DepositedWei: "0", SpentWei: "0", RefundedWei: "0"}
		if q.Action != "balance" && (r.Agent != agent || r.Release != release) {
			return nil, status.Error(codes.NotFound, "release")
		}
		if q.Action == "fund" || q.Action == "extend" {
			if q.MaxWei != amount {
				return nil, status.Error(codes.ResourceExhausted, "sensitive fixture detail")
			}
			r.TxHash = "0x" + strings.Repeat("c", 64)
		}
		switch q.Action {
		case "quote":
			r.CostWei = amount
		case "fund":
			r.State, r.CostWei, r.DepositedWei = "funded", amount, amount
		case "extend":
			r.State, r.CostWei, r.DepositedWei = "active", amount, "600000000000000000000"
		case "refund":
			r.State, r.Hours, r.DepositedWei, r.RefundedWei = "refunded", 1, amount, amount
		}
		return r, nil
	})
	for _, args := range [][]string{
		{"balance"}, {"quote", agent, "--release", release, "--hours", "1"},
		{"fund", agent, "--release", release, "--hours", "1", "--max-wei", amount},
		{"status", agent, "--release", release},
		{"extend", agent, "--release", release, "--hours", "2", "--max-wei", amount},
		{"refund", agent, "--release", release},
	} {
		cmd := append([]string{"wallet", "evm"}, args...)
		cmd = append(cmd, "--node", dir)
		out, _, err := runProduct(t, append(cmd, "--json")...)
		var got map[string]any
		if err != nil || json.Unmarshal([]byte(out), &got) != nil || got["action"] != args[0] || got["chain_id"] != "31337" ||
			got["balance_wei"] != "900719925474099300001" || got["allowance_wei"] != "0" || got["request_id"] == "" || len(got) != 24 {
			t.Fatalf("%s JSON: %q %v", args[0], out, err)
		}
		if args[0] == "quote" && (got["cost_wei"] != amount || got["hours"] != float64(1)) {
			t.Fatal("quote lost fields")
		}
		if args[0] == "balance" && got["agent"] != "" {
			t.Fatal("unexpected agent")
		}
		out, _, err = runProduct(t, cmd...)
		if err != nil || !strings.Contains(out, "Local EVM 31337") || !strings.Contains(out, "Balance 900719925474099300001") {
			t.Fatalf("%s text: %q %v", args[0], out, err)
		}
	}
	out, _, err := runProduct(t, "wallet", "evm", "fund", agent, "--node", dir, "--release", release, "--hours", "1", "--max-wei", "1")
	if err == nil || out != "" || !strings.Contains(err.Error(), "--max-wei") || strings.Contains(err.Error(), "sensitive") {
		t.Fatalf("limit: %q %v", out, err)
	}
}

func TestLocalPaymentCLIRefusals(t *testing.T) {
	dir := projectNodeDir(t)
	id := strings.Repeat("a", 64)
	for _, args := range [][]string{
		{"balance", id}, {"balance", "--hours", "1"}, {"quote", id, "--release", id, "--hours", "01"},
		{"fund", id, "--release", id, "--hours", "1"}, {"fund", id, "--release", id, "--hours", "1", "--max-wei", "0"},
		{"extend", id, "--release", id, "--hours", "8785", "--max-wei", "100"},
		{"extend", id, "--release", id, "--hours", "1", "--max-wei", "100", "--max-wei", "200"},
		{"status", id}, {"status", strings.ToUpper(id), "--release", id}, {"refund", id, "--release", id, "--max-wei", "1"},
		{"challenge", id}, {"disconnect", "--release", id}, {"authorize"}, {"pair"},
		{"pair", "--signature-stdin=false"}, {"authorize", "--signature-stdin", "--signature-stdin"},
		{"prepare", id, "--release", id}, {"prepare", id, "--for", "refund"},
		{"prepare", id, "--release", id, "--for", "reserve"},
		{"prepare", id, "--release", id, "--for", "fund", "--hours", "1"},
		{"prepare", id, "--release", id, "--for", "extend", "--max-wei", "100"},
		{"prepare", id, "--release", id, "--for", "activate", "--hours", "1"},
		{"prepare", id, "--release", id, "--for", "refund", "--max-wei", "1"},
		{"prepare", id, "--release", id, "--for", "activate", "--for", "refund"},
		{"status", id, "--release", id, "--for", "refund"},
	} {
		out, _, err := runProduct(t, append([]string{"--node", dir, "wallet", "evm"}, args...)...)
		if err == nil || out != "" || strings.Contains(err.Error(), "cannot reach") {
			t.Fatalf("invalid %s: %q %v", args[0], out, err)
		}
	}
	if _, _, err := runProduct(t, "wallet", "evm", "balance"); err == nil || !strings.Contains(err.Error(), "--node") {
		t.Fatal("implicit profile")
	}
	startProjectNode(t, dir)
	if _, _, err := runProduct(t, "wallet", "evm", "balance", "--node", dir); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("ordinary node: %v", err)
	}
}

func runPaymentPipe(t *testing.T, line string, args ...string) (string, error) {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if _, err := writer.WriteString(line); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	root, _ := productRoot(args...)
	var out bytes.Buffer
	root.SetArgs(args)
	root.SetIn(reader)
	root.SetOut(&out)
	root.SetErr(&out)
	err = root.ExecuteContext(t.Context())
	return out.String(), err
}

func TestLocalPaymentSponsoredCLI(t *testing.T) {
	addr := func(d string) string { return "0x" + strings.Repeat(d, 40) }
	agent, release := strings.Repeat("a", 64), strings.Repeat("b", 64)
	genesis, digest, permit := "0x"+strings.Repeat("1", 64), "0x"+strings.Repeat("2", 64), "0x"+strings.Repeat("3", 64)
	sig := strings.Repeat("a", 64) + strings.Repeat("1", 64) + "1b"
	permitSig := strings.Repeat("b", 64) + strings.Repeat("2", 64) + "1c"
	dir := localPaymentNode(t, func(_ context.Context, q *v1.LocalPaymentRequest) (*v1.LocalPaymentReply, error) {
		r := &v1.LocalPaymentReply{Action: q.Action, State: "missing", ChainId: 31337,
			Payer: addr("1"), Token: addr("2"), Escrow: addr("3"), Sponsor: addr("4"), BalanceWei: "100", AllowanceWei: "0",
			CostWei: "0", DepositedWei: "0", SpentWei: "0", RefundedWei: "0"}
		fields := []string{"Bunker-local-pair-v1", "31337", r.Payer, genesis, r.Token, r.Escrow, r.Sponsor}
		switch q.Action {
		case "challenge":
			r.Decision = strings.Join(append(fields, digest, permit, "100"), ":")
			r.Digest = digest
		case "prepare":
			r.Paired = true
			r.Agent, r.Release = hex.EncodeToString(q.Agent), hex.EncodeToString(q.Release)
			if r.Agent != agent || r.Release != release {
				t.Error("wrong prepared agent or release")
			}
			method, hours := q.Purpose, "0"
			if method == "fund" || method == "extend" {
				if q.Hours != 2 || q.MaxWei != "75" {
					t.Error("incorrect preparation terms")
				}
				if method == "fund" {
					method = "reserve"
				}
				r.CostWei, r.PermitDigest, r.Hours = "60", permit, q.Hours
				hours = "2"
			}
			fields[0] = "Bunker-local-pay-v1"
			r.Decision = strings.Join(append(fields, method, "0x"+agent, "0x"+release, addr("5"), addr("6"), addr("7"), "10", hours, "0", "0", "100", "90"), ":")
			r.Digest = digest
		case "pair", "authorize":
			if hex.EncodeToString(q.Signature) != sig || q.Action == "pair" && len(q.PermitSignature) != 0 ||
				q.Action == "authorize" && len(q.PermitSignature) > 0 && hex.EncodeToString(q.PermitSignature) != permitSig {
				t.Error("signature framing changed")
			}
			r.Paired = true
		case "disconnect":
		default:
			t.Errorf("unexpected submission %s", q.Action)
		}
		return r, nil
	})
	for _, args := range [][]string{
		{"challenge"}, {"pair", "--signature-stdin"}, {"disconnect"},
		{"prepare", agent, "--release", release, "--for", "fund", "--hours", "2", "--max-wei", "75"},
		{"prepare", agent, "--release", release, "--for", "activate"},
		{"prepare", agent, "--release", release, "--for", "extend", "--hours", "2", "--max-wei", "75"},
		{"prepare", agent, "--release", release, "--for", "refund"},
		{"authorize", "--signature-stdin"},
	} {
		cmd := append([]string{"wallet", "evm"}, args...)
		cmd = append(cmd, "--node", dir)
		line := sig + "\n"
		if args[0] == "authorize" {
			line = sig + permitSig + "\n"
		}
		out, err := runPaymentPipe(t, line, append(cmd, "--json")...)
		var got map[string]any
		if err != nil || json.Unmarshal([]byte(out), &got) != nil || got["action"] != args[0] || got["sponsor"] != addr("4") || got["tx_hash"] != "" || strings.Contains(out, sig) {
			t.Fatalf("%s JSON response rejected %v", args[0], err)
		}
		paired := args[0] != "challenge" && args[0] != "disconnect"
		if got["paired"] != paired {
			t.Fatal("incorrect pairing state")
		}
		decision := args[0] == "challenge" || args[0] == "prepare"
		if decision && (got["decision"] == "" || got["digest"] != digest) {
			t.Fatal("missing decision")
		}
		funded := args[0] == "prepare" && len(args) > 6
		if funded != (got["permit_digest"] == permit) {
			t.Fatal("incorrect permit digest")
		}
		out, err = runPaymentPipe(t, line, cmd...)
		if err != nil || !strings.Contains(out, "Sponsor "+addr("4")) || !strings.Contains(out, "Paired ") || strings.Contains(out, sig) ||
			decision && (!strings.Contains(out, "Digest "+digest) || !strings.Contains(out, "Decision Bunker-")) ||
			funded && !strings.Contains(out, "Permit digest "+permit) || args[0] == "authorize" && !strings.Contains(out, "queued") {
			t.Fatalf("%s plain response rejected %v", args[0], err)
		}
	}
	// Activation and refund need the escrow signature alone.
	if _, err := runPaymentPipe(t, sig+"\n", "wallet", "evm", "authorize", "--signature-stdin", "--node", dir); err != nil {
		t.Fatal(err)
	}
}

func TestLocalPaymentProofDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// The signer is still reviewing the permit after the 15-second RPC budget.
		raw, err := readPaymentProof(t.Context(), "authorize", func(ctx context.Context) ([]byte, error) {
			time.Sleep(time.Minute)
			line := make([]byte, 130)
			line[64], line[129] = 27, 28
			return line, ctx.Err()
		})
		if err != nil || len(raw) != 130 {
			t.Fatal("review interrupted by short RPC deadline", err)
		}
		for _, limit := range []time.Duration{time.Second, 5 * time.Minute} {
			parent, cancel := context.WithTimeout(t.Context(), limit)
			start := time.Now()
			_, err := readPaymentProof(parent, "pair", func(ctx context.Context) ([]byte, error) {
				<-ctx.Done()
				return nil, ctx.Err()
			})
			cancel()
			if err != context.DeadlineExceeded || time.Since(start) != min(limit, 3*time.Minute) {
				t.Fatal("incorrect deadline", limit, err)
			}
		}
	})
}

func TestLocalPaymentSignatureRefusals(t *testing.T) {
	dir := projectNodeDir(t)
	sig := strings.Repeat("a", 64) + strings.Repeat("1", 64) + "1b"
	for _, tc := range []struct{ action, line string }{
		{"pair", sig}, {"pair", sig + sig + "\n"}, {"pair", "0x" + sig + "\n"}, {"pair", strings.ToUpper(sig) + "\n"},
		{"authorize", "\n"}, {"authorize", sig[:128] + "\n"}, {"authorize", sig + "\n" + sig + "\n"},
		{"authorize", sig[:128] + "00\n"}, {"authorize", sig + sig[:128] + "1d\n"},
	} {
		out, err := runPaymentPipe(t, tc.line, "wallet", "evm", tc.action, "--signature-stdin", "--node", dir)
		if err == nil || strings.Contains(err.Error(), "cannot reach") || strings.Contains(err.Error()+out, sig[:64]) {
			t.Fatal("accepted or exposed malformed signature")
		}
	}
	for _, args := range [][]string{{"pair", "--signature", sig}, {"authorize", sig}, {"authorize", "--signature-stdin"}} {
		out, stderr, err := runProduct(t, append([]string{"--node", dir, "wallet", "evm"}, args...)...)
		if err == nil || strings.Contains(out+stderr+err.Error(), sig) || strings.Contains(err.Error(), "cannot reach") {
			t.Fatal("accepted or exposed signature outside a private pipe")
		}
	}
}
