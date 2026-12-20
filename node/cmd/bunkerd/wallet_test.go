package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/profile"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/storage"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type walletReady chan struct{}

func (r walletReady) Write(b []byte) (int, error) {
	close(r)
	return len(b), nil
}

func walletDaemon(t *testing.T, dir string, credit, hourly uint64) (*api.Client, func()) {
	t.Helper()
	return walletDaemonWithPayer(t, dir, credit, hourly, nil)
}

func walletDaemonWithPayer(t *testing.T, dir string, credit, hourly uint64, payer []byte) (*api.Client, func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	t.Cleanup(cancel)
	ready := make(walletReady)
	done := make(chan error, 1)
	go func() { done <- startWalletSimulation(ctx, dir, credit, hourly, nil, payer, ready) }()
	select {
	case err := <-done:
		t.Fatal("simulator startup", err)
	case <-ctx.Done():
		t.Fatal("simulator never ready")
	case <-ready:
	}
	c, err := api.Dial(ctx, dir, "cli")
	if err != nil {
		t.Fatal(err)
	}
	return c, func() {
		c.Close()
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Fatal("simulator shutdown", err)
			}
		case <-time.After(7 * time.Second):
			t.Fatal("simulator still running")
		}
	}
}

func TestWalletDaemonRestart(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	dir := filepath.Join(t.TempDir(), "sim")
	c, stop := walletDaemon(t, dir, 1000000, 300)
	if _, err := profile.OpenExisting(dir); !errors.Is(err, profile.ErrLocked) {
		t.Fatalf("writer lock: %v", err)
	}
	before, err := c.GetWallet(ctx, &v1.WalletQuery{Header: c.Header("")})
	if err != nil || before.AvailableUnits != 1000000 || before.Payment != nil {
		t.Fatalf("initial balance: %v %v", before, err)
	}
	if _, err := c.ListAgents(ctx, &v1.StatusRequest{Header: c.Header("")}); err == nil {
		t.Fatal("agent service on a simulator")
	}
	desktop, err := api.Dial(ctx, dir, "desktop")
	if err != nil {
		t.Fatal(err)
	}
	if r, err := desktop.GetWallet(ctx, &v1.WalletQuery{Header: desktop.Header("")}); err != nil || r.Account != before.Account {
		t.Fatalf("desktop view: %v %v", r, err)
	}
	if _, err := desktop.QuotePayment(ctx, &v1.WalletQuoteRequest{Header: desktop.Header(""), OperationId: "op1", Order: "order1", Hours: 720}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("desktop mutation: %v", err)
	}
	desktop.Close()
	q, err := c.QuotePayment(ctx, &v1.WalletQuoteRequest{Header: c.Header(""), OperationId: "op1", Order: "order1", Hours: 720})
	if err != nil || q.Payment.State != "quoted" || q.Payment.TotalUnits != 216000 {
		t.Fatalf("quote: %v %v", q, err)
	}
	digest := q.Payment.TermsSha256
	action := func() *v1.WalletAction {
		return &v1.WalletAction{Header: c.Header(""), OperationId: "op1", TermsSha256: digest}
	}
	if r, err := c.RequestPayment(ctx, action()); err != nil || r.ReservedUnits != 216000 {
		t.Fatalf("reservation: %v %v", r, err)
	}
	pending, err := c.SubmitSimulatedPayment(ctx, action())
	if err != nil || pending.PendingUnits != 216000 {
		t.Fatalf("submission: %v %v", pending, err)
	}
	stop()
	if _, err := storage.OpenExisting(ctx, dir); !errors.Is(err, storage.ErrState) {
		t.Fatalf("ordinary open: %v", err)
	}
	if err := runWalletSimulation(ctx, dir, 1000000, 300, io.Discard); !errors.Is(err, errStorage) {
		t.Fatalf("refunding at startup: %v", err)
	}
	c, stop = walletDaemon(t, dir, 0, 0)
	defer stop()
	again, err := c.SubmitSimulatedPayment(ctx, action())
	if err != nil || again.Generation <= before.Generation || again.Account != before.Account || again.Revision != pending.Revision || again.Payment.Transaction != pending.Payment.Transaction {
		t.Fatalf("duplicate submit: %v %v", again, err)
	}
	if r, err := c.SettleSimulatedPayment(ctx, action()); err != nil || r.EscrowUnits != 216000 || r.PendingUnits != 0 {
		t.Fatalf("confirmation: %v %v", r, err)
	}
	for range 2 {
		r, err := c.RefundSimulatedPayment(ctx, &v1.WalletRefundRequest{Header: c.Header(""), OperationId: "op1", TermsSha256: digest, ServedHours: 24})
		if err != nil || r.Revision != 6 || r.AvailableUnits != 992800 || r.RefundedUnits != 208800 || r.ProviderUnits != 6840 || r.BurnedUnits != 288 || r.TreasuryUnits != 72 {
			t.Fatalf("close: %v %v", r, err)
		}
	}
	if _, err := c.Stop(ctx, &v1.StopRequest{Header: c.Header("")}); err != nil {
		t.Fatal(err)
	}
}

func TestWalletProfileSeparation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	dir := filepath.Join(t.TempDir(), "fixture")
	for _, args := range [][2]uint64{{0, 0}, {1, 0}, {0, 300}, {900, 299}} {
		if err := runWalletSimulation(ctx, dir, args[0], args[1], io.Discard); err == nil {
			t.Fatal("invalid simulator opened")
		}
		if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("created directory: %v", err)
		}
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "unrelated"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := runWalletSimulation(ctx, dir, 900, 300, io.Discard); !errors.Is(err, errStorage) {
		t.Fatalf("nonempty directory: %v", err)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 1 {
		t.Fatal("modified nonempty directory")
	}
}

func TestWalletPayerSocketRestart(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	dir := filepath.Join(t.TempDir(), "sim")
	payer, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := startWalletSimulation(ctx, dir, 600, 300, payer, payer, io.Discard); !errors.Is(err, errProfile) {
		t.Fatalf("accepted shared provider and payer: %v", err)
	}
	c, stop := walletDaemonWithPayer(t, dir, 600, 300, payer)
	q, err := c.QuotePayment(ctx, &v1.WalletQuoteRequest{Header: c.Header(""), OperationId: "op", Order: "order", Hours: 1})
	if err != nil || !bytes.Equal(q.Payer, payer) || len(q.Payment.Decision) != 0 {
		t.Fatal("quote", err)
	}
	action := func(cl *api.Client, signature []byte) *v1.WalletAction {
		return &v1.WalletAction{Header: cl.Header(""), OperationId: "op", TermsSha256: q.Payment.TermsSha256, PayerSignature: signature}
	}
	r, err := c.RequestPayment(ctx, action(c, nil))
	if err != nil || len(r.Payment.Decision) == 0 || r.ReservedUnits != 300 {
		t.Fatal("reservation", err)
	}
	stale := ed25519.Sign(key, r.Payment.Decision)
	stop()
	if err := startWalletSimulation(ctx, dir, 0, 0, nil, payer, io.Discard); !errors.Is(err, errProfile) {
		t.Fatalf("repinned existing wallet: %v", err)
	}
	c, stop = walletDaemon(t, dir, 0, 0)
	defer stop()
	fresh, err := c.GetWallet(ctx, &v1.WalletQuery{Header: c.Header(""), OperationId: "op"})
	if err != nil || fresh.Generation <= r.Generation || fresh.Revision != r.Revision || !bytes.Equal(fresh.Payer, payer) ||
		len(fresh.Payment.Decision) == 0 || bytes.Equal(fresh.Payment.Decision, r.Payment.Decision) || !bytes.Equal(fresh.Payment.TermsSha256, r.Payment.TermsSha256) {
		t.Fatal("restart did not rotate approval", err)
	}
	sig := ed25519.Sign(key, fresh.Payment.Decision)
	wrong := bytes.Clone(sig)
	wrong[0] ^= 1
	for _, proof := range [][]byte{nil, stale, wrong} {
		if _, err := c.SubmitSimulatedPayment(ctx, action(c, proof)); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("payer refusal: %v", err)
		}
	}
	desktop, err := api.Dial(ctx, dir, "desktop")
	if err != nil {
		t.Fatal(err)
	}
	defer desktop.Close()
	seen, err := desktop.GetWallet(ctx, &v1.WalletQuery{Header: desktop.Header(""), OperationId: "op"})
	if err != nil || !bytes.Equal(seen.Payment.Decision, fresh.Payment.Decision) || seen.Revision != fresh.Revision {
		t.Fatal("desktop decision", err)
	}
	if _, err := desktop.SubmitSimulatedPayment(ctx, action(desktop, sig)); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("desktop submitted: %v", err)
	}
	if _, err := c.CancelPayment(ctx, action(c, sig)); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("accepted signature on another method: %v", err)
	}
	pending, err := c.SubmitSimulatedPayment(ctx, action(c, sig))
	if err != nil || pending.PendingUnits != 300 || pending.ReservedUnits != 0 || len(pending.Payment.Decision) != 0 {
		t.Fatal("approval", err)
	}
	if _, err := c.SubmitSimulatedPayment(ctx, action(c, sig)); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("replayed consumed approval: %v", err)
	}
	result, err := c.GetWallet(ctx, &v1.WalletQuery{Header: c.Header(""), OperationId: "op"})
	if err != nil || result.Revision != pending.Revision || result.AvailableUnits != 300 || result.PendingUnits != 300 {
		t.Fatal("duplicate changed balance", err)
	}
}
