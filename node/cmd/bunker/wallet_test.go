package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWalletCLIRefusals(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if out, _, err := runProduct(t, "wallet"); err == nil || !strings.Contains(err.Error(), "--node") || out != "" {
		t.Fatalf("used a default profile: %q %v", out, err)
	}
	dir := filepath.Join(home, "offline")
	digest := strings.Repeat("a", 64)
	for _, args := range [][]string{
		{"quote", "order", "--id", "op", "--hours", "0"},
		{"quote", "order", "--id", "op", "--hours", "030"},
		{"quote", "order", "--id", "op", "--hours", "1", "--hours", "2"},
		{"quote", "order", "--id", "op", "--id", "op", "--hours", "1"},
		{"quote", "order", "--hours", "1"},
		{"request", "op", "--digest", strings.ToUpper(digest)},
		{"request", "op", "--digest", digest, "--digest", digest},
		{"submit", "op", "--yes"},
		{"refund", "op", "--digest", digest},
		{"refund", "op", "--digest", digest, "--served-hours", "-1"},
		{"refund", "op", "--digest", digest, "--served-hours", "0", "--served-hours", "1"},
		{"operation", "invalid/input"},
	} {
		out, _, err := runProduct(t, append([]string{"--node", dir, "wallet"}, args...)...)
		if err == nil || strings.Contains(err.Error(), "cannot reach") || out != "" {
			t.Fatalf("accepted malformed %s arguments: %q %v", args[0], out, err)
		}
	}
	if _, _, err := runProduct(t, "wallet", "--node", dir); err == nil || !strings.Contains(err.Error(), "cannot reach") {
		t.Fatalf("offline simulator: %v", err)
	}
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
		t.Fatal("auto-created local state")
	}
}

func TestWalletDisabledOnOrdinaryNode(t *testing.T) {
	dir := projectNodeDir(t)
	startProjectNode(t, dir)
	for _, args := range [][]string{{}, {"quote", "order", "--id", "op", "--hours", "1"}} {
		out, _, err := runProduct(t, append([]string{"--node", dir, "wallet", "--json"}, args...)...)
		if err == nil || out != "" || !strings.Contains(err.Error(), "not running the wallet simulator") {
			t.Fatalf("ordinary node: %q %v", out, err)
		}
	}
}

func TestWalletPayerSignaturePipe(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "offline")
	hexLine := strings.Repeat("a", 128)
	run := func(line string, extra ...string) error {
		t.Helper()
		reader, writer, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer reader.Close()
		if _, err := writer.WriteString(line); err != nil {
			t.Fatal(err)
		}
		writer.Close()
		args := append([]string{"wallet", "submit", "op", "--node", dir, "--digest", strings.Repeat("a", 64), "--signature-stdin"}, extra...)
		root, _ := productRoot(args...)
		root.SetArgs(args)
		root.SetIn(reader)
		return root.ExecuteContext(t.Context())
	}
	for _, data := range []string{"", hexLine, hexLine[:126] + "\n", hexLine + "00\n", strings.ToUpper(hexLine) + "\n", hexLine + "\n" + hexLine + "\n"} {
		if err := run(data); err == nil || !strings.Contains(err.Error(), "pipe one SIM") || strings.Contains(err.Error(), hexLine) {
			t.Fatalf("signature refusal: %v", err)
		}
	}
	if err := run(hexLine + "\n"); err == nil || !strings.Contains(err.Error(), "cannot reach") {
		t.Fatalf("valid line did not reach local dial: %v", err)
	}
	if err := run("", "--signature", hexLine); err == nil || strings.Contains(err.Error(), hexLine) {
		t.Fatalf("signature on command line: %v", err)
	}
}
