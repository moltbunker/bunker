//go:build darwin && arm64 && cgo && builder_vm

package main

import (
	"context"
	"crypto/sha256"
	"io"
	"strings"
	"testing"
)

func TestWasmCreateInput(t *testing.T) {
	pin := func(s string) [32]byte { return sha256.Sum256([]byte(s)) }
	source := "#include <agent.h>\n// α & β"
	raw := `{"source":"#include <agent.h>\n// α & β","input":"` + "\u2028\u2029" + `"}`
	req, err := readWasmCreate(strings.NewReader(raw), pin(source))
	if err != nil || req.Source != source || req.Input != "\u2028\u2029" {
		t.Fatal("source or input changed")
	}
	envelope := func(source, input string) string {
		return `{"source":"` + source + `","input":"` + input + `"}`
	}
	maxSource, maxProbe := strings.Repeat("x", 64<<10), strings.Repeat("α", 512)
	if _, err := readWasmCreate(strings.NewReader(envelope(maxSource, maxProbe)), pin(maxSource)); err != nil {
		t.Fatal("valid boundary rejected")
	}
	for _, invalid := range []struct{ raw, source string }{
		{envelope("x", ""), "y"},
		{envelope("", ""), ""},
		{envelope(maxSource+"x", ""), maxSource + "x"},
		{envelope("x", maxProbe+"x"), "x"},
		{envelope(`\u0000`, ""), "\x00"},
		{envelope("x", `\u0000`), "x"},
		{envelope("x", `\ud812`), "x"},
		{envelope("x", "\xff"), "x"},
		{`{"source":"x","input":""}{}`, "x"},
		{`{"source":"x","input":null}`, "x"},
		{`{"source":"x"}`, "x"},
		{`{"source":"y","source":"x","input":""}`, "x"},
		{`{"source":"x","input":"","extra":true}`, "x"},
	} {
		if _, err := readWasmCreate(strings.NewReader(invalid.raw), pin(invalid.source)); err != errWasmCreateInput {
			t.Fatal("invalid build request accepted")
		}
	}
}

func TestWasmCreateRefusal(t *testing.T) {
	digest := buildHex(sha256.Sum256([]byte("x")))
	args := []string{"--public", "--out", t.TempDir(), "--route", "echo", "--sha256", digest, "--expect-sha256", digest}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, tc := range []struct {
		ctx  context.Context
		args []string
		code string
	}{
		{ctx, args, "wasm_create_cancelled"},
		{t.Context(), args[1:], "wasm_create_input"},
		{t.Context(), append(args, "--input", "unexpected"), "wasm_create_input"},
		{t.Context(), append(args, "--public"), "wasm_create_input"},
	} {
		cmd := wasmCreateCommand()
		cmd.SetArgs(tc.args)
		cmd.SetIn(strings.NewReader(`{"source":"x","input":""}`))
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		if err := cmd.ExecuteContext(tc.ctx); err == nil || err.Error() != tc.code {
			t.Fatalf("want %s, got %v", tc.code, err)
		}
	}
}
