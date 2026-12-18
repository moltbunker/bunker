//go:build darwin && arm64 && cgo && builder_vm

package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestWasmResumeHelp(t *testing.T) {
	root := &cobra.Command{Use: "bunker"}
	wasm := &cobra.Command{Use: "wasm"}
	wasm.AddCommand(wasmResumeCommand())
	root.AddCommand(wasm)
	addProduct(root, nil)
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetArgs([]string{"wasm", "resume", "--help"})
	if err := root.ExecuteContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"project folder from deploy", "Output folder from wasm build or wasm create", "--operation-id ID --wait", "Build ID for GitHub"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in help:\n%s", want, out.String())
		}
	}
}
