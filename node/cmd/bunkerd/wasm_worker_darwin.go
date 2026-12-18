//go:build darwin && arm64 && cgo

package main

import (
	"context"
	"os"
	"path/filepath"

	"bunker.local/node/internal/privatefs"
	"bunker.local/node/internal/runtime"
)

// Set when the daemon is linked: the tool kit beside it, or "bundled" for
// the packaged app, and the SHA-256 of the signed worker.
var macWasmKit, macWasmWorker string

func wasmPinned() bool { return macWasmKit != "" && macWasmWorker != "" }

// wasmRunner starts only the worker this daemon was linked for.
func wasmRunner(_ context.Context, dir string) (*runtime.LocalRunner, error) {
	var worker, kit [32]byte
	if !readerDigest(macWasmWorker, &worker) || (macWasmKit != "bundled" && !readerDigest(macWasmKit, &kit)) {
		return nil, errWasmProfile
	}
	if macWasmKit == "bundled" {
		return runtime.NewBundledLocalRunner(dir, worker)
	}
	bin, err := os.Executable()
	tools := filepath.Join(filepath.Dir(bin), "kit-"+macWasmKit)
	if err != nil || !privatefs.RuntimeDir(tools) {
		return nil, errWasmProfile
	}
	return runtime.NewLocalRunner(filepath.Join(tools, "bunker-worker"), worker, dir), nil
}
