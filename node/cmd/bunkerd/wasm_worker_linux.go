package main

import (
	"context"
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"bunker.local/node/internal/runtime"
)

// Set when the daemon is linked: the SHA-256 of the static worker that is
// installed beside it as "bunker-worker". A daemon linked without it hosts
// no agents.
var linuxWasmWorker string

func wasmPinned() bool { return linuxWasmWorker != "" }

// wasmWorkerInstalled reports whether the worker this daemon was linked for
// is beside it in the form every launch requires: one plain file that only
// the account asking can read and run. A daemon without it starts, answers
// and hosts nothing, so a health check asks this before trusting a start.
func wasmWorkerInstalled() bool {
	var pin [32]byte
	bin, err := os.Executable()
	if err != nil || !readerDigest(linuxWasmWorker, &pin) {
		return false
	}
	if bin, err = filepath.EvalSymlinks(bin); err != nil {
		return false
	}
	f, err := os.OpenFile(filepath.Join(filepath.Dir(bin), "bunker-worker"), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	info, err := f.Stat()
	stat, ok := info.Sys().(*syscall.Stat_t)
	if err != nil || !ok || info.Mode() != 0o500 || stat.Uid != uint32(os.Geteuid()) || stat.Nlink != 1 || info.Size() > 256<<20 {
		return false
	}
	sum := sha256.New()
	if _, err := io.Copy(sum, io.LimitReader(f, 256<<20)); err != nil {
		return false
	}
	return [32]byte(sum.Sum(nil)) == pin
}

// wasmRunner starts only the worker this daemon was linked for. Every
// launch copies it into the profile and checks the copy against the pin,
// so the folder it is installed in is not trusted for anything.
//
// A computer that denies the launcher its namespaces, or a daemon outside a
// control group it may divide, hosts nothing: the refusal comes here, before
// a program is staged, and not from the first request.
func wasmRunner(ctx context.Context, dir string) (*runtime.LocalRunner, error) {
	var worker [32]byte
	if !readerDigest(linuxWasmWorker, &worker) {
		return nil, errWasmProfile
	}
	bin, err := os.Executable()
	if err != nil {
		return nil, errWasmProfile
	}
	if bin, err = filepath.EvalSymlinks(bin); err != nil {
		return nil, errWasmProfile
	}
	if runtime.CheckNamespaces(ctx) != nil || runtime.CheckDelegation() != nil {
		return nil, errWasmSandbox
	}
	return runtime.NewLocalRunner(filepath.Join(filepath.Dir(bin), "bunker-worker"), worker, dir), nil
}
