//go:build darwin && arm64 && cgo && builder_vm

package authoring

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"bunker.local/node/internal/build"
	"bunker.local/node/internal/build/vmimage"
	"bunker.local/node/internal/darwinacl"
	"bunker.local/node/internal/monitor"
	"bunker.local/node/internal/runtime"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/settings"
	"bunker.local/node/internal/wasmapp"
	"golang.org/x/sys/unix"
)

type proposalRecord struct {
	Author string `json:"author_component_sha256"`
	Route  string `json:"route"`
	Input  string `json:"input_sha256"`
	Source string `json:"source_sha256"`
}

type Operation struct {
	Directory, Language, Route string
	SaveSource                 bool
	Receipt, Reply             []byte
}

// Process owns a single isolated invocation or pair of independent builds.
func (k Kit) Process(ctx context.Context, o *Operation, data, input []byte, expected, replyHash [32]byte, compiling bool) (err error) {
	ctx, cancel := context.WithTimeout(ctx, 170*time.Second)
	defer cancel()
	stage := "toolchain"
	defer func() { err = wasmCreateError(ctx, stage, err) }()
	tools, err := k.tools()
	if err != nil {
		return err
	}
	var recipe wasmRecipe
	if compiling {
		recipe, err = k.selectRecipe(&tools, ctx, o.Language)
		if err != nil {
			return err
		}
	}
	dir := tools.compiler.Directory
	// The kit may be inside the signed application. Keep all mutable
	// worker files on the same private staging volume as the builder.
	scratch, err := os.MkdirTemp("/private/tmp", "bunker-wasm-")
	if err != nil {
		return errors.New("cannot create private worker directory")
	}
	defer os.Remove(scratch)
	if !darwinacl.RuntimeDir(scratch) {
		return errors.New("unsafe worker directory")
	}
	stage = "capacity"
	capacity, err := scheduler.New(settings.Limits{MaxJobs: 1, MemoryBytes: 4 << 30, StorageBytes: 512 << 20, ShutdownMS: 5000})
	if err != nil || monitor.SampleOnce(ctx, scratch, capacity) != nil {
		return errors.New("cannot verify current Mac capacity")
	}
	live, stop := context.WithCancel(ctx)
	done := monitor.Start(live, scratch, capacity, slog.New(slog.DiscardHandler))
	defer func() { stop(); <-done }()
	run := func(b []byte, pin [32]byte) ([]byte, error) {
		return runtime.RunLocalAgent(live, capacity, filepath.Join(dir, "bunker-worker"), tools.worker, scratch, b, pin, o.Route, input)
	}
	if !compiling {
		reply, err := run(data, expected)
		if err != nil {
			return fmt.Errorf("agent request: %w", err)
		}
		if o.Directory != "" {
			if _, err := vmimage.PortableSource(reply); err != nil {
				return errors.New("source proposal must be nonempty UTF-8 without NUL and at most 64 KiB")
			}
			proposal := proposalRecord{Author: buildHex(expected), Route: o.Route, Input: buildHex(sha256.Sum256(input)), Source: buildHex(sha256.Sum256(reply))}
			dest, err := claimWasmOutput(o.Directory)
			if err != nil {
				return err
			}
			defer dest.Close()
			record, err := json.Marshal(proposal)
			if err != nil || writeWasmFile(dest, "proposal.json", record) != nil || writeWasmFile(dest, "agent.c", reply) != nil || dest.Sync() != nil {
				return errors.New("could not save proposal")
			}
			o.Reply = reply
			return nil
		}
		o.Reply = reply
		return nil
	}

	receipt := wasmapp.Receipt{Profile: recipe.profile, Source: buildHex(expected), Image: recipe.image,
		Kit: recipe.kit, Route: o.Route,
		Input: buildHex(sha256.Sum256(input)), Expected: buildHex(replyHash)}
	stage = "destination"
	dest, err := claimWasmOutput(o.Directory)
	if err != nil {
		return err
	}
	defer dest.Close()
	raw, err := json.Marshal(receipt)
	if err != nil || writeWasmFile(dest, "request.json", raw) != nil ||
		(o.SaveSource && writeWasmFile(dest, recipe.source, data) != nil) || dest.Sync() != nil {
		return errors.New("failed to persist private build request")
	}
	stage = "compile"
	core, err := tools.compiler.CompileLocal(live, capacity, data, expected)
	if err != nil {
		return err
	}
	corePin := sha256.Sum256(core)
	stage = "validation"
	component, err := runtime.PackLocalAgent(live, capacity, filepath.Join(dir, "bunker-validator"), tools.validator, scratch, core, corePin)
	if err != nil {
		return fmt.Errorf("agent component validation: %w", err)
	}
	pin := sha256.Sum256(component)
	stage = "test"
	reply, err := run(component, pin)
	if err != nil {
		return fmt.Errorf("agent test: %w", err)
	}
	if reply == nil || sha256.Sum256(reply) != replyHash {
		stage = "mismatch"
		return errors.New("test reply mismatch")
	}
	if err := live.Err(); err != nil {
		return err
	}
	receipt.Core = buildHex(corePin)
	receipt.Component = buildHex(pin)
	receipt.Builds = 2
	stage = "destination"
	record, err := json.Marshal(receipt)
	if err != nil || writeWasmFile(dest, "receipt.json", record) != nil || writeWasmFile(dest, "agent.wasm", component) != nil || dest.Sync() != nil {
		return errors.New("could not save the checked component")
	}
	o.Receipt, o.Reply = record, reply
	return nil
}

// The exclusive request directory survives process exit. Repeating the
// operator command cannot silently start a third VM in the same request.
func claimWasmOutput(out string) (*os.File, error) {
	path, err := filepath.Abs(out)
	if err != nil || path == "/" {
		return nil, errors.New("invalid build destination")
	}
	const flags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW_ANY | unix.O_CLOEXEC
	parent, err := unix.Open(filepath.Dir(path), flags, 0)
	if err != nil {
		return nil, errors.New("expected a local output parent without symlinks")
	}
	defer unix.Close(parent)
	name := filepath.Base(path)
	if unix.Mkdirat(parent, name, 0700) != nil || unix.Fsync(parent) != nil {
		return nil, errors.New("build request already used or output directory unavailable")
	}
	fd, err := unix.Openat(parent, name, flags, 0)
	if err != nil {
		return nil, errors.New("cannot lock build destination")
	}
	dest := os.NewFile(uintptr(fd), "wasm build")
	current, err := os.Lstat(path)
	opened, statErr := dest.Stat()
	if err != nil || statErr != nil || !os.SameFile(current, opened) || !darwinacl.RuntimeDir(path) || !darwinacl.Empty(dest) {
		dest.Close()
		return nil, errors.New("invalid or displaced private output directory")
	}
	return dest, nil
}

func writeWasmFile(dir *os.File, name string, data []byte) error {
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0400)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), name)
	_, err = file.Write(data)
	return errors.Join(err, file.Sync(), file.Close())
}

// The desktop gets a fixed diagnostic, never compiler output, guest text,
// paths, or an arbitrary wrapped error from a subprocess.
func wasmCreateError(ctx context.Context, stage string, err error) error {
	if err == nil {
		return nil
	}
	switch {
	case ctx.Err() == context.DeadlineExceeded || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, runtime.ErrWatchdog):
		stage = "timeout"
	case ctx.Err() == context.Canceled || errors.Is(err, context.Canceled):
		stage = "cancelled"
	case errors.Is(err, scheduler.ErrCapacity), errors.Is(err, scheduler.ErrSample), errors.Is(err, scheduler.ErrPaused),
		errors.Is(err, runtime.ErrPressure), errors.Is(err, runtime.ErrMemory):
		stage = "capacity"
	case errors.Is(err, build.ErrEnvironment), errors.Is(err, vmimage.ErrMeasurement),
		errors.Is(err, runtime.ErrExecutable), errors.Is(err, runtime.ErrIsolation):
		stage = "toolchain"
	}
	return errors.New("wasm_create_" + stage)
}
