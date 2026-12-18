//go:build bunker_fixture && darwin && cgo

package runtime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"bunker.local/node/internal/policy"
	wire "bunker.local/node/internal/rpc/workerv1"
	"bunker.local/node/internal/runtime/paper"
	"bunker.local/node/internal/scheduler"
)

// Filled only by tests/desktop/build.py. A missing pin disables the fixture.
var fixtureWorkerDigest string

type PaperFixture struct {
	supervisor
	data []byte
}

func fixtureRead(root *os.Root, path, pin string, max int64) ([]byte, error) {
	info, err := root.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o022 != 0 || info.Size() > max || info.Size() == 0 {
		return nil, ErrExecutable
	}
	f, err := root.Open(path)
	if err != nil {
		return nil, ErrExecutable
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	digest := sha256.Sum256(data)
	if err != nil || int64(len(data)) != info.Size() || hex.EncodeToString(digest[:]) != pin {
		return nil, ErrExecutable
	}
	return data, nil
}

func NewPaperFixture(ctx context.Context, dir string) (*PaperFixture, error) {
	cwd, err := os.OpenRoot(".")
	if err != nil {
		return nil, ErrExecutable
	}
	defer cwd.Close()
	component, err := fixtureRead(cwd, "target/paper-index.component.wasm", paper.ComponentSHA256, 2<<20)
	if err != nil {
		return nil, err
	}
	binary, err := fixtureRead(cwd, "target/debug/bunker-worker", fixtureWorkerDigest, maxBinaryBytes)
	if err != nil {
		return nil, err
	}
	scratch, err := os.MkdirTemp(dir, "paper-")
	if err != nil {
		return nil, ErrIsolation
	}
	image := filepath.Join(scratch, "worker")
	test := &PaperFixture{supervisor: supervisor{image: workerImage{binary: image, scratch: scratch}}, data: component}
	if err := os.WriteFile(image, binary, 0o700); err != nil {
		test.Close()
		return nil, ErrIsolation
	}
	sign := exec.CommandContext(ctx, "/usr/bin/codesign", "--force", "--sign", "-", "--timestamp=none", "--options", "runtime", image)
	sign.Env = []string{}
	if sign.Run() != nil {
		test.Close()
		return nil, ErrIsolation
	}
	signed, err := os.ReadFile(image)
	if err != nil || len(signed) > maxBinaryBytes {
		test.Close()
		return nil, ErrIsolation
	}
	test.image.pin = sha256.Sum256(signed)
	return test, nil
}

func (f *PaperFixture) Close() {
	_ = os.Remove(f.image.binary)
	_ = os.Remove(f.image.scratch)
}

func (f *PaperFixture) Run(parent context.Context, capacity *scheduler.Scheduler, id string) error {
	ctx, cancel := context.WithTimeout(parent, 9*time.Second)
	defer cancel()
	slot, err := capacity.Reserve(context.WithoutCancel(ctx), scheduler.Job{
		ID: id, MemoryBytes: workerReservation, StorageBytes: maxBinaryBytes,
	})
	if err != nil {
		return err
	}
	defer slot.Release()
	// Give the desktop test a window to close its UI after admission. The
	// independent daemon must still launch, execute and reap the real worker.
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(2200 * time.Millisecond):
	}
	digest := sha256.Sum256(f.data)
	grant := invocationGrant{
		Workload: sha256.Sum256([]byte("desktop-paper-index")), Component: digest, Event: wire.Event_KIND_REQUEST,
		Limits: policy.Limits{WasmMemoryBytes: 64 << 20, Fuel: 10_000_000, WallMS: 1000, ReplyBytes: 65536, InputBytes: 6},
	}
	result, err := f.superviseReserved(ctx, capacity, grant, &wire.Invoke{
		RequestId: id, Component: f.data, ComponentSha256: digest[:],
		Event:  &wire.Event{Kind: wire.Event_KIND_REQUEST, Route: "search", Id: "event", Payload: []byte("search")},
		Limits: &wire.Limits{WasmMemoryBytes: 64 << 20, Fuel: 10_000_000, WallMs: 1000, ReplyBytes: 65536},
	})
	if err != nil {
		return err
	}
	decision := result.GetDecision()
	if decision == nil || string(decision.GetReply()) != "p002\np003" || len(decision.GetEffects()) != 0 {
		return ErrProtocol
	}
	return nil
}
