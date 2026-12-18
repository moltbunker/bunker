//go:build integration && darwin && cgo

package runtime

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"bunker.local/node/internal/settings"
)

func TestOpenPaperInstallationDarwin(t *testing.T) {
	ctx, dir, capacity := t.Context(), scratch(t), testCapacity(t)
	path := filepath.Join(dir, "paper")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	install := func(name string) string {
		t.Helper()
		file := filepath.Join(path, name)
		if err := os.Rename(hardenFixture(t, "target/debug/"+name), file); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(file, 0500); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		pin := sha256.Sum256(data)
		return hex.EncodeToString(pin[:])
	}
	component := filepath.Join(path, "paper-index.component.wasm")
	data, err := os.ReadFile(localFile(t, "target/paper-index.component.wasm"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(component, data, 0400); err != nil {
		t.Fatal(err)
	}
	worker := install("bunker-worker")
	limits := settings.Limits{MaxJobs: 1, MemoryBytes: workerReservation, StorageBytes: maxBinaryBytes}
	local, err := OpenPaper(ctx, dir, worker, limits, capacity)
	if err != nil || local == nil {
		t.Fatal("local invocation unexpectedly requires a validator", err)
	}
	deny := func(w, v string) {
		t.Helper()
		r, check, data, err := OpenPaperInstallation(ctx, dir, w, v, capacity)
		if r != nil || check != nil || data != nil || !errors.Is(err, ErrExecutable) {
			t.Fatal("unsafe or incomplete installation accepted", err)
		}
	}
	wrong := sha256.Sum256([]byte("other image"))
	other := hex.EncodeToString(wrong[:])
	deny(worker, other)
	validator := install("bunker-validator")
	deny(validator, worker)
	deny(worker, other)
	for _, name := range []string{"bunker-worker", "bunker-validator", "paper-index.component.wasm"} {
		file := filepath.Join(path, name)
		info, err := os.Stat(file)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(file, 0700); err != nil {
			t.Fatal(err)
		}
		deny(worker, validator)
		if err := os.Chmod(file, info.Mode()); err != nil {
			t.Fatal(err)
		}
	}
	r, check, reference, err := OpenPaperInstallation(ctx, dir, worker, validator, capacity)
	if err != nil || r == nil || check == nil || !bytes.Equal(reference, data) ||
		r.runner.capacity != capacity || check.capacity != capacity ||
		hex.EncodeToString(r.runner.worker.image.pin[:]) != worker || hex.EncodeToString(check.image.pin[:]) != validator ||
		r.runner.worker.image.scratch != path || check.image.scratch != path {
		t.Fatal("loader lost pinned input", err)
	}
	// A directory can grant replacement rights after enrollment while
	// retaining mode 0700. All three entry points must refuse to stage.
	testACL(t, path, "everyone allow delete_child")
	if reply, err := local.Query(ctx, "search", []byte("search")); reply != nil || !errors.Is(err, ErrIsolation) {
		t.Fatal("local launch missed ACL change", err)
	}
	if result, err := r.runner.runReference(ctx, r.runner.installation, reference, "search", []byte("search")); result != nil || !errors.Is(err, ErrIsolation) {
		t.Fatal("replica launch missed ACL change", err)
	}
	if err := check.Check(ctx, reference, sha256.Sum256(reference)); !errors.Is(err, ErrIsolation) {
		t.Fatal("validator launch missed ACL change", err)
	}
	testACL(t, path, "")
	// Change the installed files after the initial checks. These modes and
	// link counts would otherwise pass the standalone tool policy.
	workerPath := filepath.Join(path, "bunker-worker")
	if err := os.Chmod(workerPath, 0700); err != nil {
		t.Fatal(err)
	}
	if reply, err := local.Query(ctx, "search", []byte("search")); reply != nil || !errors.Is(err, ErrExecutable) {
		t.Fatal("local launch missed permission change", err)
	}
	if result, err := r.runner.runReference(ctx, r.runner.installation, reference, "search", []byte("search")); result != nil || !errors.Is(err, ErrExecutable) {
		t.Fatal("replica launch missed permission change", err)
	}
	if err := os.Chmod(workerPath, 0500); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(dir, "validator-alias")
	if err := os.Link(filepath.Join(path, "bunker-validator"), alias); err != nil {
		t.Fatal(err)
	}
	if err := check.Check(ctx, reference, sha256.Sum256(reference)); !errors.Is(err, ErrExecutable) {
		t.Fatal("validator launch missed extra link", err)
	}
	if entries, err := os.ReadDir(path); err != nil || len(entries) != 3 || capacity.Stats().ActiveJobs != 0 {
		t.Fatal("preflight left staging data or reservations")
	}
}
