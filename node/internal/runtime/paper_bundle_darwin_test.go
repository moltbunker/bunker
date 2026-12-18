//go:build integration && darwin && arm64 && cgo

package runtime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bunker.local/node/internal/settings"
)

func TestBundledPaper(t *testing.T) {
	dir, bin := scratch(t), scratch(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	limits := settings.Limits{MaxJobs: 1, MemoryBytes: workerReservation, StorageBytes: maxBinaryBytes}
	capacity := testCapacity(t)
	if _, err := OpenBundledPaper(ctx, dir, "", limits, capacity); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled load", err)
	}
	if _, err := OpenBundledPaper(t.Context(), dir, strings.Repeat("a", 64), settings.Limits{}, capacity); !errors.Is(err, ErrInvocation) {
		t.Fatal("accepted disabled capacity", err)
	}
	if _, err := OpenBundledPaper(t.Context(), dir, "", limits, capacity); !errors.Is(err, ErrInvocation) {
		t.Fatal("accepted empty pin", err)
	}
	reference, err := os.ReadFile(localFile(t, "target/paper-index.component.wasm"))
	if err != nil {
		t.Fatal(err)
	}
	artifact := filepath.Join(bin, "paper-index.component.wasm")
	image := filepath.Join(bin, "bunker-worker")
	data := []byte("only for snapshot checks")
	pin := sha256.Sum256(data)
	if err := os.WriteFile(artifact, reference, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(image, data, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(artifact, 0644); err != nil {
		t.Fatal(err)
	}
	files, err := bundledFiles(dir, bin, pin)
	if err != nil || !bytes.Equal(reference, files.data) || files.worker.scratch != dir {
		t.Fatal("bundle snapshot", err)
	}
	open := func() error {
		f, err := files.worker.open()
		if err != nil {
			return err
		}
		defer f.Close()
		return files.worker.snapshot(io.Discard, f, int64(len(data)))
	}
	if err := open(); err != nil {
		t.Fatal("worker snapshot", err)
	}
	if err := os.Link(image, filepath.Join(bin, "alias")); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(open(), ErrExecutable) {
		t.Fatal("accepted extra worker link")
	}
	if err := os.Remove(filepath.Join(bin, "alias")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(image, bytes.Repeat([]byte{1}, len(data)), 0700); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(open(), ErrExecutable) {
		t.Fatal("accepted changed worker")
	}
	changed := bytes.Clone(reference)
	changed[len(changed)-1] ^= 1
	if err := os.WriteFile(artifact, changed, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := bundledFiles(dir, bin, pin); !errors.Is(err, ErrExecutable) || !bytes.Equal(reference, files.data) {
		t.Fatal("changed component accepted or existing snapshot modified", err)
	}
	old := filepath.Join(scratch(t), "original")
	if err := os.Rename(artifact, old); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(old, artifact); err != nil {
		t.Fatal(err)
	}
	if _, err := bundledFiles(dir, bin, pin); !errors.Is(err, ErrExecutable) {
		t.Fatal("followed a component symlink", err)
	}
	for _, path := range []string{bin, dir} {
		if err := os.Rename(path, path+"-old"); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
		if !errors.Is(open(), ErrIsolation) {
			t.Fatal("accepted a replacement directory")
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path+"-old", path); err != nil {
			t.Fatal(err)
		}
	}
}
