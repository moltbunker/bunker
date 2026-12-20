//go:build linux || (darwin && cgo)

package sitebuild

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"bunker.local/node/internal/site"
	"bunker.local/node/internal/wasmapp"
)

func sample(t *testing.T, size int) Package {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"index.html": []byte(`<!doctype html><title>Field notes</title><img src="planet.png">`), "planet.png": bytes.Repeat([]byte{0x9f}, size)} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	p, err := Pack(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSiteSnapshot(t *testing.T) {
	for _, size := range []int{1, 1 << 14, 2 << 20} {
		p := sample(t, size)
		q := sample(t, size)
		if !bytes.Equal(p.Component, q.Component) || p.Receipt != q.Receipt || !Pins(p.Receipt) {
			t.Fatal("different release for same source")
		}
		raw, err := wasmapp.ParseReceipt(p.Record())
		if err != nil || raw.Expected != hash(p.Manifest.Bytes()) || raw.Component != hash(p.Component) {
			t.Fatal("wrong receipt pins")
		}
		d, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		dest := filepath.Join(d, "atlas")
		if err := p.Save(t.Context(), dest); err != nil {
			t.Fatal(err)
		}
		if err := p.Save(t.Context(), dest); !errors.Is(err, ErrOutput) {
			t.Fatal("overwrote a previous release")
		}
		if _, err := Open(t.Context(), dest, p.Receipt.Source); err == nil {
			t.Fatal("accepted wrong pin")
		}
		snap, err := Open(t.Context(), dest, p.Receipt.Component)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dest, "agent.wasm"), []byte("replaced"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(t.Context(), dest, ""); err == nil {
			t.Fatal("accepted changed package")
		}
		if err := site.Verify(t.Context(), snap.Manifest, snap.Fetch); err != nil {
			t.Fatal("opened package followed a path change")
		}
	}
}

func TestSiteChangedReaderOrFile(t *testing.T) {
	p := sample(t, site.ChunkSize+3)
	r, err := template()
	if err != nil {
		t.Fatal(err)
	}
	pre, start := r.prefix(4 + len(p.Manifest.Bytes()) + len(p.Files))
	end := len(p.Component) - len(r.suffix) - len(r.moduleTail)
	// Even a new self-consistent unsigned receipt cannot bless different
	// program instructions, a changed wrapper, or a stale file hash.
	for _, idx := range []int{0, 9, start + 121, len(pre) - 1, len(pre), end - 1, end, len(p.Component) - 1} {
		bad := bytes.Clone(p.Component)
		bad[idx] ^= 1
		forged := receipt(p.Manifest.Bytes(), bad[start:end], bad)
		if _, err := Inspect(t.Context(), forged, bad); err == nil {
			t.Fatalf("accepted modified byte %d", idx)
		}
	}
	for i := 0; i < len(p.Component); i += 97 {
		if _, err := Inspect(t.Context(), p.Receipt, p.Component[:i]); err == nil {
			t.Fatal("truncation")
		}
	}
	cancelCtx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Inspect(cancelCtx, p.Receipt, p.Component); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := Request(site.MaxSize-1, 2); err == nil {
		t.Fatal("invalid offset accepted")
	}
	raw, err := Request(8777, site.ChunkSize)
	if err != nil || len(raw) != 9 || raw[0] != 'R' || binary.LittleEndian.Uint32(raw[1:]) != 8777 || binary.LittleEndian.Uint32(raw[5:]) != site.ChunkSize {
		t.Fatal("wrong range encoding")
	}
}
