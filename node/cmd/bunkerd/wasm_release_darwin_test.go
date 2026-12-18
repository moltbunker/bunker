//go:build darwin && arm64 && cgo && builder_vm

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"bunker.local/node/internal/authoring"
)

func TestWasmReleaseInspectsPrivateBuildOnce(t *testing.T) {
	f := newAgentFixture(t)
	pin := func(s string) string { d := sha256.Sum256([]byte(s)); return hex.EncodeToString(d[:]) }
	b := &macBuilder{kit: authoring.Kit{ReviewKit: pin("kit"), ReviewImage: pin("image")}}
	raw, data, err := b.InspectWasmRelease(t.Context(), f.build)
	if err != nil || sha256.Sum256(data) != f.component || sha256.Sum256(raw) != f.receipt {
		t.Fatal("wrong inspection", err)
	}
	b.kit.ReviewKit = pin("wrong")
	if _, _, err := b.InspectWasmRelease(t.Context(), f.build); err == nil {
		t.Fatal("wrong compiler accepted")
	}
	b.kit.ReviewKit = pin("kit")
	file := filepath.Join(f.build, "agent.wasm")
	if os.Chmod(file, 0644) != nil {
		t.Fatal("chmod test component")
	}
	if _, _, err := b.InspectWasmRelease(t.Context(), f.build); err == nil {
		t.Fatal("publicly readable component accepted")
	}
	if os.Chmod(file, 0600) != nil || os.Truncate(file, (2<<20)+1) != nil {
		t.Fatal("grow test component")
	}
	if _, _, err := b.InspectWasmRelease(t.Context(), f.build); err == nil {
		t.Fatal("oversized legacy component accepted")
	}
	if _, _, size, err := b.kit.InspectContents(t.Context(), f.build, 2<<20); err == nil || size != (2<<20)+1 {
		t.Fatal("long component not rejected by size before reading", err)
	}
}
