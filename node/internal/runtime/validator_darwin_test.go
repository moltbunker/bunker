//go:build integration && darwin && cgo

package runtime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"testing"
	"time"
)

func TestSandboxedPaperValidator(t *testing.T) {
	read := func(path string) []byte {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	binary := hardenFixture(t, "target/debug/bunker-validator")
	pin := sha256.Sum256(read(binary))
	dir := scratch(t)
	s := testCapacity(t)
	v := NewPaperValidator(binary, pin, dir, s)
	ctx := t.Context()
	core := read(localFile(t, "target/wasm32-unknown-unknown/guest/paper_index.wasm"))
	component := read(localFile(t, "target/paper-index.component.wasm"))
	verify := func() { t.Helper(); verifyReaped(t, &supervisor{image: v.image}, s) }
	actual, err := v.Pack(ctx, core, sha256.Sum256(core))
	if err != nil || !bytes.Equal(actual, component) {
		t.Fatal("pack", err)
	}
	verify()
	if err := v.Check(ctx, actual, sha256.Sum256(component)); err != nil {
		t.Fatal("check", err)
	}
	verify()
	if err := v.Check(ctx, component, sha256.Sum256(core)); !errors.Is(err, ErrInvocation) {
		t.Fatal("digest mismatch", err)
	}
	bad := append(bytes.Clone(core), 0xff)
	if data, err := v.Pack(ctx, bad, sha256.Sum256(bad)); err == nil || data != nil {
		t.Fatal("accepted malformed core")
	}
	verify()
	// Valid interface and no imports, but the wrong service semantics.
	probe := read(localFile(t, "target/runtime-probe.component.wasm"))
	if err := v.Check(ctx, probe, sha256.Sum256(probe)); !errors.Is(err, ErrProtocol) {
		t.Fatal("wrong guest", err)
	}
	verify()
	changed := pin
	changed[0] ^= 1
	wrong := NewPaperValidator(binary, changed, dir, s)
	if err := wrong.Check(ctx, component, sha256.Sum256(component)); !errors.Is(err, ErrExecutable) {
		t.Fatal("untrusted validator", err)
	}
	verify()
	short, cancel := context.WithTimeout(ctx, 2*time.Millisecond)
	defer cancel()
	if err := v.Check(short, component, sha256.Sum256(component)); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("deadline", err)
	}
	verify()
	s.Drain()
	if err := v.Check(ctx, component, sha256.Sum256(component)); err == nil {
		t.Fatal("validated while draining")
	}
	verify()
}
