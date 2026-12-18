package build

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"bunker.local/node/internal/build/vmimage"
)

// Synthetic headers for inventory checks only. Never launch this image.
func preflightFixture(t *testing.T) (CompilerMedia, Environment) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte) [32]byte {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return sha256.Sum256(data)
	}
	m := CompilerMedia{
		Root: root, Host: write(hvfExecutable, hostFixture()), Kernel: write("kernel", []byte("kernel")),
		Base: write("base.cpio", fixtureBase([]byte("init"), nil, 0)),
	}
	for _, name := range []string{
		"opt/rust/bin/cargo", "opt/rust/bin/rustc", "usr/bin/cc", "usr/bin/ld",
		"opt/rust/lib/rustlib/aarch64-unknown-linux-gnu/bin/rust-lld",
		"opt/rust/lib/rustlib/aarch64-unknown-linux-gnu/lib/libstd-sample.rlib",
		"opt/rust/lib/rustlib/wasm32-unknown-unknown/lib/libstd-sample.rlib",
	} {
		executable := filepath.Ext(name) != ".rlib"
		data := make([]byte, 64)
		if executable {
			copy(data, "\x7fELF\x02\x01\x01")
			data[16], data[18] = 3, 183
		}
		m.Files = append(m.Files, vmimage.ToolFile{
			Name: name, Bytes: int64(len(data)), Digest: write(name, data), Executable: executable,
		})
	}
	image, tools, err := ReviewCompilerMedia(t.Context(), root, m.Kernel, m.Base, m.Host, m.Files)
	if err != nil {
		t.Fatal(err)
	}
	return m, Environment{Image: image, Toolchain: tools}
}

func TestCompilerMediaPreflight(t *testing.T) {
	m, env := preflightFixture(t)
	ctx := t.Context()
	got, err := m.verify(ctx, env)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := got.commitment()
	if err != nil || pin != env.Image || got.toolDigest != env.Toolchain || got.toolRoot != m.Root ||
		got.hostPath != filepath.Join(m.Root, hvfExecutable) || got.basePath != filepath.Join(m.Root, "base.cpio") ||
		got.kernelPath != filepath.Join(m.Root, "kernel") || !slices.Equal(got.tools, m.Files) {
		t.Fatal("wrong media mapping", err)
	}
	m.Files[0].Digest[0] ^= 1
	if got.tools[0].Digest == m.Files[0].Digest {
		t.Fatal("the verified inventory still aliases the input")
	}
	m.Files[0] = got.tools[0]
	denied := func(m CompilerMedia, env Environment) {
		t.Helper()
		if bad, err := m.verify(ctx, env); !errors.Is(err, ErrEnvironment) || bad.toolRoot != "" || bad.tools != nil {
			t.Fatal("invalid compiler cache released for launch", err)
		}
	}
	v3 := env
	v3.Toolchain = [32]byte{}
	v3.Image, err = (bootMedia{kernel: m.Kernel, base: m.Base, host: m.Host}).commitment()
	if err != nil {
		t.Fatal(err)
	}
	denied(m, v3)
	wrong := env
	wrong.Image[0] ^= 1
	denied(m, wrong)
	// Even a self-consistent set of pins must match the measured bytes.
	wrong = env
	wrong.Toolchain[0] ^= 1
	got.toolDigest = wrong.Toolchain
	wrong.Image, err = got.commitment()
	if err != nil {
		t.Fatal(err)
	}
	denied(m, wrong)
	partial := m
	partial.Files = m.Files[:len(m.Files)-1]
	denied(partial, env)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := m.verify(cancelled, env); !errors.Is(err, context.Canceled) {
		t.Fatal("failed to propagate cancellation", err)
	}
	if err := os.Remove(filepath.Join(m.Root, m.Files[0].Name)); err != nil {
		t.Fatal(err)
	}
	denied(m, env)
}
