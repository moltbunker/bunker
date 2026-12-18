package build

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"bunker.local/node/internal/build/vmimage"
)

// Synthetic headers cover the input, admission and immutable staging path.
// Nothing in this inventory is run as a compiler.
func TestToolchainMedia(t *testing.T) {
	ctx := t.Context()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, b []byte) string {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	var files []vmimage.ToolFile
	for i, name := range []string{"opt/rust/bin/cargo", "opt/rust/bin/rustc", "usr/bin/cc", "usr/bin/ld",
		"opt/rust/lib/rustlib/aarch64-unknown-linux-gnu/bin/rust-lld",
		"opt/rust/lib/rustlib/wasm32-unknown-unknown/lib/libstd-sample.rlib",
		"opt/rust/lib/rustlib/aarch64-unknown-linux-gnu/lib/libstd-sample.rlib"} {
		data := make([]byte, 69+i)
		copy(data, "\x7fELF\x02\x01\x01")
		data[16], data[18] = 3, 183
		write(name, data)
		files = append(files, vmimage.ToolFile{Name: name, Digest: sha256.Sum256(data), Bytes: int64(len(data)), Executable: i < 5})
	}
	kit, pin, err := vmimage.ToolArchive(ctx, root, files)
	if err != nil || len(kit)%4 != 0 || sha256.Sum256(kit) != pin {
		t.Fatal("tool inventory", err)
	}
	slices.Reverse(files)
	_, again, err := vmimage.ToolArchive(ctx, root, files)
	if err != nil || again != pin {
		t.Fatal("unstable archive", err)
	}
	reader, err := gzip.NewReader(bytes.NewReader(kit))
	if err != nil {
		t.Fatal(err)
	}
	reader.Multistream(false)
	decoded, err := io.ReadAll(io.LimitReader(reader, 64<<10))
	if err != nil || reader.Close() != nil || bytes.Count(decoded, []byte("TRAILER!!!")) != 1 {
		t.Fatal("archive", err)
	}
	for _, f := range files {
		if bytes.Count(decoded, append([]byte(f.Name), 0)) != 1 {
			t.Fatal("missing or duplicate tool")
		}
	}
	for _, name := range []string{"source/main.rs", "opt/../init", "opt/rust/../bin/cc", files[0].Name, "dev/null", "usr/bin/cc/sub"} {
		bad := files[0]
		bad.Name = name
		if _, _, err := vmimage.ToolArchive(ctx, root, append(slices.Clone(files), bad)); err == nil {
			t.Fatal("invalid inventory", name)
		}
	}
	if err := checkBaseLayout(ctx, fixtureBase([]byte("init"), []byte("cargo"), 0o100555), false); err == nil {
		t.Fatal("overlapping probe")
	}
	kernel, base, host := []byte("kernel"), fixtureBase([]byte("init"), nil, 0), hostFixture()
	m := bootMedia{kernelPath: write("kernel", kernel), basePath: write("base", base), hostPath: write("host", host),
		kernel: sha256.Sum256(kernel), base: sha256.Sum256(base), host: sha256.Sum256(host), toolRoot: root, tools: files, toolDigest: pin}
	plan, env, src := project(t)
	env.Toolchain = pin
	env.Image, err = m.commitment()
	if err != nil {
		t.Fatal(err)
	}
	frozen, err := Freeze(ctx, plan, env, src, cache(t))
	if err != nil {
		t.Fatal(err)
	}
	c := authorize(t, frozen.Preview())
	db := ledger(t, profileDir(t), c.evaluator.Anchor().Audience)
	c.enroll(t, db)
	_, ticket, err := frozen.admit(ctx, db, c.evaluator, c.author, c.propose(t, frozen.Preview(), 1))
	if err != nil || ticket == nil {
		t.Fatal("admission", err)
	}
	measured, err := ticket.takeBoot(ctx, c.evaluator, env, m)
	if err != nil {
		t.Fatal("measure", err)
	}
	permit, err := measured.claim(ctx)
	if err != nil {
		t.Fatal("claim", err)
	}
	write(files[0].Name, []byte("changed"))
	if _, _, err := vmimage.ToolArchive(ctx, root, files); err == nil {
		t.Fatal("changed input")
	}
	stage, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer stage.Close()
	if err := measured.stage(ctx, permit, stage); err != nil {
		t.Fatal("stage", err)
	}
	data, err := stage.ReadFile("boot.cpio")
	if err != nil || !bytes.Equal(data, bytes.Join([][]byte{base, kit, measured.payload}, nil)) {
		t.Fatal("unexpected staging bytes", err)
	}
}
