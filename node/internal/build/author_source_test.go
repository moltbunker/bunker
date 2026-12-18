//go:build darwin || linux

package build

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"
)

func paperFixtureOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func paperTemplate(t *testing.T, src []Source) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	paperFixtureOK(t, err)
	for _, file := range src {
		name := file.Path
		switch name {
		case "Cargo.lock", "Cargo.toml":
			name = "tests/fixtures/build/paper-index/" + name
		case "sdk/rust/paper-index/src/index.rs", "sdk/rust/paper-index/src/lib.rs":
			continue
		}
		path := filepath.Join(root, name)
		paperFixtureOK(t, os.MkdirAll(filepath.Dir(path), 0o700))
		paperFixtureOK(t, os.WriteFile(path, file.Data, 0o600))
	}
	return root
}

func TestFreezePaperMatchesReviewedRecipe(t *testing.T) {
	dir := cache(t)
	plan, env, src := project(t)
	want, err := Freeze(t.Context(), plan, env, src, dir)
	paperFixtureOK(t, err)
	checkout, err := filepath.Abs("../../..")
	paperFixtureOK(t, err)
	root := paperTemplate(t, src)
	// No discovery, traversal of unrelated files or reading author files.
	author := filepath.Join(root, "sdk/rust/paper-index/src")
	paperFixtureOK(t, os.Mkdir(author, 0o700))
	paperFixtureOK(t, unix.Mkfifo(filepath.Join(author, "index.rs"), 0o600))
	paperFixtureOK(t, os.Symlink("missing", filepath.Join(author, "lib.rs")))
	paperFixtureOK(t, unix.Mkfifo(filepath.Join(root, "Cargo.lock"), 0o600))
	paperFixtureOK(t, os.Mkdir(filepath.Join(root, "Cargo.toml"), 0o700))
	for name, template := range map[string]string{"checkout": checkout, "isolated": root} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			index, lib := bytes.Clone(src[6].Data), bytes.Clone(src[7].Data)
			got, err := FreezePaper(t.Context(), plan, env, template, dir, index, lib)
			paperFixtureOK(t, err)
			clear(index)
			clear(lib)
			if !reflect.DeepEqual(got, want) {
				t.Fatal("snapshot differs from the frozen reviewed recipe")
			}
		})
	}
	t.Run("aggregate-limit", func(t *testing.T) {
		t.Parallel()
		extra := maxSource - int(want.Preview().Binding.Maximum.InputBytes)
		index := append(bytes.Clone(src[6].Data), bytes.Repeat([]byte(" "), extra)...)
		got, err := FreezePaper(t.Context(), plan, env, root, dir, index, src[7].Data)
		paperFixtureOK(t, err)
		if got.Preview().Binding.Maximum.InputBytes != maxSource || got.Preview().Revision == want.Preview().Revision {
			t.Fatal("wrong size or unchanged revision at aggregate limit")
		}
		if got, err := FreezePaper(t.Context(), plan, env, root, dir, append(index, ' '), src[7].Data); got != nil || err != ErrInput {
			t.Fatalf("expected rejection at one byte over limit, got %v", err)
		}
	})
}

func TestFreezePaperRejectsUnsafeTemplate(t *testing.T) {
	plan, env, src := project(t)
	for _, name := range []string{"missing", "changed", "oversize", "directory", "fifo", "symlink", "ancestor", "hardlink", "writable"} {
		t.Run(name, func(t *testing.T) {
			root := paperTemplate(t, src)
			path := filepath.Join(root, "tests/fixtures/build/paper-index/Cargo.lock")
			if name == "ancestor" {
				path = filepath.Dir(path)
			}
			paperFixtureOK(t, os.Rename(path, path+".original"))
			switch name {
			case "changed":
				bad := bytes.Clone(src[0].Data)
				bad[0] ^= 1
				paperFixtureOK(t, os.WriteFile(path, bad, 0o600))
			case "oversize":
				paperFixtureOK(t, os.WriteFile(path, []byte{1}, 0o600))
				paperFixtureOK(t, os.Truncate(path, maxSource+1))
			case "directory":
				paperFixtureOK(t, os.Mkdir(path, 0o700))
			case "fifo":
				paperFixtureOK(t, unix.Mkfifo(path, 0o600))
			case "symlink", "ancestor":
				paperFixtureOK(t, os.Symlink(path+".original", path))
			case "hardlink":
				paperFixtureOK(t, os.Link(path+".original", path))
			case "writable":
				paperFixtureOK(t, os.WriteFile(path, src[0].Data, 0o600))
				paperFixtureOK(t, os.Chmod(path, 0o660))
			}
			if got, err := FreezePaper(t.Context(), plan, env, root, "", src[6].Data, src[7].Data); got != nil || err != ErrInput {
				t.Fatalf("expected refusal before cache access, got %v", err)
			}
		})
	}
}

func TestFreezePaperBounds(t *testing.T) {
	plan, env, src := project(t)
	root := paperTemplate(t, src)
	index, lib := src[6].Data, src[7].Data
	reject := func(template string, a, b []byte) {
		t.Helper()
		if got, err := FreezePaper(t.Context(), plan, env, template, "", a, b); got != nil || err != ErrInput {
			t.Fatalf("expected refusal before cache access, got %v", err)
		}
	}
	for _, invalid := range []string{"", "/", ".", "../../..", root + "/", root + "/.", root + "/unused/..", root + "\x00"} {
		reject(invalid, index, lib)
	}
	for _, bad := range [][]byte{nil, {0}, {0xff}, []byte("PRIVATE KEY-----"), bytes.Repeat([]byte("x"), maxSource+1)} {
		reject(root, bad, lib)
		reject(root, index, bad)
	}
	// Both author inputs fit alone. Their sum leaves no room for the template.
	reject(root, bytes.Repeat([]byte("x"), maxSource-len(lib)), lib)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := FreezePaper(ctx, plan, env, root, "", index, lib); got != nil || err != context.Canceled {
		t.Fatalf("expected cancellation, got %v", err)
	}
}
