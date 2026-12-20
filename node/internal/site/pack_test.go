//go:build linux || (darwin && cgo)

package site

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func folder(t *testing.T, files map[string]string) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range files {
		dest := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(dest), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dest, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func fixture(t *testing.T) (Manifest, []byte, Fetch) {
	t.Helper()
	dir := folder(t, map[string]string{
		"index.html":         `<!doctype html><link rel="stylesheet" href="/assets/theme.css?v=2"><a href="docs">Docs</a><a href="/about#start">About</a><a href="https://example.test/">Offsite</a>`,
		"about.html":         `<base href="/docs/"><a href="./">Docs</a>`,
		"docs/index.html":    `<a href="../">Back</a><img src="../assets/red%20dot.png" srcset="data:image/gif;base64,AAAA 1x, ../assets/red%20dot.png 2x">`,
		"assets/theme.css":   "body {color:red}",
		"assets/red dot.png": strings.Repeat("1234567", 180000),
		"empty.txt":          "",
		".DS_Store":          "discard",
	})
	var out bytes.Buffer
	m, err := Pack(t.Context(), dir, &out)
	if err != nil {
		t.Fatal(err)
	}
	if m.Pages() != 3 || len(m.Files) != 6 || m.Size() != int64(out.Len()) || bytes.Contains(out.Bytes(), []byte("discard")) {
		t.Fatal("wrong package inventory")
	}
	data := out.Bytes()
	return m, data, func(_ context.Context, offset int64, n int) ([]byte, error) {
		if n > ChunkSize || n <= 0 {
			t.Fatalf("invalid fetch length %d", n)
		}
		return data[offset : offset+int64(n)], nil
	}
}

func TestPackage(t *testing.T) {
	m, one, fetch := fixture(t)
	other, two, _ := fixture(t)
	if !bytes.Equal(one, two) || !bytes.Equal(m.Bytes(), other.Bytes()) {
		t.Fatal("different bytes for identical sites")
	}
	read, err := Parse(m.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(t.Context(), read, fetch); err != nil {
		t.Fatal(err)
	}
	one[len(one)-1] ^= 1
	if err := Verify(t.Context(), read, fetch); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("changed file: %v", err)
	}
	one[len(one)-1] ^= 1
	read.Files[1].SHA256 = checksum(nil)
	if err := Verify(t.Context(), read, fetch); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("changed whole-file pin: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := Verify(ctx, m, fetch); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation: %v", err)
	}
}

func TestCanonicalManifest(t *testing.T) {
	m, _, _ := fixture(t)
	if _, err := Parse(append(m.Bytes(), '\n')); !errors.Is(err, ErrManifest) {
		t.Fatal("noncanonical encoding")
	}
	if _, err := Parse(make([]byte, MaxManifest+1)); !errors.Is(err, ErrManifest) {
		t.Fatal("manifest too large")
	}
	for _, bad := range []func(*Manifest){
		func(m *Manifest) { m.Version++ },
		func(m *Manifest) { m.Files[0].Path = ".secret.json" },
		func(m *Manifest) { m.Files[0].Path = "../index.html" },
		func(m *Manifest) { m.Files[0].Size = MaxSize + 1 },
		func(m *Manifest) { m.Files[1].Chunks = m.Files[1].Chunks[:1] },
		func(m *Manifest) { m.Files[1].Chunks[0] = "bad" },
		func(m *Manifest) { m.Files[0].SHA256 = checksum(nil) },
		func(m *Manifest) { m.Files[1] = m.Files[0] },
		func(m *Manifest) { m.Files[1].Path = m.Files[0].Path + "/nested.css" },
		func(m *Manifest) { m.Files = m.Files[:len(m.Files)-1] },
	} {
		changed, err := Parse(m.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		bad(&changed)
		if _, err := Parse(changed.Bytes()); !errors.Is(err, ErrManifest) {
			t.Fatalf("accepted malformed manifest: %v", changed)
		}
	}
}

func TestInvalidFolder(t *testing.T) {
	for _, name := range []string{"assets/.env", "assets/credentials.json", "wallet.JSON", "package.json", "src/code.ts", "src/code.js.map", "node_modules/app.js", "index.php", "a%2fb.txt"} {
		dir := folder(t, map[string]string{"index.html": "public", name: "no"})
		if _, err := Pack(t.Context(), dir, io.Discard); !errors.Is(err, ErrAsset) {
			t.Errorf("accepted %q: %v", name, err)
		}
	}
	for _, html := range []string{"", "\xff", `<base href="/` + strings.Repeat("x", maxPath+1) + `">`, `<a href="/missing">A</a>`, `<img src="assets%2fmissing.png">`, `<img srcset="index.html 1x, missing.png 2x">`, `<script src="file:///not-public.js"></script>`} {
		dir := folder(t, map[string]string{"index.html": html})
		if _, err := Pack(t.Context(), dir, io.Discard); !errors.Is(err, ErrLinks) {
			t.Errorf("accepted page %q: %v", html, err)
		}
	}
	dir := folder(t, map[string]string{"extra.txt": "a"})
	if _, err := Pack(t.Context(), dir, io.Discard); !errors.Is(err, ErrFolder) {
		t.Fatal("missing index.html")
	}
	for _, create := range []func(string, string) error{
		os.Symlink, os.Link, func(_, name string) error { return unix.Mkfifo(name, 0600) },
	} {
		dir := folder(t, map[string]string{"index.html": "ok"})
		if err := create(filepath.Join(dir, "index.html"), filepath.Join(dir, "alias.html")); err != nil {
			t.Fatal(err)
		}
		if _, err := Pack(t.Context(), dir, io.Discard); !errors.Is(err, ErrAsset) {
			t.Fatalf("accepted linked or nonregular file: %v", err)
		}
	}
}

type writerFunc func([]byte) (int, error)

func (fn writerFunc) Write(b []byte) (int, error) { return fn(b) }

func TestPackageBoundsAndChanges(t *testing.T) {
	dir := folder(t, map[string]string{"index.html": "x", "z.png": ""})
	if err := os.Truncate(filepath.Join(dir, "z.png"), MaxSize-1); err != nil {
		t.Fatal(err)
	}
	if m, err := Pack(t.Context(), dir, io.Discard); err != nil || m.Size() != MaxSize {
		t.Fatalf("maximum package: %v", err)
	}
	if err := os.Truncate(filepath.Join(dir, "z.png"), MaxSize); err != nil {
		t.Fatal(err)
	}
	if _, err := Pack(t.Context(), dir, io.Discard); !errors.Is(err, ErrLimit) {
		t.Fatal("accepted oversized package")
	}
	dir = folder(t, map[string]string{"index.html": "ok", "z.png": "image"})
	change := writerFunc(func(p []byte) (int, error) {
		if string(p) == "image" {
			if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("changed"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		return len(p), nil
	})
	if _, err := Pack(t.Context(), dir, change); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("source changed during pack: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Pack(ctx, dir, io.Discard); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation: %v", err)
	}
}
