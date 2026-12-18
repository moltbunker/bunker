package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func checked(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func recipeFile(t *testing.T, name string) []byte {
	t.Helper()
	base := "../../.."
	if name == "Cargo.lock" || name == "Cargo.toml" {
		base += "/tests/fixtures/build/paper-index"
	}
	data, err := os.ReadFile(filepath.Join(base, name))
	checked(t, err)
	return data
}

func TestReviewedCache(t *testing.T) {
	cache := os.Getenv("BUNKER_TEST_CRATE_CACHE")
	if cache == "" {
		t.Skip("set BUNKER_TEST_CRATE_CACHE to the approved read-only archive cache")
	}
	lock := recipeFile(t, "Cargo.lock")
	root := filepath.Join(t.TempDir(), "vendor")
	checked(t, vendor(t.Context(), root, cache, lock))
	entries, err := os.ReadDir(root)
	checked(t, err)
	if len(entries) != 34 {
		t.Fatalf("unexpected vendor count %d", len(entries))
	}
	count := 0
	for _, entry := range entries {
		path := filepath.Join(root, entry.Name())
		data, err := os.ReadFile(filepath.Join(path, hashFile))
		checked(t, err)
		var sums checksum
		checked(t, json.Unmarshal(data, &sums))
		original, err := os.ReadFile(filepath.Join(cache, entry.Name()+".crate"))
		checked(t, err)
		if sums.Package != digest(original) {
			t.Fatal("package digest changed")
		}
		checked(t, filepath.WalkDir(path, func(file string, e fs.DirEntry, err error) error {
			if err != nil || e.IsDir() || e.Name() == hashFile {
				return err
			}
			rel, err := filepath.Rel(path, file)
			checked(t, err)
			info, err := e.Info()
			checked(t, err)
			bytes, err := os.ReadFile(file)
			checked(t, err)
			if info.Mode() != 0444 || digest(bytes) != sums.Files[rel] {
				t.Fatal("invalid extracted file")
			}
			delete(sums.Files, rel)
			count++
			return nil
		}))
		if len(sums.Files) != 0 {
			t.Fatal("missing files")
		}
	}
	if count != 3274 {
		t.Fatalf("extracted %d registry files", count)
	}
	t.Logf("%d pinned packages, %d verified files", len(entries), count)
}

func crateFixture(t *testing.T, name string, kind byte, size int64) []byte {
	t.Helper()
	var raw bytes.Buffer
	compressed := gzip.NewWriter(&raw)
	tarball := tar.NewWriter(compressed)
	for _, h := range []*tar.Header{
		{Name: "crate-1.0.0/Cargo.toml", Typeflag: tar.TypeReg, Mode: 0644, Size: 4},
		{Name: name, Typeflag: kind, Mode: 0644, Size: size},
	} {
		if h.Typeflag == tar.TypeSymlink || h.Typeflag == tar.TypeLink {
			h.Linkname = "/outside"
		}
		checked(t, tarball.WriteHeader(h))
		if h.Size != 0 {
			_, err := tarball.Write(bytes.Repeat([]byte("x"), int(h.Size)))
			checked(t, err)
		}
	}
	checked(t, tarball.Close())
	checked(t, compressed.Close())
	return raw.Bytes()
}

func TestRejectInvalidCrates(t *testing.T) {
	const member = "crate-1.0.0/src/lib.rs"
	test := func(raw []byte, pin string, limit int) error {
		t.Helper()
		return unpack(t.Context(), t.TempDir(), "crate-1.0.0", pin, raw, &allowance{maxBundle, maxTar, limit})
	}
	valid := crateFixture(t, member, tar.TypeReg, 32)
	checked(t, test(valid, digest(valid), 2))
	if test(valid, digest(valid), 1) == nil || test(valid, digest(nil), 2) == nil {
		t.Fatal("accepted bad digest or spent entry budget")
	}
	for _, bad := range [][]byte{
		valid[:len(valid)-1], append(bytes.Clone(valid), valid...), []byte("bad gzip"),
		crateFixture(t, member, tar.TypeReg, maxFile+1),
		crateFixture(t, member, tar.TypeSymlink, 0),
		crateFixture(t, member, tar.TypeLink, 0),
		crateFixture(t, member, tar.TypeFifo, 0),
		crateFixture(t, member, tar.TypeChar, 0),
	} {
		if test(bad, digest(bad), 2) == nil {
			t.Fatal("unsafe archive accepted")
		}
	}
	for _, name := range []string{
		"other/src/escape", "/absolute", "crate-1.0.0/../escape", "crate-1.0.0/./escape",
		"crate-1.0.0//escape", "crate-1.0.0/src\\lib", "crate-1.0.0/Cargo.toml",
		"crate-1.0.0/Cargo.toml/child", "crate-1.0.0/" + hashFile,
	} {
		raw := crateFixture(t, name, tar.TypeReg, 8)
		if test(raw, digest(raw), 2) == nil {
			t.Fatal("unsafe path accepted", name)
		}
	}
}

func TestLockAndCancellation(t *testing.T) {
	root := filepath.Join(t.TempDir(), "vendor")
	lock := recipeFile(t, "Cargo.lock")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := vendor(ctx, root, "", lock); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation ignored")
	}
	lock[0] ^= 1
	if vendor(t.Context(), root, "", lock) == nil {
		t.Fatal("changed lock accepted")
	}
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatal("touched output before lock validation")
	}
}

func TestImmutableRecipe(t *testing.T) {
	root := revisionTree(t, nil)
	rev := revisionPin(t, originalRevision)
	lock, err := checkSource(root, rev)
	checked(t, err)
	if digest(lock) != lockPin {
		t.Fatal("unreviewed lock")
	}
	test := filepath.Join(root, "sdk/rust/tests/contract.rs")
	info, err := os.Stat(test)
	checked(t, err)
	if info.Mode() != 0444 {
		t.Fatal("test writable")
	}
	checked(t, os.Chmod(test, 0600))
	checked(t, os.WriteFile(test, []byte("tampered"), 0600))
	// Even a revision recomputed over the modified test cannot replace
	// this independently pinned part of the template.
	tampered := revisionPin(t, "9b1f580e117ef1be9bbb68b127cee3c6fc65a5ef3e7d878bed0eae612c084cb5")
	if _, err := checkSource(root, tampered); err == nil {
		t.Fatal("accepted a modified contract test")
	}
	checked(t, os.WriteFile(test, recipeFile(t, "sdk/rust/tests/contract.rs"), 0600))
	checked(t, os.Mkdir(filepath.Join(root, ".cargo"), 0755))
	if _, err := checkSource(root, rev); err == nil {
		t.Fatal("accepted a project config directory")
	}
}

func TestCoreOutput(t *testing.T) {
	uid := os.Geteuid()
	newPath := func(t *testing.T) (string, string) {
		t.Helper()
		root := t.TempDir()
		dir := filepath.Join(root, "target/wasm32-unknown-unknown/guest")
		checked(t, os.MkdirAll(filepath.Join(dir, "deps"), 0755))
		return root, filepath.Join(dir, "paper_index.wasm")
	}
	header := []byte("\x00asm\x01\x00\x00\x00")
	root, output := newPath(t)
	checked(t, os.WriteFile(output, header, 0644))
	_, err := readCore(root, uid)
	checked(t, err)
	checked(t, os.Link(output, filepath.Join(filepath.Dir(output), "deps", filepath.Base(output))))
	_, err = readCore(root, uid)
	checked(t, err)
	if _, err := readCore(root, uid+1); err == nil {
		t.Fatal("accepted wrong owner")
	}
	for _, name := range []string{"symlink", "parent", "alias", "component", "oversize", "fifo"} {
		t.Run(name, func(t *testing.T) {
			dir, path := newPath(t)
			switch name {
			case "symlink":
				checked(t, os.Symlink(output, path))
			case "parent":
				checked(t, os.Rename(filepath.Join(dir, "target"), filepath.Join(dir, "moved")))
				checked(t, os.Symlink("moved", filepath.Join(dir, "target")))
				checked(t, os.WriteFile(path, header, 0644))
			case "alias":
				checked(t, os.WriteFile(path, header, 0644))
				checked(t, os.Link(path, filepath.Join(dir, "unexpected")))
			case "component":
				checked(t, os.WriteFile(path, []byte("\x00asm\x0d\x00\x01\x00"), 0644))
			case "oversize":
				checked(t, os.WriteFile(path, header, 0644))
				checked(t, os.Truncate(path, maxCore+1))
			case "fifo":
				checked(t, syscall.Mkfifo(path, 0600))
			}
			if _, err := readCore(dir, uid); err == nil {
				t.Fatal("unsafe output accepted")
			}
		})
	}
}
