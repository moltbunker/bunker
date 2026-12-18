package buildinput

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func fixture(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile("../../../tests/fixtures/build/paper-index/Cargo.lock")
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestLock(t *testing.T) {
	lock := fixture(t)
	pins, err := lockedPackages(lock)
	check(t, err)
	if len(pins) != 34 || pins[0].name != "anyhow-1.0.104.crate" || pins[33].name != "zmij-1.0.23.crate" {
		t.Fatal("wrong registry package set")
	}
	var versions int
	for i, p := range pins {
		if i > 0 && pins[i-1].name >= p.name {
			t.Fatal("expected unique sorted filenames")
		}
		switch p.name {
		case "wasmparser-0.259.0.crate", "wasmparser-0.261.0.crate",
			"wit-parser-0.259.0.crate", "wit-parser-0.261.0.crate":
			versions++
		}
	}
	if versions != 4 {
		t.Fatal("lost distinct versions")
	}
	for _, invalid := range [][]byte{
		nil, lock[:len(lock)-1], append(bytes.Clone(lock), '\n'), make([]byte, 1<<20),
		bytes.Replace(lock, []byte("anyhow"), []byte("../foo"), 1),
		bytes.Replace(lock, []byte("330a5e"), []byte("000000"), 1),
		bytes.Replace(lock, []byte(cratesIO), []byte("file:///other"), 1),
	} {
		if got, err := Dependencies(t.Context(), invalid, ""); got != nil || !errors.Is(err, errLock) {
			t.Fatal("changed lock reached cache")
		}
	}
}

func TestCacheRoot(t *testing.T) {
	lock := fixture(t)
	parent := t.TempDir()
	cache := filepath.Join(parent, "cache")
	check(t, os.Mkdir(cache, 0o700))
	check(t, os.Mkdir(filepath.Join(cache, "nested"), 0o700))
	link := filepath.Join(parent, "link")
	check(t, os.Symlink(cache, link))
	for _, invalid := range []string{
		"", ".", "relative", "/", cache + "/", cache + "/../cache", cache + "/.", cache + "\x00",
		strings.Repeat("/x", unix.PathMax), link, link + "/nested", filepath.Join(parent, "missing"),
	} {
		if got, err := Dependencies(t.Context(), lock, invalid); got != nil || !errors.Is(err, errCache) {
			t.Fatal("invalid cache directory accepted")
		}
	}
	check(t, os.Chmod(cache, 0o777))
	if got, err := Dependencies(t.Context(), lock, cache); got != nil || !errors.Is(err, errCache) {
		t.Fatal("writable cache accepted")
	}
	check(t, os.Chmod(cache, 0o700))
	check(t, os.Chmod(parent, 0o777))
	if got, err := Dependencies(t.Context(), lock, cache); got != nil || !errors.Is(err, errCache) {
		t.Fatal("writable ancestor accepted")
	}
}

func TestUnsafeArchive(t *testing.T) {
	lock := fixture(t)
	for _, kind := range []string{
		"missing", "empty", "large", "directory", "fifo", "symlink", "hardlink", "writable", "executable", "corrupt",
	} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			name := filepath.Join(dir, "anyhow-1.0.104.crate")
			want := errArchive
			switch kind {
			case "missing":
			case "directory":
				check(t, os.Mkdir(name, 0o700))
			case "fifo":
				check(t, unix.Mkfifo(name, 0o600))
			case "symlink", "hardlink":
				other := filepath.Join(t.TempDir(), "target")
				check(t, os.WriteFile(other, []byte("unrelated"), 0o600))
				link := os.Link
				if kind == "symlink" {
					link = os.Symlink
				}
				check(t, link(other, name))
			default:
				check(t, os.WriteFile(name, []byte("untrusted"), 0o600))
				switch kind {
				case "empty":
					check(t, os.Truncate(name, 0))
				case "large":
					check(t, os.Truncate(name, maxArchive+1))
				case "writable":
					check(t, os.Chmod(name, 0o666))
				case "executable":
					check(t, os.Chmod(name, 0o700))
				case "corrupt":
					want = errChecksum
				}
			}
			got, err := Dependencies(t.Context(), lock, dir)
			if got != nil || !errors.Is(err, want) || strings.Contains(err.Error(), dir) {
				t.Fatal("expected redacted, atomic refusal")
			}
		})
	}
}

func TestDetachedSnapshots(t *testing.T) {
	dir := t.TempDir()
	pins := []pin{
		{"one-1.0.0.crate", sha256.Sum256([]byte("one"))},
		{"two-1.0.0.crate", sha256.Sum256([]byte("two"))},
	}
	for _, p := range pins {
		check(t, os.WriteFile(filepath.Join(dir, p.name), []byte(p.name[:3]), 0o644))
	}
	a, err := prefetch(t.Context(), pins, dir)
	check(t, err)
	b, err := prefetch(t.Context(), pins, dir)
	check(t, err)
	a[0].Data[0] = 'x'
	last := filepath.Join(dir, pins[1].name)
	check(t, os.WriteFile(last, []byte("one"), 0o600))
	if string(b[0].Data) != "one" || string(b[1].Data) != "two" || b[1].Name != pins[1].name {
		t.Fatal("cache or another caller changed a snapshot")
	}
	if got, err := prefetch(t.Context(), pins, dir); got != nil || !errors.Is(err, errChecksum) {
		t.Fatal("cross-package substitution returned part of a bundle")
	}
}

func TestConcurrentReplacement(t *testing.T) {
	dir := t.TempDir()
	data := []byte("approved")
	pins := []pin{{"one-1.0.0.crate", sha256.Sum256(data)}}
	name := filepath.Join(dir, pins[0].name)
	stage := filepath.Join(dir, "replacement")
	other := filepath.Join(t.TempDir(), "target")
	check(t, os.WriteFile(name, data, 0o600))
	check(t, os.WriteFile(other, []byte("external"), 0o600))
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range 100 {
			got, err := prefetch(t.Context(), pins, dir)
			if err != nil {
				if got != nil || !errors.Is(err, errArchive) {
					t.Errorf("unexpected replacement outcome at %d", i)
					return
				}
			} else if len(got) != 1 || !bytes.Equal(got[0].Data, data) {
				t.Error("exposed unapproved archive")
				return
			}
		}
	}()
	defer func() { <-done }()
	for range 50 {
		check(t, os.Symlink(other, stage))
		check(t, os.Rename(stage, name))
		check(t, os.WriteFile(stage, data, 0o600))
		check(t, os.Rename(stage, name))
	}
}

func TestBudgetAndCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := Dependencies(ctx, fixture(t), ""); got != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled prefetch reached cache")
	}
	dir := t.TempDir()
	data := make([]byte, maxArchive)
	sum := sha256.Sum256(data)
	var pins []pin
	for i := 0; i <= maxBundle/maxArchive; i++ {
		name := string(rune('a'+i)) + "-1.0.0.crate"
		check(t, os.WriteFile(filepath.Join(dir, name), data, 0o600))
		pins = append(pins, pin{name, sum})
	}
	if got, err := prefetch(t.Context(), pins[:len(pins)-1], dir); err != nil || len(got) != len(pins)-1 {
		t.Fatal("refused exact limit")
	}
	if got, err := prefetch(t.Context(), pins, dir); got != nil || !errors.Is(err, errArchive) {
		t.Fatal("bundle exceeded total limit")
	}
}

// This opt-in integration reads the exact local public crates.io archive
// directory. It does not touch Cargo's configuration, index or source trees.
func TestLocalCrateCache(t *testing.T) {
	cache := os.Getenv("BUNKER_TEST_CRATE_CACHE")
	if cache == "" {
		t.Skip("set BUNKER_TEST_CRATE_CACHE to an existing registry archive directory")
	}
	lock := fixture(t)
	bundle, err := Dependencies(t.Context(), lock, cache)
	check(t, err)
	var size int
	for i, a := range bundle {
		if i > 0 && bundle[i-1].Name >= a.Name {
			t.Fatal("unordered bundle")
		}
		size += len(a.Data)
	}
	if len(bundle) != 34 || size != 3148156 {
		t.Fatal("incomplete paper-index bundle")
	}
	t.Logf("%d checked registry archives, %d bytes", len(bundle), size)
	// A genuine approved archive substituted for a different package must
	// invalidate the whole result, even if it is the very last file.
	copyDir := t.TempDir()
	for i, a := range bundle {
		if i == len(bundle)-1 {
			a.Data = bundle[0].Data
		}
		check(t, os.WriteFile(filepath.Join(copyDir, a.Name), a.Data, 0o600))
	}
	if got, err := Dependencies(t.Context(), lock, copyDir); got != nil || !errors.Is(err, errChecksum) {
		t.Fatal("substituted registry archive accepted")
	}
}
