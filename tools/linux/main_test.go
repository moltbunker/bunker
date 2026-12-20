package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	check(t, err)
	return data
}

func digest(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

// Build inert Linux programs with the same Go linker flags as the real CLI
// and daemon. Tests never execute the generated files or use a live profile.
func fixture(t *testing.T, dir string) string {
	t.Helper()
	bin := filepath.Join(dir, "bin")
	check(t, os.Mkdir(bin, 0700))
	src := filepath.Join(dir, "fixture.go")
	check(t, os.WriteFile(src, []byte(`package main
var linuxWasmWorker, linuxDaemonPin, linuxAuthorityPin string
func main(){println(linuxWasmWorker, linuxDaemonPin, linuxAuthorityPin)}
`), 0600))
	build := func(name, flags string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
		defer cancel()
		path := filepath.Join(bin, name)
		cmd := exec.CommandContext(ctx, "go", "build", "-buildvcs=false", "-trimpath", "-ldflags", flags, "-o", path, src)
		cmd.Env = append(os.Environ(), "GOWORK=off", "GOTOOLCHAIN=local", "GOPROXY=off", "GOOS=linux", "GOARCH="+runtime.GOARCH, "CGO_ENABLED=0")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", name, err, output)
		}
		return digest(read(t, path))
	}
	worker := build("bunker-worker", "")
	authority := build("bunker-authority", "-X main.linuxAuthorityPin=test")
	daemon := build("bunkerd", "-X main.linuxWasmWorker="+worker)
	build("bunker", "-X main.linuxDaemonPin="+daemon+" -X main.linuxAuthorityPin="+authority)
	return bin
}

func TestOfflineBundle(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	check(t, err)
	bin := fixture(t, dir)
	root := filepath.Join(dir, "installation")
	makeBundle := func(version string) (string, string) {
		t.Helper()
		path := filepath.Join(dir, version+".tar")
		sum, err := pack(bin, path, version, runtime.GOARCH)
		check(t, err)
		if digest(read(t, path)) != sum {
			t.Fatal("pack printed the wrong checksum")
		}
		return path, sum
	}
	first, a := makeBundle("1.0.9")
	second, b := makeBundle("1.0.10")
	repack, err := pack(bin, filepath.Join(dir, "copy.tar"), "1.0.9", runtime.GOARCH)
	check(t, err)
	if repack != a {
		t.Fatal("non-deterministic bundle")
	}
	apply := func(action, bundle, sum, version string) {
		t.Helper()
		got, err := manage(action, root, bundle, sum)
		check(t, err)
		if got != (release{version, sum}) {
			t.Fatalf("unexpected active version %v", got)
		}
	}
	refuse := func(action, bundle, sum, unchanged string) {
		t.Helper()
		if _, err := manage(action, root, bundle, sum); err == nil {
			t.Fatalf("%s unexpectedly accepted %s", action, sum)
		}
		link, err := os.Readlink(filepath.Join(root, "current"))
		check(t, err)
		if link != "releases/"+unchanged {
			t.Fatalf("%s changed the active release on failure", action)
		}
	}
	apply("install", first, a, "1.0.9")
	apply("install", first, a, "1.0.9")
	apply("status", "", a, "1.0.9")
	refuse("status", "", b, a)
	refuse("install", second, a, a)
	refuse("install", second, "", a)
	refuse("rollback", "", b, a)
	refuse("rollback", "", "../current", a)

	// A differently built CLI still has the matching daemon and signer.
	// Reusing the active release number must never replace it in place.
	cli := filepath.Join(bin, "bunker")
	check(t, os.WriteFile(cli, append(read(t, cli), 0), 0700))
	alternate := filepath.Join(dir, "alternate.tar")
	changed, err := pack(bin, alternate, "1.0.9", runtime.GOARCH)
	check(t, err)
	refuse("install", alternate, changed, a)
	// Even a correctly hashed noncanonical tar cannot become a release.
	extended := append(read(t, second), 0)
	extra := filepath.Join(dir, "extended.tar")
	check(t, os.WriteFile(extra, extended, 0600))
	refuse("install", extra, digest(extended), a)

	lock, err := os.Open(root)
	check(t, err)
	check(t, syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB))
	refuse("install", second, b, a)
	check(t, lock.Close())
	apply("install", second, b, "1.0.10")
	refuse("install", first, a, b)
	refuse("rollback", "", b, b)
	apply("rollback", "", a, "1.0.9")
	refuse("rollback", "", b, a)
	apply("install", second, b, "1.0.10")

	// Any substituted or damaged fallback must leave the working version live.
	old := filepath.Join(root, "releases", a, "bunkerd")
	check(t, os.Link(old, filepath.Join(dir, "hardlink")))
	refuse("rollback", "", a, b)
	check(t, os.Remove(filepath.Join(dir, "hardlink")))
	check(t, os.Chmod(old, 0700))
	refuse("rollback", "", a, b)
	check(t, os.WriteFile(old, []byte("damaged"), 0700))
	check(t, os.Chmod(old, 0500))
	refuse("rollback", "", a, b)
	apply("status", "", b, "1.0.10")
	current := filepath.Join(root, "releases", b, "bunker-worker")
	check(t, os.Remove(current))
	check(t, os.Symlink(filepath.Join(bin, "bunker-worker"), current))
	refuse("status", "", b, b)
	refuse("install", second, b, b)

	// Don't accept a sibling built against a different worker, or a binary
	// for a different CPU. Leave any existing output untouched on refusal.
	otherArch := map[string]string{"amd64": "arm64", "arm64": "amd64"}[runtime.GOARCH]
	bad := filepath.Join(dir, "bad.tar")
	if _, err := pack(bin, bad, "1.0.11", otherArch); err == nil {
		t.Fatal("accepted a different architecture")
	}
	check(t, os.WriteFile(filepath.Join(bin, "bunker-worker"), read(t, filepath.Join(bin, "bunker-authority")), 0700))
	if _, err := pack(bin, bad, "1.0.11", runtime.GOARCH); err == nil || !strings.Contains(err.Error(), "pin") {
		t.Fatalf("expected a worker pin error, got %v", err)
	}
	if _, err := pack(bin, first, "1.0.11", runtime.GOARCH); err == nil || digest(read(t, first)) != a {
		t.Fatal("overwrote a previous archive")
	}
}

func TestUnsafeInstallation(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	check(t, err)
	target := filepath.Join(dir, "target")
	check(t, os.Mkdir(target, 0700))
	link := filepath.Join(dir, "link")
	check(t, os.Symlink(target, link))
	if privateDir(filepath.Join(link, "child"), true) == nil {
		t.Fatal("accepted a symlink ancestor")
	}
	if _, err := os.Stat(filepath.Join(target, "child")); !os.IsNotExist(err) {
		t.Fatal("created a directory through a symlink")
	}
	check(t, os.Chmod(target, 0777))
	if privateDir(filepath.Join(target, "child"), true) == nil {
		t.Fatal("accepted a shared writable parent")
	}
	check(t, os.Symlink("../target", filepath.Join(dir, "current")))
	if _, err := activeRelease(dir); err == nil {
		t.Fatal("accepted a foreign current target")
	}
	check(t, os.Remove(filepath.Join(dir, "current")))
	check(t, os.WriteFile(filepath.Join(dir, "current"), []byte("unmanaged"), 0600))
	if _, err := activeRelease(dir); err == nil {
		t.Fatal("accepted an unmanaged current path")
	}
}

func TestBundleLayout(t *testing.T) {
	dir := t.TempDir()
	for i, entry := range []*tar.Header{
		header("../outside", 1, 0400),
		{Name: "VERSION", Typeflag: tar.TypeSymlink, Linkname: "outside"},
		header("bunker", 1, 0500),
	} {
		var data bytes.Buffer
		tw := tar.NewWriter(&data)
		check(t, tw.WriteHeader(entry))
		if entry.Size != 0 {
			_, err := tw.Write([]byte("x"))
			check(t, err)
		}
		check(t, tw.Close())
		file := filepath.Join(dir, fmt.Sprintf("invalid-%d", i))
		check(t, os.WriteFile(file, data.Bytes(), 0600))
		if err := unpack(file, digest(data.Bytes()), dir); err == nil {
			t.Fatalf("accepted archive member %v", entry)
		}
	}
}
