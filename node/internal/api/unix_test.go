package api

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func privateEndpoint(t testing.TB) endpoint {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil || os.Chmod(dir, 0700) != nil {
		t.Fatal("create private test endpoint")
	}
	return endpoint{dir: dir, path: filepath.Join(dir, "control.sock"), profile: "test-profile"}
}

func TestUnixKeysArePrivateDistinctAndStable(t *testing.T) {
	ep := privateEndpoint(t)
	if _, err := ep.key("cli", false); !errors.Is(err, ErrLocal) {
		t.Fatal("missing credential accepted")
	}
	for _, bad := range []string{"", "CLI", "admin", "../../other"} {
		if _, err := ep.key(bad, true); !errors.Is(err, ErrLocal) {
			t.Fatal("unsupported role")
		}
	}
	if files, err := os.ReadDir(ep.dir); err != nil || len(files) != 0 {
		t.Fatal("created unexpected key")
	}
	a, err := ep.key("cli", true)
	if err != nil || a == (secret{}) {
		t.Fatal("initialize CLI credential")
	}
	b, err := ep.key("desktop", true)
	if err != nil || b == (secret{}) || b == a {
		t.Fatal("roles did not receive distinct credentials")
	}
	for role, want := range map[string]secret{"cli": a, "desktop": b} {
		if !owned(filepath.Join(ep.dir, "control-"+role+".key"), 0600) {
			t.Fatal("insecure key metadata")
		}
		for _, create := range []bool{false, true} {
			if got, err := ep.key(role, create); err != nil || got != want {
				t.Fatal("unexpected credential change")
			}
		}
	}
	if files, err := os.ReadDir(ep.dir); err != nil || len(files) != 2 {
		t.Fatal("stale credential files")
	}
	if err := os.Chmod(ep.dir, 0750); err != nil {
		t.Fatal("change disposable directory mode")
	}
	if _, err := ep.key("cli", false); !errors.Is(err, ErrLocal) {
		t.Fatal("accepted changed directory permissions")
	}
}

func TestUnixRefusesUnsafeKeysWithoutReplacement(t *testing.T) {
	for _, kind := range []string{"short", "long", "zero", "world", "symlink", "hardlink", "directory", "fifo"} {
		t.Run(kind, func(t *testing.T) {
			ep := privateEndpoint(t)
			file := filepath.Join(ep.dir, "control-cli.key")
			sibling := filepath.Join(ep.dir, "synthetic")
			data := bytes.Repeat([]byte{77}, 32)
			if err := os.WriteFile(sibling, data, 0600); err != nil {
				t.Fatal("write sibling")
			}
			var err error
			switch kind {
			case "short":
				err = os.WriteFile(file, data[:31], 0600)
			case "long":
				err = os.WriteFile(file, append(data, 1), 0600)
			case "zero":
				err = os.WriteFile(file, make([]byte, 32), 0600)
			case "world":
				err = os.WriteFile(file, data, 0600)
				if err == nil {
					err = os.Chmod(file, 0644)
				}
			case "symlink":
				err = os.Symlink(sibling, file)
			case "hardlink":
				err = os.Link(sibling, file)
			case "directory":
				err = os.Mkdir(file, 0700)
			case "fifo":
				err = unix.Mkfifo(file, 0600)
			}
			if err != nil {
				t.Fatal("prepare malformed key")
			}
			before, err := os.Lstat(file)
			if err != nil {
				t.Fatal("check file before refusal")
			}
			for _, create := range []bool{false, true} {
				if key, err := ep.key("cli", create); !errors.Is(err, ErrLocal) || key != (secret{}) {
					t.Fatal("accepted malformed key")
				}
			}
			after, err := os.Lstat(file)
			if err != nil || !os.SameFile(before, after) || after.Mode() != before.Mode() || after.Size() != before.Size() {
				t.Fatal("rewrote malformed key")
			}
			if got, err := os.ReadFile(sibling); err != nil || !bytes.Equal(got, data) {
				t.Fatal("modified unrelated test file")
			}
		})
	}
}

func TestUnixRefuseUnsafeProfilesAndStaleNonSocket(t *testing.T) {
	ep := privateEndpoint(t)
	alias := filepath.Join(ep.dir, "link")
	if err := os.Symlink(ep.dir, alias); err != nil {
		t.Fatal("create test link")
	}
	for _, path := range []string{"", "relative", alias} {
		if _, err := locate(path, false); !errors.Is(err, ErrLocal) {
			t.Fatal("accepted unsafe profile")
		}
	}
	if err := os.WriteFile(ep.path, []byte("untouched"), 0600); err != nil {
		t.Fatal("write stale marker")
	}
	if l, err := ep.listen(); l != nil || !errors.Is(err, ErrLocal) {
		if l != nil {
			_ = l.Close()
		}
		t.Fatal("replaced non-socket")
	}
	if got, err := os.ReadFile(ep.path); err != nil || string(got) != "untouched" {
		t.Fatal("lost stale marker")
	}
}

func TestUnixCredentialsRefuseNonUnixAndCancellation(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	c := localCredentials{}
	if err := c.OverrideServerName("other"); !errors.Is(err, ErrLocal) {
		t.Fatal("accepted server override")
	}
	if _, _, err := c.ClientHandshake(t.Context(), "", a); !errors.Is(err, ErrLocal) {
		t.Fatal("accepted non-Unix client")
	}
	if _, _, err := c.ServerHandshake(b); !errors.Is(err, ErrLocal) {
		t.Fatal("accepted non-Unix server")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := c.ClientHandshake(ctx, "", a); !errors.Is(err, context.Canceled) {
		t.Fatal("ignored cancellation")
	}
	if _, err := Dial(ctx, "missing", "cli"); !errors.Is(err, context.Canceled) {
		t.Fatal("resolved path after cancellation")
	}
}

func TestUnixPeerCredentialsOnSocketPair(t *testing.T) {
	// No network listener or socket pathname. Exercise the native peer UID
	// primitive on a disposable pair of connected descriptors.
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal("create Unix socket pair")
	}
	files := [2]*os.File{os.NewFile(uintptr(pair[0]), "a"), os.NewFile(uintptr(pair[1]), "b")}
	for _, f := range files {
		defer f.Close()
	}
	c := localCredentials{}
	var ids [2][16]byte
	for i, f := range files {
		conn, err := net.FileConn(f)
		if err != nil {
			t.Fatal("wrap socket pair")
		}
		defer conn.Close()
		_, authInfo, err := c.ServerHandshake(conn)
		info, ok := authInfo.(localPeer)
		if err != nil || !ok || info.uid != uint32(os.Geteuid()) || info.connection == ([16]byte{}) {
			t.Fatal("failed OS peer check")
		}
		ids[i] = info.connection
	}
	if ids[0] == ids[1] {
		t.Fatal("shared connection identity")
	}
}
