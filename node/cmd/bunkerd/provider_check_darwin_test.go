//go:build integration && darwin && cgo

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/profile"
	"golang.org/x/sys/unix"
)

// Harden only the disposable validator copy, exactly as installPaper does
// for the worker. Pin the bytes after local ad hoc signing.
func installProviderValidator(t *testing.T, w paperWorkflow) string {
	t.Helper()
	from, err := os.Open(filepath.Join(w.root, "target/debug/bunker-validator"))
	if err != nil {
		t.Fatal(err)
	}
	defer from.Close()
	name := filepath.Join(w.dir, "paper/bunker-validator")
	to, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0700)
	if err != nil {
		t.Fatal(err)
	}
	_, copyErr := io.Copy(to, from)
	if err := errors.Join(copyErr, to.Close()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/codesign", "--force", "--sign", "-", "--timestamp=none", "--options", "runtime", name)
	cmd.Env = []string{}
	if err := cmd.Run(); err != nil {
		t.Fatal("validator fixture signing failed", err)
	}
	if err := os.Chmod(name, 0500); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// A final directory listing alone would miss a socket created and removed
// before exit. Observe the profile root throughout the diagnostic. Private
// worker staging is allowed only below the pre-existing paper directory.
func watchCheckProfile(t *testing.T, dir string) func() {
	t.Helper()
	root, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	kq, err := unix.Kqueue()
	if err != nil {
		t.Fatal(err)
	}
	unix.CloseOnExec(kq)
	t.Cleanup(func() { _ = unix.Close(kq) })
	change := unix.Kevent_t{Ident: uint64(root.Fd()), Filter: unix.EVFILT_VNODE, Flags: unix.EV_ADD | unix.EV_CLEAR,
		Fflags: unix.NOTE_WRITE | unix.NOTE_RENAME | unix.NOTE_DELETE}
	if _, err := unix.Kevent(kq, []unix.Kevent_t{change}, nil, nil); err != nil {
		t.Fatal(err)
	}
	return func() {
		t.Helper()
		if n, err := unix.Kevent(kq, nil, make([]unix.Kevent_t, 1), &unix.Timespec{}); err != nil || n != 0 {
			t.Fatal("provider check changed profile root entries", err)
		}
		for path, names := range map[string][]string{
			dir:                         {"node.toml", "paper"},
			filepath.Join(dir, "paper"): {"bunker-validator", "bunker-worker", "paper-index.component.wasm"},
		} {
			entries, err := os.ReadDir(path)
			if err != nil || len(entries) != len(names) {
				t.Fatal("provider check created state or leaked staging files", err)
			}
			for i, entry := range entries {
				if entry.Name() != names[i] || entry.IsDir() != (entry.Name() == "paper") || !entry.IsDir() && !entry.Type().IsRegular() {
					t.Fatal("unexpected installation entry after provider check")
				}
			}
		}
	}
}

func TestProviderCheckDarwin(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Fatal("requires an unprivileged user")
	}
	w := installPaper(t)
	validator := installProviderValidator(t, w)
	unchanged := watchCheckProfile(t, w.dir)
	run := func(worker, check, want string) {
		t.Helper()
		cmd := w.command(t, "bunkerd", "check-provider", "--paper-worker-sha256", worker, "--paper-validator-sha256", check)
		var log bytes.Buffer
		cmd.Stderr = &log
		out, err := cmd.Output()
		unchanged()
		for _, private := range []string{w.dir, worker, check} {
			if bytes.Contains(out, []byte(private)) || bytes.Contains(log.Bytes(), []byte(private)) {
				t.Fatal("provider check disclosed local arguments")
			}
		}
		if err != nil {
			var failure map[string]string
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 1 || len(out) != 0 ||
				json.Unmarshal(log.Bytes(), &failure) != nil || len(failure) != 4 ||
				failure["level"] != "ERROR" || failure["msg"] != "failed" || failure["time"] == "" {
				t.Fatal("unexpected provider diagnostic or exit status")
			}
			if want == "" || failure["reason"] != want {
				t.Fatalf("provider check refused with %q, expected %q", failure["reason"], want)
			}
			return
		}
		expected := map[string]any{
			"check": "paper-index", "installation_verified": true, "network_enabled": false, "permissions_granted": false,
			"lease_jobs": float64(2), "lease_memory_bytes": "1073741824", "lease_storage_bytes": "268435456",
			"lease_traffic_bytes_per_second": "1048576",
		}
		var result map[string]any
		if want != "" || log.Len() != 0 || json.Unmarshal(out, &result) != nil || !reflect.DeepEqual(result, expected) {
			t.Fatal("unexpected provider success or incorrect lease ceiling")
		}
	}
	// installPaper supplies only one local worker slot and no traffic.
	run(w.pin, validator, "provider_capacity_unavailable")
	const limits = "version=1\n[limits]\nmax_jobs=4\nmemory_bytes=2147483648\nstorage_bytes=536870912\ntraffic_bytes_per_second=1048576\nshutdown_ms=5000\n"
	if err := os.WriteFile(filepath.Join(w.dir, "node.toml"), []byte(limits), 0600); err != nil {
		t.Fatal(err)
	}
	p, err := profile.Open(w.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	run(w.pin, validator, "profile_locked")
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	wrong := strings.Repeat("ab", 32)
	run(wrong, validator, "paper_unavailable")
	run(w.pin, wrong, "paper_unavailable")
	// No telemetry fixture or bypass. Host admission must succeed before
	// and after the pinned validator and reference worker have run.
	run(w.pin, validator, "")
}
