//go:build integration && darwin && cgo

package leases

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/storage"
)

// Create only an invited transport identity ahead of time. The daemon must
// establish its own reader checkpoint after the origin has shut down.
func readerProfile(t *testing.T) (string, []byte) {
	t.Helper()
	// Keep the Unix socket path below Darwin's 102-byte limit.
	dir, err := os.MkdirTemp(local(t, ".build"), "reader-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	n := openNode(t, filepath.Join(dir, "client"))
	public := bytes.Clone(n.id.Public())
	if err := errors.Join(n.db.Shutdown(t.Context()), n.id.Close(), n.profile.Close()); err != nil {
		t.Fatal(err)
	}
	return n.profile.Dir(), public
}

func checkReaderCLI(t *testing.T, profile string, f fixtureRelease, activation [32]byte, signed []byte, contacts []p2p.Contact, uri string, restartProvider func()) {
	t.Helper()
	dir := privateDir(t)
	approval := func(name string, raw []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(hex.EncodeToString(raw)+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	pin := f.pin
	expected := hex.EncodeToString(activation[:])
	digest := hex.EncodeToString(pin.Digest[:])
	args := []string{"run", "--profile", profile, "--network", pin.Network, "--listen", "/ip4/127.0.0.1/tcp/0",
		"--reader-plan", local(t, "paper-index.yaml"), "--reader-owner", hex.EncodeToString(pin.Owner[:]),
		"--reader-agent", hex.EncodeToString(pin.Agent[:]), "--reader-generation", strconv.FormatUint(pin.Generation, 10),
		"--reader-release", digest, "--reader-release-approval", approval("release.hex", f.envelope),
		"--reader-activation", expected, "--reader-activation-approval", approval("activation.hex", signed)}
	for _, contact := range contacts {
		key := hex.EncodeToString(contact.PublicKey)
		args = append(args, "--invite", key)
		for _, addr := range contact.Addrs {
			args = append(args, "--reader-seed", key+"@"+addr)
		}
	}
	start := func(ready bool) *exec.Cmd {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
		t.Cleanup(cancel)
		cmd := exec.CommandContext(ctx, local(t, ".build/bin/bunkerd"), args...)
		cmd.Dir, cmd.Env = dir, []string{}
		if !ready {
			out, err := cmd.CombinedOutput()
			if err == nil || ctx.Err() != nil || !bytes.Contains(out, []byte("reader_unavailable")) {
				t.Fatal("reader not denied", err)
			}
			return nil
		}
		out, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if cmd.ProcessState == nil {
				cancel()
				_ = cmd.Wait()
			}
		})
		line, err := bufio.NewReaderSize(out, 2048).ReadSlice('\n')
		if err != nil || !bytes.Contains(line, []byte(`"msg":"ready"`)) {
			t.Fatal("reader startup", err)
		}
		return cmd
	}
	call := func(want bool, args ...string) map[string]string {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, local(t, ".build/bin/bunker"), append(args, "--profile", profile)...)
		cmd.Dir, cmd.Env = dir, []string{}
		out, err := cmd.Output()
		if (err == nil) != want || ctx.Err() != nil || (!want && len(out) != 0) {
			t.Fatal("unexpected CLI result", args[0], err)
		}
		var row map[string]string
		if want && args[0] == "query-public" && json.Unmarshal(out, &row) != nil {
			t.Fatal("invalid public reply")
		}
		return row
	}
	stop := func(cmd *exec.Cmd) {
		t.Helper()
		call(true, "stop")
		if err := cmd.Wait(); err != nil {
			t.Fatal("reader stop", err)
		}
	}
	read := func(want bool, id, route, input, pinValue, reply string) string {
		t.Helper()
		out := call(want, "query-public", uri, route, input, "--public", "--activation", pinValue, "--id", id, "--timeout", "10s")
		if want && (len(out) != 5 || out["request_id"] != id || out["generation"] == "" || out["release_sha256"] != digest || out["activation_sha256"] != expected || out["reply"] != reply) {
			t.Fatal("unexpected public read reply")
		}
		return out["generation"]
	}

	// The owner and first seed are already offline. Neither local execution
	// nor a different activation can be selected by the client.
	start(false) // A fresh profile cannot infer a missing predecessor.
	args = append(args, "--reader-history", approval("prior.hex", f.parent.envelope), "--reader-genesis", digest)
	start(false) // The current digest is not the independent genesis pin.
	args[len(args)-1] = hex.EncodeToString(f.parent.pin.Digest[:])
	cmd := start(true)
	call(false, "invoke", "search", "search", "--id", "no-local")
	read(false, "wrong", "search", "search", hex.EncodeToString(pin.Agent[:]), "")
	generation := read(true, "live", "search", "search", expected, "p002\np003")
	read(false, "live", "document", "p002", expected, "")
	call(true, "drain")
	read(false, "drained", "search", "search", expected, "")
	stop(cmd)

	restartProvider()
	cmd = start(true)
	call(false, "query-public", uri, "search", "search", "--public", "--activation", expected, "--generation", generation, "--id", "stale")
	if read(true, "live", "document", "p002", expected, "Encrypted search") == generation {
		t.Fatal("stale daemon generation")
	}
	stop(cmd)

	db, err := storage.Open(t.Context(), profile)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if db.CheckReader(t.Context(), pin, activation) != nil || !errors.Is(db.CheckRelease(t.Context(), pin), release.ErrInvalid) {
		t.Fatal("reader checkpoint granted serving authority")
	}
	if err := db.RevokeReader(t.Context(), pin, activation); err != nil {
		t.Fatal(err)
	}
	if err := db.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	start(false)
}
