//go:build integration && darwin && cgo

package leases

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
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
)

// The old in-process provider has to surrender its listeners, writer lock,
// identity and store. This test passes only public pins, schedule, addresses,
// invitations and paths to the new process. No author or requester is online.
func resumeProviderCLI(t *testing.T, n *transferNode, f fixtureRelease, activation [32]byte, listing p2p.PaperListing, reader []byte, worker, validator string) (restart, finish func()) {
	t.Helper()
	dir := privateDir(t)
	profile := n.profile.Dir()
	if err := errors.Join(n.host.Close(), n.manager.Close(), n.store.Close(), n.db.Shutdown(t.Context()), n.id.Close(), n.profile.Close()); err != nil {
		t.Fatal("stop in-process replica", err)
	}
	paper := filepath.Join(profile, "paper")
	if err := os.Mkdir(paper, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(path string, data []byte, mode os.FileMode) string {
		t.Helper()
		file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
		if err != nil {
			t.Fatal(err)
		}
		_, err = file.Write(data)
		if err := errors.Join(err, file.Close()); err != nil {
			t.Fatal(err)
		}
		return path
	}
	write(filepath.Join(profile, "node.toml"), []byte("version=1\n[limits]\nmax_jobs=4\nmemory_bytes=2147483648\nstorage_bytes=536870912\ntraffic_bytes_per_second=1048576\nshutdown_ms=5000\n"), 0600)
	write(filepath.Join(paper, "paper-index.component.wasm"), f.component, 0400)
	install := func(src string) string {
		t.Helper()
		data, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		dest := filepath.Join(paper, filepath.Base(src))
		write(dest, data, 0500)
		pin := sha256.Sum256(data)
		return hex.EncodeToString(pin[:])
	}

	pin := f.pin
	encode := hex.EncodeToString
	args := []string{"run", "--profile", profile, "--network", pin.Network, "--invite", encode(reader),
		"--resume-worker-sha256", install(worker), "--resume-validator-sha256", install(validator),
		"--resume-plan", local(t, "paper-index.yaml"), "--resume-owner", encode(pin.Owner[:]),
		"--resume-agent", encode(pin.Agent[:]), "--resume-generation", strconv.FormatUint(pin.Generation, 10),
		"--resume-release", encode(pin.Digest[:]), "--resume-release-approval", write(filepath.Join(dir, "release.hex"), []byte(encode(listing.Release)), 0600),
		"--resume-activation", encode(activation[:]), "--resume-activation-approval", write(filepath.Join(dir, "activation.hex"), []byte(encode(listing.Activation)), 0600)}
	for _, contact := range listing.Contacts {
		for _, addr := range contact.Addrs {
			args = append(args, "--resume-contact", encode(contact.PublicKey)+"@"+addr)
			if bytes.Equal(contact.PublicKey, n.slot.Provider[:]) {
				args = append(args, "--listen", addr)
			}
		}
	}
	var running *exec.Cmd
	var generation string
	start := func(crash bool) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Second)
		t.Cleanup(cancel)
		cmd := exec.CommandContext(ctx, local(t, ".build/bin/bunkerd"), args...)
		cmd.Dir, cmd.Env = dir, []string{}
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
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
		if err != nil {
			cancel()
			_ = cmd.Wait()
			var reason struct{ Reason string }
			_ = json.Unmarshal(stderr.Bytes(), &reason)
			t.Fatal("resume standalone provider", reason.Reason, err)
		}
		var row struct {
			Msg, Generation string
			Recovered       bool
		}
		if json.Unmarshal(line, &row) != nil || row.Msg != "ready" || row.Generation == "" || row.Generation == generation || row.Recovered != crash {
			t.Fatal("provider boot state", row)
		}
		generation = row.Generation
		running = cmd
	}

	start(false)
	restart = func() {
		t.Helper()
		if err := running.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		if running.Wait() == nil {
			t.Fatal("expected abrupt exit")
		}
		start(true)
	}
	finish = func() {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		control := func(action string) []byte {
			t.Helper()
			cmd := exec.CommandContext(ctx, local(t, ".build/bin/bunker"), action, "--profile", profile)
			cmd.Dir, cmd.Env = dir, []string{}
			out, err := cmd.Output()
			if err != nil {
				t.Fatal("provider control", action, err)
			}
			return out
		}
		checkProviderActivity(t, dir, profile, generation, "STATE_READY", 2)
		control("drain")
		control("drain")
		checkProviderActivity(t, dir, profile, generation, "STATE_DRAINING", 0)
		control("stop")
		if err := running.Wait(); err != nil {
			t.Fatal("provider shutdown", err)
		}
		// Simulate local revocation while stopped. Command-line evidence alone
		// must never grant the serving privilege again.
		node := openNode(t, profile)
		if rows, err := node.db.HeldLeases(ctx, time.Now().UnixMilli()); err != nil || len(rows) != 1 || !bytes.Equal(rows[0].Receipt, n.receipt) {
			t.Fatal("drain lost durable lease", err)
		}
		if err := node.db.RevokeRelease(t.Context(), pin); err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(node.db.Shutdown(t.Context()), node.id.Close(), node.profile.Close()); err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(ctx, local(t, ".build/bin/bunkerd"), args...)
		cmd.Dir, cmd.Env = dir, []string{}
		if out, err := cmd.CombinedOutput(); err == nil || ctx.Err() != nil || !bytes.Contains(out, []byte("provider_resume_unavailable")) || bytes.Contains(out, []byte("ready")) {
			t.Fatal("resumed locally revoked release", err)
		}
	}
	return restart, finish
}
