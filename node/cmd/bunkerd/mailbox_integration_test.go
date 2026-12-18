//go:build integration && darwin

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/mailbox"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/profile"
)

func TestDaemonRelayMailbox(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	root := testDirectory(t)
	dir := filepath.Join(root, "relay")
	pin := provision(t, dir)
	start(t, dir, false).stop(t, syscall.SIGTERM)
	pub, err := hex.DecodeString(pin)
	if err != nil {
		t.Fatal(err)
	}
	client := func(name string) *p2p.Host {
		home, err := profile.Open(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = home.Close() })
		id, err := peer.LoadOrCreate(home.Dir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = id.Close() })
		h, err := p2p.Start(ctx, id, p2p.Config{Network: "lab", Enabled: true, OutboundOnly: true, Invited: []ed25519.PublicKey{pub}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = h.Close() })
		return h
	}
	e, a := client("sender"), client("collector")
	sender := hex.EncodeToString(e.Contact().PublicKey)
	collector := hex.EncodeToString(a.Contact().PublicKey)
	other := provision(t, filepath.Join(root, "second"))
	var slot [32]byte
	rand.Read(slot[:])
	now := time.Now().Unix()
	ends := now + 180
	fields := []string{hex.EncodeToString(slot[:]), sender, collector, pin, other, strconv.FormatInt(now-1, 10), strconv.FormatInt(ends, 10)}
	args := []string{"--profile", dir, "--network", "lab", "--listen", loopTCP, "--invite", sender, "--invite", collector, "--show-contact", "--mailbox-slot", strings.Join(fields, "/")}
	expectRefusal(t, root, "mailbox_unavailable", args...)
	limits := []byte("version=1\n[limits]\nmax_jobs=2\nmemory_bytes=134217728\nstorage_bytes=134217728\ntraffic_bytes_per_second=1048576\nshutdown_ms=5000\n")
	if err := os.WriteFile(filepath.Join(dir, "node.toml"), limits, 0600); err != nil {
		t.Fatal(err)
	}
	expectRefusal(t, root, "mailbox_unavailable", append(args, "--invite", other)...)
	runRelay := func() (*child, p2p.Contact) {
		t.Helper()
		cmd := &child{cmd: childCommand(t, root, 20*time.Second, args...)}
		out, err := cmd.cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		cmd.cmd.Stderr = &cmd.stderr
		if err = cmd.cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if cmd.cmd.ProcessState == nil {
				_ = cmd.cmd.Process.Kill()
				_ = cmd.cmd.Wait()
			}
		})
		reader := bufio.NewReaderSize(out, 2048)
		dst := p2p.Contact{PublicKey: pub}
		for _, kind := range []string{"contact", "ready"} {
			line, err := reader.ReadSlice('\n')
			var event peerEvent
			if err != nil || bytes.Contains(line, []byte(fields[0])) || json.Unmarshal(line, &event) != nil || event.Msg != kind {
				t.Fatal("missing or unsafe daemon event", kind, err)
			}
			if kind == "contact" {
				if event.PublicKey != pin || len(event.Addresses) != 1 {
					t.Fatal("unexpected relay identity")
				}
				dst.Addrs = event.Addresses
			}
		}
		return cmd, dst
	}
	server, dst := runRelay()
	second, err := hex.DecodeString(other)
	if err != nil {
		t.Fatal(err)
	}
	grant := mailbox.Slot{Token: slot, Network: "lab", Uploader: policy.Key(e.Contact().PublicKey), Collector: policy.Key(a.Contact().PublicKey),
		Providers: [2]policy.Key{policy.Key(pub), policy.Key(second)}, Starts: now - 1, Ends: ends}
	send := func(h *p2p.Host, action p2p.MailboxAction, data []byte) ([]byte, error) {
		req := p2p.MailboxRequest{Action: action, Slot: slot, Data: data}
		rand.Read(req.Challenge[:])
		res, err := h.ExchangeMailbox(ctx, dst, req, func(ctx context.Context) error { return ctx.Err() })
		if err == nil && data != nil {
			claim := peer.MailboxReadback{Network: "lab", Provider: policy.Key(pub), Writer: policy.Key(h.Contact().PublicKey), Grant: grant.StorageKey(),
				Challenge: req.Challenge, Response: action == p2p.MailboxConfirm, Ends: ends}
			if claim.Verify(data, res) != nil {
				t.Fatal("invalid provider proof")
			}
			claim.Grant[0] ^= 1
			if claim.Verify(data, res) == nil {
				t.Fatal("changed storage grant verified")
			}
		}
		return res, err
	}
	data := make([]byte, 32768)
	rand.Read(data)
	if _, err := send(e, p2p.MailboxPut, data); err != nil {
		t.Fatal("store", err)
	}
	if _, err := send(e, p2p.MailboxRead, nil); err == nil {
		t.Fatal("sender read without permission")
	}
	server.stop(t, syscall.SIGTERM)
	server, dst = runRelay()
	if got, err := send(a, p2p.MailboxRead, nil); err != nil || !bytes.Equal(got, data) {
		t.Fatal("relay restart", err)
	}
	receipt := make([]byte, 4096)
	rand.Read(receipt)
	if _, err := send(a, p2p.MailboxConfirm, receipt); err != nil {
		t.Fatal("return", err)
	}
	if got, err := send(e, p2p.MailboxReceipt, nil); err != nil || !bytes.Equal(got, receipt) {
		t.Fatal("fetch", err)
	}
	server.stop(t, syscall.SIGTERM)
	// Reusing a token with a different retention agreement cannot expose
	// any ciphertext from the previous grant.
	fields[6] = strconv.FormatInt(ends+1, 10)
	args[len(args)-1] = strings.Join(fields, "/")
	server, dst = runRelay()
	if _, err := send(a, p2p.MailboxRead, nil); err == nil {
		t.Fatal("changed grant inherited private storage")
	}
	server.stop(t, syscall.SIGTERM)
}
