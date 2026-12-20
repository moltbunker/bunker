package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"bunker.local/node/internal/discovery"
	"bunker.local/node/internal/profile"
)

func TestHostListOffline(t *testing.T) {
	dir := t.TempDir()
	request := filepath.Join(dir, "request.cbor")
	sig := filepath.Join(dir, "signature.bin")
	list := filepath.Join(dir, "nodes.cbor")
	pub, secret, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	issuer := hex.EncodeToString(pub)
	var hosts []string
	for i := range 4 {
		peer, _, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		hosts = append(hosts, fmt.Sprintf("%x=/ip4/192.0.2.%d/tcp/4100", peer, i+1))
	}
	const generation = "9007199254740993"
	check := func(ok, signed bool, args ...string) {
		t.Helper()
		out, _, err := runProduct(t, append([]string{"host-list", "--json"}, args...)...)
		if !ok {
			if err == nil || out != "" {
				t.Fatal("accepted invalid", args[0])
			}
			return
		}
		var got struct {
			Signed                              bool `json:"signature_verified"`
			Network, Issuer, Generation, SHA256 string
			Hosts                               []string
		}
		path := request
		if signed {
			path = list
		}
		raw, readErr := os.ReadFile(path)
		if err != nil || readErr != nil || json.Unmarshal([]byte(out), &got) != nil ||
			got.Signed != signed || got.Network != "wasm" || got.Issuer != issuer || got.Generation != generation ||
			got.SHA256 != buildHex(sha256.Sum256(raw)) || !slices.Equal(got.Hosts, hosts) {
			t.Fatalf("%s review failed: %v %v %s", args[0], err, readErr, out)
		}
	}
	prepare := []string{"prepare", "--issuer", issuer, "--generation", generation, "--out", request}
	check(false, false, append(prepare, hosts[0], hosts[0])...)
	check(false, false, append(prepare, "--issuer", issuer, hosts[0])...)
	check(false, false, append(prepare, hosts[0][:64]+"=/ip4/192.0.2.1/tcp/1023")...)
	check(false, false, append(prepare, hosts[0][:64]+"=/ip4/192.0.2.1/udp/65024/quic-v1")...)
	check(true, false, append(prepare, hosts...)...)
	check(false, false, append(prepare, hosts...)...)
	check(true, false, "inspect", request, "--issuer", issuer)
	check(false, false, "verify", request, "--issuer", issuer)
	msg, err := os.ReadFile(request)
	if err != nil {
		t.Fatal(err)
	}
	seal := []string{"seal", request, "--issuer", issuer, "--signature", sig, "--out", list}
	if err := os.WriteFile(sig, ed25519.Sign(secret, nil), 0600); err != nil {
		t.Fatal(err)
	}
	check(false, false, seal...)
	if _, err := os.Stat(list); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a rejected signature created an output file")
	}
	if err := os.WriteFile(sig, ed25519.Sign(secret, msg), 0600); err != nil {
		t.Fatal(err)
	}
	check(true, true, seal...)
	check(false, true, seal...)
	check(true, true, "verify", list, "--issuer", issuer)
	check(false, true, "verify", list, "--issuer", issuer, "--after", list)
	check(false, false, "inspect", request, "--issuer", issuer, "--after", list)
	check(false, true, "verify", list, "--issuer", hosts[0][:64])
	check(false, true, "verify", list)

	// Exercise the exact loader used by bunkerd --nodes and its retained
	// copy on the next boot. The CLI itself never opens a node profile.
	node, err := profile.Open(filepath.Join(dir, "node"))
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	m, err := discovery.ProfileNodes(node.Dir(), "wasm", issuer, list)
	if err != nil || len(m.Points) != 4 {
		t.Fatal("daemon could not adopt output", err)
	}
	stored, err := discovery.ProfileNodes(node.Dir(), "wasm", issuer, "")
	if err != nil || stored.Generation != m.Generation {
		t.Fatal("daemon could not reload output", err)
	}
	m.Generation--
	priorMessage, err := m.NodesSigningInput()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := m.SealNodes(ed25519.Sign(secret, priorMessage))
	previous := filepath.Join(dir, "previous.cbor")
	if err != nil || os.WriteFile(previous, raw, 0600) != nil {
		t.Fatal("could not write earlier list", err)
	}
	check(true, true, "verify", list, "--issuer", issuer, "--after", previous)
	check(false, true, "verify", previous, "--issuer", issuer, "--after", list)
	if original, err := os.ReadFile(request); err != nil || !bytes.Equal(original, msg) {
		t.Fatal("a later command changed its input")
	}
}
