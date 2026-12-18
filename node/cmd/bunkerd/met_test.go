package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bunker.local/node/internal/p2p"
)

func TestPeersMetAcrossStarts(t *testing.T) {
	profile := t.TempDir()
	if err := os.Chmod(profile, 0700); err != nil {
		t.Fatal(err)
	}
	peer, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&out, nil))
	start := func(o peerOptions) p2p.Config {
		cfg := p2p.Config{Enabled: true, Invited: []ed25519.PublicKey{peer}}
		o.remembered(context.Background(), profile, &cfg, log)
		return cfg
	}
	network := peerOptions{network: "research", reach: "network"}

	// Only a node that reaches other computers and invites someone remembers.
	for name, cfg := range map[string]p2p.Config{
		"on this computer": start(peerOptions{network: "research"}),
		"a meeting point":  start(peerOptions{network: "research", reach: "network", meet: true}),
	} {
		if cfg.Remember != nil || cfg.Met != nil {
			t.Fatal("remembers peers", name)
		}
	}
	nobody := p2p.Config{Enabled: true}
	network.remembered(context.Background(), profile, &nobody, log)
	if nobody.Remember != nil {
		t.Fatal("remembers peers with nobody invited")
	}

	first := start(network)
	if first.Remember == nil || first.Met != nil {
		t.Fatal("first start", first.Met)
	}
	const at = "/ip4/203.0.113.7/udp/4001/quic-v1"
	first.Remember([]p2p.Contact{{PublicKey: peer, Addrs: []string{at}}})
	if !strings.Contains(out.String(), `"msg":"peers_met","count":1`) {
		t.Fatal("did not say what it kept", out.String())
	}
	second := start(network)
	if len(second.Met) != 1 || !second.Met[0].PublicKey.Equal(peer) || second.Met[0].Addrs[0] != at {
		t.Fatal("second start", second.Met)
	}

	// A file that is not what this node wrote is said and passed over, and
	// the next peer reached replaces it.
	if err := os.WriteFile(filepath.Join(profile, "peers-met"), []byte("not a list\n"), 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	third := start(network)
	if third.Met != nil || third.Remember == nil || !strings.Contains(out.String(), `"msg":"peers_met_unreadable"`) {
		t.Fatal("start on a bad file", third.Met, out.String())
	}
	third.Remember([]p2p.Contact{{PublicKey: peer, Addrs: []string{at}}})
	if got := start(network); len(got.Met) != 1 {
		t.Fatal("the bad file was not replaced", got.Met)
	}
	out.Reset()
	third.Remember([]p2p.Contact{{PublicKey: peer[:8], Addrs: []string{at}}})
	if got := start(network); len(got.Met) != 1 || !strings.Contains(out.String(), `"msg":"peers_met_not_kept"`) {
		t.Fatal("a set that cannot be kept replaced the kept one", got.Met, out.String())
	}
}
