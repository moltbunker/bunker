//go:build darwin || linux

package p2p

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	provider "bunker.local/node/internal/identity/peer"
)

const (
	tcpAddr  = "/ip4/127.0.0.1/tcp/0"
	quicAddr = "/ip4/127.0.0.1/udp/0/quic-v1"
)

func identity(t *testing.T) *provider.Identity {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	id, err := provider.LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := id.Close(); err != nil {
			t.Error(err)
		}
	})
	return id
}

func start(t *testing.T, id *provider.Identity, netID string, other *provider.Identity, listen ...string) *Host {
	t.Helper()
	h, err := Start(t.Context(), id, Config{Enabled: true, Network: netID, Listen: listen, Invited: []ed25519.PublicKey{other.Public()}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := h.Close(); err != nil {
			t.Error(err)
		}
	})
	if h.transport.Peerstore().PrivKey(h.transport.ID()) != nil {
		t.Fatal("transport retained private key in peerstore")
	}
	return h
}

func pair(t *testing.T, listen ...string) (*Host, *Host) {
	t.Helper()
	a, b := identity(t), identity(t)
	return start(t, a, "isolated", b, listen...), start(t, b, "isolated", a, listen...)
}

func TestQUICAndTCPFallback(t *testing.T) {
	a, b := pair(t, quicAddr, tcpAddr)
	contact := b.Contact()
	got, err := a.Probe(t.Context(), contact)
	if err != nil || got != "quic-v1" {
		t.Fatalf("direct QUIC: %q %v %#v %#v", got, err, a.Stats(), b.Stats())
	}
	if err := a.Disconnect(contact.PublicKey); err != nil {
		t.Fatal(err)
	}

	// Simulate dropped UDP by pointing the invited QUIC address at an open
	// loopback socket that never replies. Verify the client actually tried it.
	drop, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer drop.Close()
	for i, addr := range contact.Addrs {
		if strings.HasSuffix(addr, "/quic-v1") {
			contact.Addrs[i] = fmt.Sprintf("/ip4/127.0.0.1/udp/%d/quic-v1", drop.LocalAddr().(*net.UDPAddr).Port)
		}
	}
	got, err = a.Probe(t.Context(), contact)
	if err != nil || got != "tcp" {
		t.Fatalf("TCP fallback: %q %v %#v %#v", got, err, a.Stats(), b.Stats())
	}
	if err := drop.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, _, err := drop.ReadFromUDP(make([]byte, 1500)); err != nil || n < 1 {
		t.Fatal("QUIC was not attempted")
	}
	if a.Stats().Sent != 2 || b.Stats().Received != 2 {
		t.Fatal("missing counters")
	}
}

func TestMultiplexedTCP(t *testing.T) {
	a, b := pair(t, tcpAddr)
	var group sync.WaitGroup
	for range 6 {
		group.Go(func() {
			if got, err := a.Probe(t.Context(), b.Contact()); err != nil || got != "tcp" {
				t.Errorf("TCP: %q %v", got, err)
			}
		})
	}
	group.Wait()
	if a.Stats().Connections != 1 || b.Stats().Connections != 1 || b.Stats().Received != 6 {
		t.Fatal("expected one multiplexed connection")
	}
}

func TestDisabledAndCanceled(t *testing.T) {
	h, err := Start(t.Context(), nil, Config{})
	if err != nil || h.Stats().Enabled || len(h.Contact().Addrs) != 0 {
		t.Fatal("unexpected listener")
	}
	if _, err := h.Probe(t.Context(), Contact{}); !errors.Is(err, ErrDisabled) {
		t.Fatal(err)
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Start(ctx, nil, Config{}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	a, b := pair(t, tcpAddr)
	if _, err := a.Probe(ctx, b.Contact()); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if a.Stats().Connections != 0 {
		t.Fatal("canceled dial connected")
	}
}

func TestRejectUnknownPeerOrNetwork(t *testing.T) {
	first, second, other := identity(t), identity(t), identity(t)
	a := start(t, first, "red", second, quicAddr, tcpAddr)
	b := start(t, second, "blue", first, quicAddr, tcpAddr)
	c := start(t, other, "red", first, quicAddr, tcpAddr)
	if _, err := a.Probe(t.Context(), b.Contact()); err == nil {
		t.Fatal("cross-network probe")
	}
	if _, err := a.Probe(t.Context(), c.Contact()); !errors.Is(err, ErrDenied) {
		t.Fatal("unknown peer")
	}
	if _, err := c.Probe(t.Context(), a.Contact()); err == nil {
		t.Fatal("uninvited inbound peer")
	}
	if err := a.Disconnect(second.Public()); err != nil {
		t.Fatal(err)
	}
	spoof := c.Contact()
	spoof.PublicKey = second.Public()
	if _, err := a.Probe(t.Context(), spoof); err == nil {
		t.Fatal("substituted endpoint")
	}
	if b.Stats().Received != 0 || c.Stats().Received != 0 || a.Stats().Received != 0 {
		t.Fatal("unauthorized handler")
	}
	copy := a.Contact()
	copy.PublicKey[0] ^= 1
	copy.Addrs[0] = "changed"
	if bytes.Equal(copy.PublicKey, a.Contact().PublicKey) || a.Contact().Addrs[0] == "changed" {
		t.Fatal("contact aliases state")
	}
}
