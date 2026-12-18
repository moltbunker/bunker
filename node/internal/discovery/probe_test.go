//go:build darwin || linux

package discovery

import (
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

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p"
)

const tcp = "/ip4/127.0.0.1/tcp/0"
const quic = "/ip4/127.0.0.1/udp/0/quic-v1"

func identity(t *testing.T) *peer.Identity {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	k, err := peer.LoadOrCreate(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := k.Close(); err != nil {
			t.Error(err)
		}
	})
	return k
}
func start(t *testing.T, k *peer.Identity, c p2p.Config) *p2p.Host {
	t.Helper()
	c.Enabled = true
	c.Network = "mesh"
	h, err := p2p.Start(t.Context(), k, c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := h.Close(); err != nil {
			t.Error(err)
		}
	})
	return h
}

func TestColdClientThroughSignedProbeRelay(t *testing.T) {
	issuer, k := synthetic(t)
	c, p, r := identity(t), identity(t), identity(t)
	relay := start(t, r, p2p.Config{Listen: []string{quic, tcp}, Invited: []ed25519.PublicKey{c.Public(), p.Public()}, ProbeRelay: true})
	// Simulated NAT. The target has no inbound listener. Only its outbound
	// stream to the test relay can receive this client's signed challenge.
	target := start(t, p, p2p.Config{OutboundOnly: true, Invited: []ed25519.PublicKey{c.Public(), r.Public()}})
	if len(target.Contact().Addrs) != 0 {
		t.Fatal("target has inbound listener")
	}
	slot, err := target.ReserveProbe(t.Context(), relay.Contact(), c.Public(), 8*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer slot.Close()
	i := Invitation{Network: "mesh", Issuer: [32]byte(issuer), Audience: [32]byte(c.Public()), Target: [32]byte(p.Public()),
		Generation: 1, NotBeforeMS: time.Now().UnixMilli(), ExpiresMS: slot.Ticket().ExpiresMS, Direct: []string{},
		Via: &Relay{Public: [32]byte(r.Public()), Addrs: relay.Contact().Addrs, Ticket: slot.Ticket()}}
	book, err := New(i.Network, issuer, c.Public(), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := book.Pins(); !errors.Is(err, ErrUnreachable) {
		t.Fatal("empty client accepted a route")
	}
	if err := book.Remember(sign(t, k, i)); err != nil {
		t.Fatal(err)
	}
	pins, err := book.Pins()
	if err != nil || len(pins) != 2 {
		t.Fatal("cold transport allowlist", err)
	}
	client := start(t, c, p2p.Config{Listen: []string{tcp}, Invited: pins})
	if _, err := book.Probe(t.Context(), target, p.Public()); !errors.Is(err, ErrInvitation) {
		t.Fatal("different local identity", err)
	}
	if route, err := book.Probe(t.Context(), client, p.Public()); err != nil || route != "probe-relay" {
		t.Fatalf("cold NAT probe: %q %v %#v %#v %#v", route, err, target.Stats(), relay.Stats(), client.Stats())
	}
	if target.Stats().Received != 1 || relay.Stats().Connections != 2 || client.Stats().Connections != 1 {
		t.Fatal("expected target answer over relay")
	}
	if _, err := book.Probe(t.Context(), client, p.Public()); !errors.Is(err, ErrUnreachable) {
		t.Fatal("replayed consumed ticket", err)
	}
	select {
	case <-slot.Done():
	case <-time.After(time.Second):
		t.Fatal("ticket not released")
	}
	if relay.ReservationCount() != 0 {
		t.Fatal("reservation retained after success")
	}

	// A stale direct route to a different authenticated identity must fall back
	// to the actual relay reservation, never accept that identity as the target.
	slot2, err := target.ReserveProbe(t.Context(), relay.Contact(), c.Public(), 8*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer slot2.Close()
	i.Generation++
	i.ExpiresMS = slot2.Ticket().ExpiresMS
	i.Via.Ticket = slot2.Ticket()
	for _, addr := range relay.Contact().Addrs {
		if strings.HasPrefix(addr, "/ip4/127.0.0.1/tcp/") {
			i.Direct = []string{addr}
		}
	}
	if err := book.Remember(sign(t, k, i)); err != nil {
		t.Fatal(err)
	}
	if route, err := book.Probe(t.Context(), client, p.Public()); err != nil || route != "probe-relay" {
		t.Fatalf("direct to relay fallback: %q %v", route, err)
	}

	// Both routes become unreachable. The provider must release the slot.
	slot3, err := target.ReserveProbe(t.Context(), relay.Contact(), c.Public(), 8*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer slot3.Close()
	i.Generation++
	i.ExpiresMS = slot3.Ticket().ExpiresMS
	i.Via.Ticket = slot3.Ticket()
	i.Via.Addrs = i.Direct
	if err := book.Remember(sign(t, k, i)); err != nil {
		t.Fatal(err)
	}
	if err := relay.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-slot3.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("provider did not release disconnected slot")
	}
	if _, err := book.Probe(t.Context(), client, p.Public()); !errors.Is(err, ErrUnreachable) {
		t.Fatal("missing all-contacts-unreachable failure", err)
	}
	if relay.ReservationCount() != 0 || target.Stats().Connections != 0 || client.Stats().Connections != 0 {
		t.Fatal("leaked reservation or connection")
	}
}

func TestSignedDirectCacheCancellationAndSupersession(t *testing.T) {
	issuer, k := synthetic(t)
	c, p := identity(t), identity(t)
	target := start(t, p, p2p.Config{Listen: []string{tcp}, Invited: []ed25519.PublicKey{c.Public()}})
	book, err := New("mesh", issuer, c.Public(), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	i := Invitation{Network: "mesh", Issuer: [32]byte(issuer), Audience: [32]byte(c.Public()), Target: [32]byte(p.Public()),
		Generation: 1, NotBeforeMS: time.Now().UnixMilli(), ExpiresMS: time.Now().Add(time.Minute).UnixMilli()}
	client := start(t, c, p2p.Config{Listen: []string{tcp}, Invited: []ed25519.PublicKey{p.Public()}})
	if _, err := book.Probe(t.Context(), client, p.Public()); !errors.Is(err, ErrUnreachable) {
		t.Fatal("no contacts", err)
	}
	for _, reason := range []string{"cancel", "supersede"} {
		sink, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer sink.Close()
		i.Generation++
		i.Direct = []string{fmt.Sprintf("/ip4/127.0.0.1/udp/%d/quic-v1", sink.LocalAddr().(*net.UDPAddr).Port)}
		if err := book.Remember(sign(t, k, i)); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		var group sync.WaitGroup
		group.Go(func() { _, err := book.Probe(ctx, client, p.Public()); done <- err })
		if err := sink.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			cancel()
			t.Fatal(err)
		}
		if _, _, err := sink.ReadFromUDP(make([]byte, 1500)); err != nil {
			cancel()
			t.Fatal(err)
		}
		wanted := context.Canceled
		if reason == "cancel" {
			cancel()
		} else {
			i.Generation++
			i.Direct = target.Contact().Addrs
			if err := book.Remember(sign(t, k, i)); err != nil {
				cancel()
				t.Fatal(err)
			}
			wanted = ErrStale
		}
		select {
		case err := <-done:
			if !errors.Is(err, wanted) {
				cancel()
				t.Fatalf("%s: %v", reason, err)
			}
		case <-time.After(time.Second):
			cancel()
			t.Fatal("dial not interrupted")
		}
		cancel()
		group.Wait()
	}
	cold, err := New("mesh", issuer, c.Public(), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if err := cold.Restore(book.Snapshot()); err != nil {
		t.Fatal(err)
	}
	if route, err := cold.Probe(t.Context(), client, p.Public()); err != nil || route != "tcp" {
		t.Fatalf("restored contact: %q %v", route, err)
	}

	// An existing connection to the same pin is insufficient when the newest
	// signed direction specifies a different address.
	i.Generation++
	i.Direct = client.Contact().Addrs
	if err := cold.Remember(sign(t, k, i)); err != nil {
		t.Fatal(err)
	}
	if _, err := cold.Probe(t.Context(), client, p.Public()); !errors.Is(err, ErrUnreachable) {
		t.Fatal("stale address silently reused", err)
	}
}
