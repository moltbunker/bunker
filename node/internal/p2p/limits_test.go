//go:build darwin || linux

package p2p

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	provider "bunker.local/node/internal/identity/peer"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/protocol"
	multistream "github.com/multiformats/go-multistream"
)

func TestStrictListenersAndDials(t *testing.T) {
	for _, bad := range [][]string{
		nil, {""}, {tcpAddr, tcpAddr}, {tcpAddr, quicAddr, tcpAddr},
		{"/ip4/0.0.0.0/tcp/20"}, {"/ip4/127.0.0.2/tcp/1234"},
		{"/ip4/127.0.0.1/tcp/1234/ws"}, {"/ip4/127.0.0.1/tcp/1234/p2p-circuit"},
		{"/ip4/127.0.0.1/udp/1"}, {"/ip4/127.0.0.1/udp/1/quic"},
		{"/ip4/127.0.0.1/tcp/65536"}, {"/ip4/127.0.0.1/tcp/0001"},
		{"/ip4/127.0.0.1/udp/1/quic-v1/webtransport"},
		{"/ip6/::1/tcp/1"}, {"/dns4/localhost/tcp/22"},
	} {
		for _, listening := range []bool{false, true} {
			if _, err := parseAddresses(bad, listening); !errors.Is(err, ErrConfig) {
				t.Fatalf("accepted %q", bad)
			}
		}
	}
	for _, zero := range []string{tcpAddr, quicAddr} {
		if _, err := parseAddresses([]string{zero}, false); err == nil {
			t.Fatal("dialed port zero")
		}
	}
	local, remote := identity(t), identity(t)
	for _, bad := range [][]ed25519.PublicKey{{local.Public()}, {remote.Public(), remote.Public()}, {make([]byte, 32)}, make([]ed25519.PublicKey, 17)} {
		if _, err := newGate(local.Public(), bad, 0, nil); err == nil {
			t.Fatal("accepted invalid invitation")
		}
	}
	if _, err := Start(t.Context(), local, Config{Enabled: true, Network: "bad/protocol", Listen: []string{tcpAddr}}); !errors.Is(err, ErrConfig) {
		t.Fatal("invalid network")
	}
	if _, err := Start(t.Context(), local, Config{Listen: []string{tcpAddr}}); !errors.Is(err, ErrConfig) {
		t.Fatal("disabled requested listeners")
	}
	t.Setenv("QLOGDIR", t.TempDir())
	if _, err := Start(t.Context(), local, Config{Enabled: true, Network: "local", Listen: []string{tcpAddr}}); !errors.Is(err, ErrConfig) {
		t.Fatal("ambient trace path enabled")
	}
}

func TestAbortInflightQUICDial(t *testing.T) {
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	local, remote := identity(t), identity(t)
	h := start(t, local, "isolated", remote, quicAddr)
	addr := fmt.Sprintf("/ip4/127.0.0.1/udp/%d/quic-v1", listener.LocalAddr().(*net.UDPAddr).Port)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	var group sync.WaitGroup
	group.Go(func() {
		_, err := h.Probe(ctx, Contact{PublicKey: remote.Public(), Addrs: []string{addr}})
		done <- err
	})
	if err := listener.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := listener.ReadFromUDP(make([]byte, 1500)); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancellation: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("canceled dial did not return")
	}
	group.Wait()
	if h.Stats().Connections != 0 || h.Stats().Failed != 1 {
		t.Fatal("stale connection or missing failure")
	}
}

func TestHostLifetimeAndFailedBind(t *testing.T) {
	local, remote := identity(t), identity(t)
	cfg := Config{Enabled: true, Network: "lifetime", Listen: []string{tcpAddr, quicAddr}, Invited: []ed25519.PublicKey{remote.Public()}}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	h, err := Start(ctx, local, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if _, err := Start(ctx, local, cfg); !errors.Is(err, provider.ErrBound) {
		t.Fatal("second host on one identity")
	}
	if err := local.Close(); !errors.Is(err, provider.ErrBound) {
		t.Fatal("closed active key")
	}
	// Occupied listener must reject the entire launch, including a prior bind.
	collision := Config{Enabled: true, Network: "lifetime", Listen: []string{quicAddr, h.Contact().Addrs[0]}}
	if other, err := Start(ctx, remote, collision); err == nil {
		other.Close()
		t.Fatal("partial startup")
	}
	if err := remote.Close(); err != nil {
		t.Fatal("failed bind leaked identity")
	}
	cancel()
	var callers sync.WaitGroup
	for range 4 {
		callers.Go(func() {
			if err := h.Close(); err != nil {
				t.Error(err)
			}
		})
	}
	callers.Wait()
	if h.Stats().Enabled || h.Stats().Connections != 0 {
		t.Fatal("shutdown left live network")
	}
	cfg.Listen = h.Contact().Addrs
	restarted, err := Start(t.Context(), local, cfg)
	if err != nil {
		t.Fatalf("restart on same listeners: %v", err)
	}
	if err := restarted.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestBoundsAndControlProtocolSeparation(t *testing.T) {
	for _, size := range []int{0, 31, 33, 1024} {
		if _, err := readBlock(bytes.NewReader(make([]byte, size))); err == nil {
			t.Fatal("unexpected challenge size")
		}
	}
	a, b := pair(t, tcpAddr)
	addrs, err := parseAddresses(b.Contact().Addrs, false)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn, err := a.connect(ctx, b.transport.ID(), addrs)
	if err != nil {
		t.Fatal(err)
	}
	s, err := conn.NewStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if multistream.SelectProtoOrFail(protocol.ID("/bunker/control/1"), s) == nil {
		t.Fatal("accepted management protocol")
	}
	_ = s.Reset()
	if b.Stats().Received != 0 {
		t.Fatal("cross-protocol dispatch")
	}
	if _, err := a.Probe(ctx, b.Contact()); err != nil {
		t.Fatal("valid protocol no longer usable")
	}

	// Hold actual streams open without negotiation until the per-peer cap.
	held := make([]network.Stream, 0, 8)
	defer func() {
		for _, stream := range held {
			_ = stream.Reset()
		}
	}()
	for range 9 {
		stream, err := conn.NewStream(ctx)
		if err != nil {
			break
		}
		held = append(held, stream)
	}
	if len(held) == 0 || len(held) > 8 {
		t.Fatalf("stream budget not enforced: %d", len(held))
	}
}
