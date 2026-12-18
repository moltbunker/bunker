//go:build darwin || linux

package p2p

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	provider "bunker.local/node/internal/identity/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
)

func relayMesh(t *testing.T, addr string, n int) (*Host, *Host, []*Host) {
	t.Helper()
	keys := make([]*provider.Identity, n+2)
	for i := range keys {
		keys[i] = identity(t)
	}
	var hosts []*Host
	for i, key := range keys {
		cfg := Config{Enabled: true, Network: "relay", Listen: []string{addr}, ProbeRelay: i == 0}
		for j, other := range keys {
			if i != j {
				cfg.Invited = append(cfg.Invited, other.Public())
			}
		}
		h, err := Start(t.Context(), key, cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := h.Close(); err != nil {
				t.Error(err)
			}
		})
		hosts = append(hosts, h)
	}
	return hosts[0], hosts[1], hosts[2:]
}

func waitReleased(t *testing.T, relay *Host, n int) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for relay.ReservationCount() != n {
		if time.Now().After(deadline) {
			t.Fatalf("held %d slots, expected %d", relay.ReservationCount(), n)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestOneUseRelayedProbe(t *testing.T) {
	for _, addr := range []string{tcpAddr, quicAddr} {
		t.Run(addr, func(t *testing.T) {
			relay, client, providers := relayMesh(t, addr, 2)
			target, other := providers[0], providers[1]
			r, err := target.ReserveProbe(t.Context(), relay.Contact(), client.Contact().PublicKey, 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			if err := other.ProbeVia(t.Context(), relay.Contact(), target.Contact().PublicKey, r.Ticket()); err == nil {
				t.Fatal("wrong client consumed slot")
			}
			if relay.ReservationCount() != 1 {
				t.Fatal("reservation lost")
			}
			var group sync.WaitGroup
			var successes atomic.Int32
			for range 4 {
				group.Go(func() {
					if client.ProbeVia(t.Context(), relay.Contact(), target.Contact().PublicKey, r.Ticket()) == nil {
						successes.Add(1)
					}
				})
			}
			group.Wait()
			if successes.Load() != 1 || client.Stats().Sent != 1 || target.Stats().Received != 1 {
				t.Fatalf("single-use challenge: %d %#v %#v %#v", successes.Load(), client.Stats(), target.Stats(), relay.Stats())
			}
			waitReleased(t, relay, 0)
			if client.Stats().Connections != 1 || target.Stats().Connections != 1 {
				t.Fatal("unexpected direct connection")
			}
			if err := client.ProbeVia(t.Context(), relay.Contact(), target.Contact().PublicKey, r.Ticket()); err == nil {
				t.Fatal("replayed ticket")
			}
		})
	}
}

func TestRelaySlotsBoundAndReleased(t *testing.T) {
	relay, client, providers := relayMesh(t, tcpAddr, maxReservations+1)
	var slots []*Reservation
	for _, target := range providers[:maxReservations] {
		res, err := target.ReserveProbe(t.Context(), relay.Contact(), client.Contact().PublicKey, MaxProbeTTL)
		if err != nil {
			t.Fatal(err)
		}
		slots = append(slots, res)
	}
	if _, err := providers[maxReservations].ReserveProbe(t.Context(), relay.Contact(), client.Contact().PublicKey, MaxProbeTTL); err == nil {
		t.Fatal("overflow")
	}
	waitReleased(t, relay, maxReservations)
	for _, res := range slots {
		_ = res.Close()
		_ = res.Close()
	}
	waitReleased(t, relay, 0)

	for _, reason := range []string{"expire", "cancel", "disconnect", "shutdown"} {
		ctx, cancel := context.WithCancel(t.Context())
		ttl := MaxProbeTTL
		if reason == "expire" {
			ttl = 200 * time.Millisecond
		}
		target := providers[0]
		res, err := target.ReserveProbe(ctx, relay.Contact(), client.Contact().PublicKey, ttl)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		if _, err := target.ReserveProbe(t.Context(), relay.Contact(), client.Contact().PublicKey, MaxProbeTTL); err == nil {
			cancel()
			t.Fatal("duplicate provider held two slots")
		}
		switch reason {
		case "cancel":
			cancel()
		case "disconnect":
			if err := target.Disconnect(relay.Contact().PublicKey); err != nil {
				cancel()
				t.Fatal(err)
			}
		case "shutdown":
			if err := relay.Close(); err != nil {
				cancel()
				t.Fatal(err)
			}
		}
		select {
		case <-res.Done():
		case <-time.After(2 * time.Second):
			cancel()
			t.Fatalf("leaked slot after %s", reason)
		}
		cancel()
		waitReleased(t, relay, 0)
		if len(target.calls) != 0 {
			t.Fatal("pressure token leaked")
		}
		if reason == "expire" && !errors.Is(client.ProbeVia(t.Context(), relay.Contact(), target.Contact().PublicKey, res.Ticket()), ErrDenied) {
			t.Fatal("expired ticket accepted")
		}
	}
}

func TestRelayDeniesInvalidProfiles(t *testing.T) {
	for _, size := range []int{0, provider.MaxProofBytes + 1, 1 << 16} {
		if _, err := readProof(bytes.NewReader(make([]byte, size))); err == nil {
			t.Fatalf("accepted %d bytes", size)
		}
	}
	if _, err := Start(t.Context(), nil, Config{ProbeRelay: true}); err == nil {
		t.Fatal("enabled relay on disabled transport")
	}
	for _, cfg := range []Config{
		{Enabled: true, Network: "mesh", OutboundOnly: true, Listen: []string{tcpAddr}},
		{Enabled: true, Network: "mesh", OutboundOnly: true, ProbeRelay: true},
	} {
		if _, err := Start(t.Context(), nil, cfg); !errors.Is(err, ErrConfig) {
			t.Fatal("outbound-only conflict", err)
		}
	}
	relay, client, providers := relayMesh(t, tcpAddr, 1)
	target := providers[0]
	if _, err := target.ReserveProbe(t.Context(), relay.Contact(), client.Contact().PublicKey, MaxProbeTTL+1); err == nil {
		t.Fatal("overlong TTL")
	}
	if _, err := target.ReserveProbe(t.Context(), relay.Contact(), relay.Contact().PublicKey, time.Second); err == nil {
		t.Fatal("relay as client")
	}
	if _, err := target.ReserveProbe(t.Context(), client.Contact(), relay.Contact().PublicKey, time.Second); err == nil {
		t.Fatal("relay active by default")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := target.ReserveProbe(ctx, relay.Contact(), client.Contact().PublicKey, time.Second); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if relay.ReservationCount() != 0 || len(target.calls) != 0 {
		t.Fatal("leaked resources")
	}
}

func TestDishonestRelayCannotReplayOrReflect(t *testing.T) {
	relay, client, providers := relayMesh(t, tcpAddr, 1)
	target := providers[0]
	ticket := Ticket{ID: [32]byte{1}, ExpiresMS: time.Now().Add(4 * time.Second).UnixMilli()}
	b := provider.ProbeBinding{Network: "relay", Client: [32]byte(client.Contact().PublicKey), Provider: [32]byte(target.Contact().PublicKey), Relay: [32]byte(relay.Contact().PublicKey), Ticket: ticket.ID, ExpiresMS: ticket.ExpiresMS}
	raw, nonce, err := client.identity.Challenge(b)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := target.identity.Answer(b, raw)
	if err != nil || provider.VerifyAnswer(b, nonce, reply) != nil {
		t.Fatal("valid signed proof failed")
	}
	bad := b
	bad.Network = "another"
	if _, err := target.identity.Answer(bad, raw); err == nil {
		t.Fatal("accepted cross-network challenge")
	}
	if _, err := relay.identity.Answer(b, raw); err == nil {
		t.Fatal("relay impersonated provider")
	}
	pid := relay.relayProtocol("forward")
	var attempts atomic.Int32
	relay.transport.Mux().RemoveHandler(pid)
	relay.transport.Mux().AddHandler(pid, func(_ protocol.ID, rw io.ReadWriteCloser) error {
		var id [32]byte
		if _, err := io.ReadFull(rw, id[:]); err != nil {
			return err
		}
		request, err := readProof(rw)
		if err != nil {
			return err
		}
		if attempts.Add(1) == 1 {
			return put(rw, reply)
		}
		return put(rw, request)
	})
	for range 2 {
		if err := client.ProbeVia(t.Context(), relay.Contact(), target.Contact().PublicKey, ticket); err == nil {
			t.Fatal("forged response accepted")
		}
	}
	if attempts.Load() != 2 || client.Stats().Sent != 0 {
		t.Fatal("negative exchange did not exercise relay")
	}
}
