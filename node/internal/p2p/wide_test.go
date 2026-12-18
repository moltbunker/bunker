//go:build darwin || linux

package p2p

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"

	provider "bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p/loopback"
	"github.com/libp2p/go-libp2p/p2p/net/swarm"
	ma "github.com/multiformats/go-multiaddr"
)

type echoService struct {
	id    *provider.Identity
	asked atomic.Int64
}

func (s *echoService) MatchesWasm(network string, id *provider.Identity) bool {
	return network == "wasm" && id == s.id
}
func (s *echoService) WasmReady(context.Context, []byte, [32]byte) ([]byte, error) {
	return []byte("ready"), nil
}
func (s *echoService) WasmQuery(_ context.Context, _ []byte, q WasmRequest) ([]byte, error) {
	s.asked.Add(1)
	return append([]byte("answer to "), q.Input...), nil
}

func (s *echoService) MatchesSource(network string, id *provider.Identity) bool {
	return s.MatchesWasm(network, id)
}
func (s *echoService) AllowsRecipient(_ []byte, dialed string) bool { return dialed == "" }
func (s *echoService) Chunk(_ context.Context, _ []byte, release [32]byte, index uint32) ([]byte, error) {
	return []byte{release[0], byte(index)}, nil
}

func wasmHost(t *testing.T, id *provider.Identity, cfg Config) *Host {
	t.Helper()
	cfg.Enabled, cfg.Network = true, "wasm"
	h, err := Start(t.Context(), id, cfg)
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

func question(text string) WasmRequest {
	return WasmRequest{Release: [32]byte{1}, Activation: [32]byte{2}, Route: "ask", Approval: []byte{3}, Input: []byte(text)}
}

// A public WASM request reaches a clone through a meeting point, and the
// two then move to a connection of their own.
func TestWasmThroughAMeetingPoint(t *testing.T) {
	for name, forced := range map[string]byte{"and then directly": 0, "with no direct way": 'x'} {
		t.Run(name, func(t *testing.T) {
			quickly(t)
			p, a, b := identity(t), identity(t), identity(t)
			point := wasmHost(t, p, Config{Meet: true, Listen: []string{quicAddr}})
			points := []Contact{point.Contact()}
			service := &echoService{id: a}
			clone := wasmHost(t, a, Config{Listen: []string{quicAddr}, Invited: invited(b), Points: points, Wasm: service, Artifacts: service})
			reader := wasmHost(t, b, Config{OutboundOnly: true, Invited: invited(a), Points: points})
			clone.forced, reader.forced = forced, forced
			seated(t, clone, 1)
			soon(t, "the clone never learned where the point sees it", func() bool { return clone.Seen() != "" })
			// The reader met the clone through the point and has no direct
			// connection yet.
			if kind, err := reader.ProbeThrough(t.Context(), a.Public()); err != nil || kind != "relay" {
				t.Fatal("call through the point", kind, err)
			}
			// The signed listener is what both ends bind, not the path.
			signed := clone.Contact()
			got, err := reader.QueryWasm(t.Context(), signed, question("one"))
			if err != nil || !bytes.Equal(got, []byte("answer to one")) {
				t.Fatalf("query through the point: %q %v", got, err)
			}
			if ready, err := reader.FetchWasmReady(t.Context(), signed, [32]byte{1}); err != nil || string(ready) != "ready" {
				t.Fatalf("readiness: %q %v", ready, err)
			}
			// The clone's program takes the same path, piece by piece.
			if piece, err := reader.FetchChunk(t.Context(), signed, [32]byte{7}, 5); err != nil || !bytes.Equal(piece, []byte{7, 5}) {
				t.Fatalf("a piece through the point: %v %v", piece, err)
			}
			id := clone.transport.ID()
			if forced != 0 {
				// The two stay on the point, and the service keeps working.
				reader.upgrades.close()
				if reader.direct(id) != nil || reader.carried(id) == nil {
					t.Fatal("left the point without a direct way")
				}
			} else {
				soon(t, "the two did not move to a direct connection", func() bool {
					return reader.direct(id) != nil && reader.carried(id) == nil
				})
			}
			if got, err := reader.QueryWasm(t.Context(), signed, question("two")); err != nil || !bytes.Equal(got, []byte("answer to two")) {
				t.Fatalf("query afterwards: %q %v", got, err)
			}
			if service.asked.Load() != 2 {
				t.Fatal("the clone was asked", service.asked.Load(), "times")
			}
			// A listener other than the signed one is refused by the clone,
			// whatever carries the request.
			moved := Contact{PublicKey: signed.PublicKey, Addrs: []string{"/ip4/127.0.0.1/udp/4001/quic-v1"}}
			if _, err := reader.QueryWasm(t.Context(), moved, question("three")); !errors.Is(err, ErrDenied) || service.asked.Load() != 2 {
				t.Fatal("answered for a listener it does not have", err)
			}
			// A key the clone did not invite gets no answer through the point.
			c := identity(t)
			stranger := wasmHost(t, c, Config{OutboundOnly: true, Invited: invited(a), Points: points})
			if _, err := stranger.QueryWasm(t.Context(), Contact{PublicKey: signed.PublicKey, Addrs: []string{"/ip4/127.0.0.1/udp/9/quic-v1"}}, question("four")); err == nil || service.asked.Load() != 2 {
				t.Fatal("answered a key nobody invited", err)
			}
		})
	}
}

// The address a clone behind a home router names often answers nothing at
// all. A dial gives up after a second and a half, which leaves a member
// that fetches the program time to ask a meeting point within its three
// seconds.
func TestWasmWhenTheNamedAddressIsSilent(t *testing.T) {
	quickly(t)
	p, a, b := identity(t), identity(t), identity(t)
	point := wasmHost(t, p, Config{Meet: true, Listen: []string{tcpAddr}})
	points := []Contact{point.Contact()}
	service := &echoService{id: a}
	clone := wasmHost(t, a, Config{Listen: []string{quicAddr}, Invited: invited(b), Points: points, Wasm: service, Artifacts: service})
	seated(t, clone, 1)
	signed := clone.Contact()
	named, err := ma.NewMultiaddr(signed.Addrs[0])
	if err != nil {
		t.Fatal(err)
	}
	clone.transport.Network().(*swarm.Swarm).ListenClose(named)
	port, err := named.ValueForProtocol(ma.P_UDP)
	if err != nil {
		t.Fatal(err)
	}
	if silent, err := net.ListenPacket("udp", "127.0.0.1:"+port); err == nil {
		defer silent.Close()
	}
	member := wasmHost(t, b, Config{OutboundOnly: true, Invited: invited(a), Points: points})
	if piece, err := member.FetchChunk(t.Context(), signed, [32]byte{7}, 5); err != nil || !bytes.Equal(piece, []byte{7, 5}) {
		t.Fatalf("a piece: %v %v", piece, err)
	}
	if member.carried(clone.transport.ID()) == nil {
		t.Fatal("the piece did not come through the point")
	}
}

// A clone on another computer is asked at its named address.
func TestWasmOnTheNetwork(t *testing.T) {
	own := outward(t)
	a, b := identity(t), identity(t)
	service := &echoService{id: a}
	clone := wasmHost(t, a, Config{Reach: loopback.Network, Listen: []string{"/ip4/" + own + "/udp/0/quic-v1"}, Invited: invited(b), Wasm: service})
	reader := wasmHost(t, b, Config{Reach: loopback.Network, OutboundOnly: true, Invited: invited(a)})
	if got, err := reader.QueryWasm(t.Context(), clone.Contact(), question("far")); err != nil || !bytes.Equal(got, []byte("answer to far")) {
		t.Fatalf("query: %q %v", got, err)
	}
	// A reader that stays on this computer does not take the address.
	near := wasmHost(t, identity(t), Config{OutboundOnly: true, Invited: invited(a)})
	if _, err := near.QueryWasm(t.Context(), clone.Contact(), question("far")); !errors.Is(err, ErrDenied) {
		t.Fatal("a local reader took a network address", err)
	}
}

func TestWasmWideSettings(t *testing.T) {
	a := identity(t)
	service := &echoService{id: a}
	point := Contact{PublicKey: identity(t).Public(), Addrs: []string{"/ip4/127.0.0.1/udp/4001/quic-v1"}}
	for name, cfg := range map[string]Config{
		"a meeting point that runs clones": {Enabled: true, Network: "wasm", Meet: true, Listen: []string{quicAddr}, Wasm: service},
		"a clone with no listener":         {Enabled: true, Network: "wasm", OutboundOnly: true, Points: []Contact{point}, Wasm: service},
		"a clone on another network":       {Enabled: true, Network: "research", Listen: []string{quicAddr}, Points: []Contact{point}, Wasm: service},
		// A clone hands out its own program and no other source's.
		"a clone beside another source": {Enabled: true, Network: "wasm", Listen: []string{quicAddr}, Points: []Contact{point}, Wasm: service,
			Artifacts: boundSource{id: a}},
		"a clone beside another clone's program": {Enabled: true, Network: "wasm", Listen: []string{quicAddr}, Points: []Contact{point}, Wasm: service,
			Artifacts: &echoService{id: a}},
	} {
		if _, err := Start(t.Context(), a, cfg); !errors.Is(err, ErrConfig) {
			t.Fatal("started", name, err)
		}
	}
}
