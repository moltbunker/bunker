//go:build darwin || linux

package p2p

import (
	"context"
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	provider "bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p/loopback"
	"github.com/libp2p/go-libp2p/core/network"
	ma "github.com/multiformats/go-multiaddr"
)

func meeting(t *testing.T, id *provider.Identity, cfg Config) *Host {
	t.Helper()
	cfg.Enabled, cfg.Network = true, "research"
	h, err := Start(t.Context(), id, cfg)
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

func invited(ids ...*provider.Identity) []ed25519.PublicKey {
	var out []ed25519.PublicKey
	for _, id := range ids {
		out = append(out, id.Public())
	}
	return out
}

// seated waits until the host can be called through a point.
func seated(t *testing.T, h *Host, places int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for h.Places() != places {
		if time.Now().After(deadline) {
			t.Fatalf("holds %d places, want %d", h.Places(), places)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func quickly(t *testing.T) {
	t.Helper()
	old := holdEvery
	holdEvery = 100 * time.Millisecond
	t.Cleanup(func() { holdEvery = old })
}

func TestCallThroughMeetingPoint(t *testing.T) {
	quickly(t)
	p, a, b, c, d := identity(t), identity(t), identity(t), identity(t), identity(t)
	point := meeting(t, p, Config{Meet: true, Listen: []string{quicAddr, tcpAddr}})
	points := []Contact{point.Contact()}
	// Neither side is told where the other is. The second only dials out.
	first := meeting(t, a, Config{Listen: []string{quicAddr}, Invited: invited(b, d), Points: points})
	second := meeting(t, b, Config{OutboundOnly: true, Invited: invited(a), Points: points})
	seated(t, first, 1)
	if second.Places() != 0 {
		t.Fatal("a host that takes no calls holds a place")
	}
	before := first.Stats().Received
	if kind, err := second.ProbeThrough(t.Context(), a.Public()); err != nil || kind != "relay" {
		t.Fatalf("call through the point: %q %v %#v %#v", kind, err, second.Stats(), first.Stats())
	}
	if first.Stats().Received != before+1 {
		t.Fatal("the called host did not answer the probe itself")
	}
	conns := second.transport.Network().ConnsToPeer(first.transport.ID())
	if len(conns) != 1 || !conns[0].Stat().Limited {
		t.Fatal("the carried connection is not marked as bounded by the point")
	}
	// A carried connection opens nothing unless the caller asks for one.
	if _, err := conns[0].NewStream(t.Context()); !errors.Is(err, network.ErrLimitedConn) {
		t.Fatal("a stream opened over a carried connection without asking", err)
	}
	// The point learns nothing it can use: it holds no peer's place in the
	// gate, and its own key opens no service on either host.
	if point.Invited(a.Public()) || first.Invited(p.Public()) {
		t.Fatal("a point became a peer")
	}
	if _, err := first.Probe(t.Context(), point.Contact()); !errors.Is(err, ErrDenied) {
		t.Fatal("probed a point as if it were an invited peer", err)
	}

	// An invited peer with no place anywhere is not found.
	if _, err := first.ProbeThrough(t.Context(), d.Public()); !errors.Is(err, ErrProbe) {
		t.Fatal("reached a peer that holds no place", err)
	}
	// A key the called host never invited gets no session through the point.
	stranger := meeting(t, c, Config{OutboundOnly: true, Invited: invited(a), Points: points})
	rejected := first.Stats().Rejected
	if _, err := stranger.ProbeThrough(t.Context(), a.Public()); !errors.Is(err, ErrProbe) {
		t.Fatal("an uninvited key was answered through the point", err)
	}
	if first.Stats().Rejected == rejected || len(first.transport.Network().ConnsToPeer(stranger.transport.ID())) != 0 {
		t.Fatal("the called host kept a connection from an uninvited key")
	}
	// A host with no points has no way through one, and names no peer.
	alone := meeting(t, d, Config{OutboundOnly: true, Invited: invited(a)})
	if _, err := alone.ProbeThrough(t.Context(), a.Public()); !errors.Is(err, ErrDenied) {
		t.Fatal("called through a point without listing one", err)
	}
	if _, err := second.ProbeThrough(t.Context(), c.Public()); !errors.Is(err, ErrDenied) {
		t.Fatal("called a key that was not invited", err)
	}
}

// The same call with every address a named one that other computers could
// dial, as two nodes and a point on a real network use.
func TestCallThroughMeetingPointOnTheNetwork(t *testing.T) {
	quickly(t)
	ip := outward(t)
	quic, tcp := "/ip4/"+ip+"/udp/0/quic-v1", "/ip4/"+ip+"/tcp/0"
	p, a, b := identity(t), identity(t), identity(t)
	point := meeting(t, p, Config{Reach: loopback.Network, Meet: true, Listen: []string{quic, tcp}})
	points := []Contact{point.Contact()}
	first := meeting(t, a, Config{Reach: loopback.Network, Listen: []string{quic}, Invited: invited(b), Points: points})
	second := meeting(t, b, Config{Reach: loopback.Network, Listen: []string{tcp}, Invited: invited(a), Points: points})
	seated(t, first, 1)
	seated(t, second, 1)
	for _, call := range []struct {
		from *Host
		to   *provider.Identity
	}{{second, a}, {first, b}} {
		if kind, err := call.from.ProbeThrough(t.Context(), call.to.Public()); err != nil || kind != "relay" {
			t.Fatalf("call through the point: %q %v", kind, err)
		}
	}
	// A point named on loopback is beyond what a host with this reach lists.
	if _, err := Start(t.Context(), identity(t), Config{Enabled: true, Network: "research", Reach: loopback.Local,
		Listen: []string{quicAddr}, Invited: invited(a), Points: points}); !errors.Is(err, ErrConfig) {
		t.Fatal("a host that stays on this computer listed a point elsewhere", err)
	}
}

// A meeting point takes anyone's connection and gives it the meeting
// protocol only. A listed point is called and never calls.
func TestMeetingPointOpensNothingElse(t *testing.T) {
	quickly(t)
	p, a, rogue := identity(t), identity(t), identity(t)
	point := meeting(t, p, Config{Meet: true, Listen: []string{quicAddr}})
	// This caller treats the point as an invited peer and probes it.
	caller := meeting(t, a, Config{OutboundOnly: true, Invited: invited(p)})
	rejected := point.Stats().Rejected
	if _, err := caller.Probe(t.Context(), point.Contact()); !errors.Is(err, ErrProbe) {
		t.Fatal("a meeting point answered a probe from a stranger", err)
	}
	if point.Stats().Rejected == rejected || point.Stats().Received != 0 {
		t.Fatal("the meeting point did not refuse the stranger's stream")
	}

	// A host lists this point. The point's operator runs an ordinary host
	// with the same key and calls in.
	b := identity(t)
	listed := meeting(t, rogue, Config{Listen: []string{quicAddr}, Invited: invited(b)})
	host := meeting(t, b, Config{Listen: []string{quicAddr}, Points: []Contact{listed.Contact()}})
	rejected = host.Stats().Rejected
	if _, err := listed.Probe(t.Context(), host.Contact()); !errors.Is(err, ErrProbe) {
		t.Fatal("a listed point called in and was answered", err)
	}
	if host.Stats().Rejected == rejected || host.Stats().Received != 0 {
		t.Fatal("the host did not refuse the call from its point")
	}
}

func TestMeetingPointComesBack(t *testing.T) {
	quickly(t)
	p, a, b := identity(t), identity(t), identity(t)
	point, err := Start(t.Context(), p, Config{Enabled: true, Network: "research", Meet: true, Listen: []string{quicAddr}})
	if err != nil {
		t.Fatal(err)
	}
	contact := point.Contact()
	first := meeting(t, a, Config{Listen: []string{quicAddr}, Invited: invited(b), Points: []Contact{contact}})
	second := meeting(t, b, Config{OutboundOnly: true, Invited: invited(a), Points: []Contact{contact}})
	seated(t, first, 1)
	if err := point.Close(); err != nil {
		t.Fatal(err)
	}
	seated(t, first, 0)
	if _, err := second.ProbeThrough(t.Context(), a.Public()); !errors.Is(err, ErrProbe) {
		t.Fatal("called through a point that is off", err)
	}
	// The same point, started again where it was.
	meeting(t, p, Config{Meet: true, Listen: contact.Addrs})
	seated(t, first, 1)
	if kind, err := second.ProbeThrough(t.Context(), a.Public()); err != nil || kind != "relay" {
		t.Fatal("call after the point came back", kind, err)
	}
}

// A point lends each carried connection a bounded number of bytes.
func TestMeetingPointLimit(t *testing.T) {
	quickly(t)
	old := *meetLimits.Limit
	meetLimits.Limit.Data = 1024 // less than one handshake
	t.Cleanup(func() { *meetLimits.Limit = old })
	p, a, b := identity(t), identity(t), identity(t)
	point := meeting(t, p, Config{Meet: true, Listen: []string{quicAddr}})
	first := meeting(t, a, Config{Listen: []string{quicAddr}, Invited: invited(b), Points: []Contact{point.Contact()}})
	second := meeting(t, b, Config{OutboundOnly: true, Invited: invited(a), Points: []Contact{point.Contact()}})
	seated(t, first, 1)
	if _, err := second.ProbeThrough(t.Context(), a.Public()); err == nil {
		t.Fatal("a carried connection went past the point's byte limit")
	}
}

func TestMeetingSettings(t *testing.T) {
	p, a, b := identity(t), identity(t), identity(t)
	point := Contact{PublicKey: p.Public(), Addrs: []string{"/ip4/127.0.0.1/udp/4001/quic-v1"}}
	base := Config{Enabled: true, Network: "research", Listen: []string{quicAddr}, Invited: invited(b)}
	nine := make([]Contact, 9)
	for i := range nine {
		nine[i] = Contact{PublicKey: identity(t).Public(), Addrs: point.Addrs}
	}
	for name, change := range map[string]func(*Config){
		"meeting point that only dials":   func(c *Config) { c.Meet, c.OutboundOnly, c.Listen = true, true, nil },
		"meeting point with its own list": func(c *Config) { c.Meet, c.Points = true, []Contact{point} },
		"meeting point with a service":    func(c *Config) { c.Meet, c.ProbeRelay = true, true },
		"points with a service": func(c *Config) {
			c.Points, c.Watch = []Contact{point}, func(ctx context.Context, _ ed25519.PublicKey, _ []byte) error { return nil }
		},
		"itself as a point":          func(c *Config) { c.Points = []Contact{{PublicKey: a.Public(), Addrs: point.Addrs}} },
		"an invited peer as a point": func(c *Config) { c.Points = []Contact{{PublicKey: b.Public(), Addrs: point.Addrs}} },
		"one point twice":            func(c *Config) { c.Points = []Contact{point, point} },
		"nine points":                func(c *Config) { c.Points = nine },
		"point without an address":   func(c *Config) { c.Points = []Contact{{PublicKey: p.Public()}} },
		"point beyond the host's reach": func(c *Config) {
			c.Points = []Contact{{PublicKey: p.Public(), Addrs: []string{"/ip4/203.0.113.9/udp/4001/quic-v1"}}}
		},
		"point reached through a point": func(c *Config) {
			c.Points = []Contact{{PublicKey: p.Public(), Addrs: []string{"/ip4/127.0.0.1/udp/4001/quic-v1/p2p-circuit"}}}
		},
		"disabled host with points": func(c *Config) { *c = Config{Points: []Contact{point}} },
	} {
		cfg := base
		change(&cfg)
		if h, err := Start(t.Context(), a, cfg); !errors.Is(err, ErrConfig) {
			if h != nil {
				_ = h.Close()
			}
			t.Fatal(name, err)
		}
	}

	// The gate reads a carried address strictly.
	listed, other := identity(t), identity(t)
	g, err := newGate(a.Public(), invited(b), 0, []Contact{{PublicKey: listed.Public(), Addrs: point.Addrs}})
	if err != nil {
		t.Fatal(err)
	}
	in, _ := peerID(listed.Public())
	out, _ := peerID(other.Public())
	peer, _ := peerID(b.Public())
	for addr, want := range map[string][2]bool{
		"/ip4/127.0.0.1/udp/4001/quic-v1":                                                          {false, true},
		"/ip4/127.0.0.1/udp/4001/quic-v1/p2p/" + in.String() + "/p2p-circuit":                      {true, true},
		"/ip4/127.0.0.1/udp/4001/quic-v1/p2p/" + out.String() + "/p2p-circuit":                     {true, false},
		"/ip4/203.0.113.9/udp/4001/quic-v1/p2p/" + in.String() + "/p2p-circuit":                    {true, false},
		"/p2p/" + in.String() + "/p2p-circuit":                                                     {true, false},
		"/p2p-circuit":                                                                             {true, false},
		"/ip4/127.0.0.1/udp/4001/quic-v1/p2p/" + in.String() + "/p2p-circuit/p2p/" + peer.String(): {true, false},
	} {
		through, ok := g.route(ma.StringCast(addr))
		if through != want[0] || ok != want[1] {
			t.Fatal(addr, through, ok)
		}
	}
	for name, got := range map[string]bool{
		"peer, direct":          g.admits(network.DirInbound, peer, false),
		"peer, carried":         g.admits(network.DirInbound, peer, true),
		"point, called":         g.admits(network.DirOutbound, in, false),
		"point calling in":      !g.admits(network.DirInbound, in, false),
		"point through a point": !g.admits(network.DirOutbound, in, true),
		"stranger":              !g.admits(network.DirInbound, out, false),
		"stranger, carried":     !g.admits(network.DirInbound, out, true),
	} {
		if !got {
			t.Fatal(name)
		}
	}
	g.meet = true
	if !g.admits(network.DirInbound, out, false) || g.admits(network.DirOutbound, out, false) || g.admits(network.DirInbound, out, true) {
		t.Fatal("a meeting point takes direct calls from anyone and makes none")
	}
}
