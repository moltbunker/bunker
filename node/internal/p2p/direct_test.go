//go:build darwin || linux

package p2p

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
	"time"

	provider "bunker.local/node/internal/identity/peer"
)

// met starts a point and two hosts that invited each other and hold a place.
func met(t *testing.T, forced byte) (first, second *Host, a, b *provider.Identity) {
	t.Helper()
	quickly(t)
	p := identity(t)
	a, b = identity(t), identity(t)
	point := meeting(t, p, Config{Meet: true, Listen: []string{quicAddr, tcpAddr}})
	points := []Contact{point.Contact()}
	first = meeting(t, a, Config{Listen: []string{quicAddr, tcpAddr}, Invited: invited(b), Points: points})
	second = meeting(t, b, Config{Listen: []string{quicAddr}, Invited: invited(a), Points: points})
	first.forced, second.forced = forced, forced
	seated(t, first, 1)
	seated(t, second, 1)
	// Each knows where the point sees it before it can say so to a peer.
	deadline := time.Now().Add(5 * time.Second)
	for first.offer().seen == "" || second.offer().seen == "" {
		if time.Now().After(deadline) {
			t.Fatal("a host never learned where the point sees it")
		}
		time.Sleep(10 * time.Millisecond)
	}
	return first, second, a, b
}

func carriedTo(h *Host, other *Host) int {
	n := 0
	for _, c := range h.transport.Network().ConnsToPeer(other.transport.ID()) {
		if through, _ := h.gate.route(c.RemoteMultiaddr()); through {
			n++
		}
	}
	return n
}

func TestDirectAfterMeeting(t *testing.T) {
	for name, forced := range map[string]byte{
		"what the offers say":     0,
		"the called peer dials":   wayCaller,
		"both open their routers": wayPunch,
		"the caller dials":        wayCalled,
	} {
		t.Run(name, func(t *testing.T) {
			first, second, a, _ := met(t, forced)
			// With no router in the way the point sees a host where it listens.
			if o := first.offer(); !o.open || o.seen != first.Contact().Addrs[1] {
				t.Fatalf("the point saw the host at %q, it listens on %v", o.seen, first.Contact().Addrs)
			}
			if kind, err := second.ProbeThrough(t.Context(), a.Public()); err != nil || kind != "relay" {
				t.Fatal("first call", kind, err)
			}
			kind, err := second.Direct(t.Context(), a.Public())
			if err != nil || kind != "quic-v1" {
				t.Fatalf("direct connection: %q %v", kind, err)
			}
			deadline := time.Now().Add(3 * time.Second)
			for second.direct(first.transport.ID()) == nil || first.direct(second.transport.ID()) == nil ||
				carriedTo(second, first) != 0 || carriedTo(first, second) != 0 {
				if time.Now().After(deadline) {
					t.Fatal("no direct connection on both sides, or the carried one was kept")
				}
				time.Sleep(10 * time.Millisecond)
			}
			// Later calls use it, in both directions, and ask no point.
			if kind, err := second.ProbeThrough(t.Context(), a.Public()); err != nil || kind != "quic-v1" {
				t.Fatal("call after the direct connection", kind, err)
			}
			if kind, err := second.Direct(t.Context(), a.Public()); err != nil || kind != "quic-v1" {
				t.Fatal("asked again", kind, err)
			}
		})
	}
}

func TestNoDirectWay(t *testing.T) {
	first, second, a, b := met(t, 'x')
	if _, err := second.Direct(t.Context(), a.Public()); !errors.Is(err, ErrProbe) {
		t.Fatal("found a direct way where there is none", err)
	}
	if second.direct(first.transport.ID()) != nil {
		t.Fatal("a direct connection exists")
	}
	// The two stay on the point.
	if kind, err := second.ProbeThrough(t.Context(), a.Public()); err != nil || kind != "relay" {
		t.Fatal("call through the point afterwards", kind, err)
	}
	stranger := identity(t)
	if _, err := second.Direct(t.Context(), stranger.Public()); !errors.Is(err, ErrDenied) {
		t.Fatal("looked for a way to a key that was not invited", err)
	}
	alone := meeting(t, stranger, Config{OutboundOnly: true, Invited: invited(a, b)})
	if _, err := alone.Direct(t.Context(), a.Public()); !errors.Is(err, ErrDenied) {
		t.Fatal("looked for a way without a meeting point", err)
	}
}

func TestWay(t *testing.T) {
	const here, there, same = "/ip4/203.0.113.1/udp/4001/quic-v1", "/ip4/198.51.100.7/udp/9/quic-v1", "/ip4/203.0.113.1/udp/4002/quic-v1"
	home := []string{"/ip4/192.168.1.20/udp/4001/quic-v1"}
	for name, c := range map[string]struct {
		caller, called offer
		want           byte
	}{
		"called is open":            {offer{seen: here, listen: home}, offer{seen: there, listen: []string{there}, open: true}, wayCalled},
		"caller is open":            {offer{seen: here, listen: []string{here}, open: true}, offer{seen: there, listen: home}, wayCaller},
		"both open":                 {offer{seen: here, listen: []string{here}, open: true}, offer{seen: there, listen: []string{there}, open: true}, wayCalled},
		"two routers":               {offer{seen: here, listen: home}, offer{seen: there, listen: home}, wayPunch},
		"one router":                {offer{seen: here, listen: home}, offer{seen: same, listen: home}, wayCalled},
		"caller's router changes":   {offer{listen: home}, offer{seen: there, listen: home}, 0},
		"called has no UDP":         {offer{seen: here, listen: home}, offer{listen: home}, 0},
		"caller only dials, open":   {offer{}, offer{seen: there, listen: []string{there}, open: true}, wayCalled},
		"caller only dials, router": {offer{}, offer{seen: there, listen: home}, 0},
		"open with nothing to dial": {offer{seen: here, listen: home}, offer{seen: there, open: true}, wayPunch},
	} {
		if got := way(c.caller, c.called); got != c.want {
			t.Fatalf("%s: %q", name, got)
		}
	}
}

func TestOfferFromAPeer(t *testing.T) {
	a, b := identity(t), identity(t)
	h := start(t, a, "research", b, quicAddr)
	wire := func(body string) *bytes.Reader {
		return bytes.NewReader(append(binary.BigEndian.AppendUint16(nil, uint16(len(body))), body...))
	}
	const quic, tcp = "/ip4/127.0.0.1/udp/4001/quic-v1", "/ip4/127.0.0.1/tcp/4001"
	want := offer{open: true, seen: quic, listen: []string{quic, tcp}}
	got, err := h.readOffer(bytes.NewReader(want.encode()))
	if err != nil || got.open != want.open || got.seen != want.seen || len(got.listen) != 2 || got.listen[1] != tcp {
		t.Fatal("round trip", got, err)
	}
	if got, err := h.readOffer(bytes.NewReader(offer{}.encode())); err != nil || got.open || got.seen != "" || len(got.listen) != 0 {
		t.Fatal("a host with nothing to say", got, err)
	}
	for name, body := range map[string]string{
		"nothing":                 "",
		"no flag":                 "\n" + quic,
		"another flag":            "y\n" + quic,
		"seen over TCP":           "-\n" + tcp,
		"seen beyond the reach":   "-\n/ip4/203.0.113.9/udp/4001/quic-v1",
		"seen through a point":    "-\n" + quic + "/p2p-circuit",
		"a name":                  "-\n\n/dns4/example.com/udp/4001/quic-v1",
		"listening everywhere":    "-\n\n/ip4/0.0.0.0/udp/4001/quic-v1",
		"three listeners":         "-\n\n" + quic + "\n" + tcp + "\n/ip4/127.0.0.1/tcp/4002",
		"two listeners, one kind": "-\n\n" + quic + "\n/ip4/127.0.0.1/udp/4002/quic-v1",
		"an empty listener":       "-\n\n",
		"too long":                "-\n" + string(make([]byte, maxOffer)),
	} {
		if _, err := h.readOffer(wire(body)); !errors.Is(err, ErrProbe) {
			t.Fatal("took an offer with", name, err)
		}
	}
	if _, err := h.readOffer(bytes.NewReader([]byte{0, 40, '-'})); !errors.Is(err, ErrProbe) {
		t.Fatal("took a cut offer", err)
	}
}
