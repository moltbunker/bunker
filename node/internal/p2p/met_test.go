//go:build darwin || linux

package p2p

import (
	"errors"
	"sync"
	"testing"
	"time"
)

type memory struct {
	mu  sync.Mutex
	met []Contact
}

func (m *memory) keep(met []Contact) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.met = met
}

func (m *memory) kept() []Contact {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.met
}

func soon(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal(what)
		}
	}
}

func directConns(h, other *Host) int {
	n := 0
	for _, c := range h.transport.Network().ConnsToPeer(other.transport.ID()) {
		if through, ok := h.gate.route(c.RemoteMultiaddr()); ok && !through {
			n++
		}
	}
	return n
}

func ticking(t *testing.T) {
	t.Helper()
	old := rejoinEvery
	rejoinEvery = 200 * time.Millisecond
	t.Cleanup(func() { rejoinEvery = old })
}

func TestGoBackWithoutMeetingPoints(t *testing.T) {
	quickly(t)
	ticking(t)
	p, a, b := identity(t), identity(t), identity(t)
	point, err := Start(t.Context(), p, Config{Enabled: true, Network: "research", Meet: true, Listen: []string{quicAddr}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = point.Close() })
	points := []Contact{point.Contact()}
	var one, two memory
	first, err := Start(t.Context(), a, Config{Enabled: true, Network: "research", Listen: []string{quicAddr, tcpAddr},
		Invited: invited(b), Points: points, Remember: one.keep})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = first.Close() })
	second := meeting(t, b, Config{Listen: []string{quicAddr}, Invited: invited(a), Points: points, Remember: two.keep})
	seated(t, first, 1)
	soon(t, "a host never learned where the point sees it", func() bool { return first.Seen() != "" && second.Seen() != "" })
	if len(first.Met()) != 0 || one.kept() != nil {
		t.Fatal("remembers a peer it never reached")
	}
	// A carried connection is nothing to go back to.
	if kind, err := second.ProbeThrough(t.Context(), a.Public()); err != nil || kind != "relay" || len(second.Met()) != 0 {
		t.Fatal("call through the point", kind, err, second.Met())
	}
	if _, err := second.Direct(t.Context(), a.Public()); err != nil {
		t.Fatal(err)
	}
	soon(t, "the two did not remember each other", func() bool { return len(one.kept()) == 1 && len(two.kept()) == 1 })
	if got := two.kept()[0]; !got.PublicKey.Equal(a.Public()) || got.Addrs[0] != first.Contact().Addrs[1] {
		t.Fatal("remembered the peer somewhere else", got)
	}
	if got := one.kept()[0]; !got.PublicKey.Equal(b.Public()) || got.Addrs[0] != second.Contact().Addrs[0] {
		t.Fatal("the dialed side remembered the peer somewhere else", got)
	}

	// From here on there is no meeting point.
	if err := point.Close(); err != nil {
		t.Fatal(err)
	}
	// The connection is lost and both hosts still run. Both go back at the
	// same tick, both get through, and one connection is left.
	_ = second.direct(first.transport.ID()).Close()
	soon(t, "the two did not find each other again", func() bool {
		return directConns(first, second) == 1 && directConns(second, first) == 1
	})
	time.Sleep(3 * rejoinEvery)
	if directConns(first, second) != 1 || directConns(second, first) != 1 {
		t.Fatal("connections after settling", directConns(first, second), directConns(second, first))
	}

	// The first host stops and starts again at another address, with what
	// it stored. It finds the second, which then knows the new address.
	stored := one.kept()
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	soon(t, "the second host kept a dead connection", func() bool { return directConns(second, first) == 0 })
	again := meeting(t, a, Config{Listen: []string{quicAddr}, Invited: invited(b), Remember: one.keep, Met: stored})
	soon(t, "the restarted host did not go back", func() bool {
		return again.direct(second.transport.ID()) != nil && second.direct(again.transport.ID()) != nil
	})
	soon(t, "the second host did not learn the new address", func() bool {
		return two.kept()[0].Addrs[0] == again.Contact().Addrs[0]
	})
	if c := again.direct(second.transport.ID()); c.Stat().Limited || c.ConnState().Transport != "quic-v1" {
		t.Fatal("went back over", c.ConnState().Transport)
	}
}

// The address is a hint. Whoever answers there must still be the peer.
func TestRememberedAddressIsNoProof(t *testing.T) {
	ticking(t)
	a, b, x := identity(t), identity(t), identity(t)
	// Another node took the address, and it would even let this host in.
	taker := meeting(t, x, Config{Listen: []string{quicAddr, tcpAddr}, Invited: invited(a)})
	var kept memory
	stale := []Contact{{PublicKey: b.Public(), Addrs: taker.Contact().Addrs[:1]}}
	h := meeting(t, a, Config{Listen: []string{quicAddr}, Invited: invited(b), Remember: kept.keep, Met: stale})
	time.Sleep(4 * rejoinEvery)
	if n := len(h.transport.Network().Conns()); n != 0 || kept.kept() != nil {
		t.Fatal("connected to whoever was at a remembered address", n, kept.kept())
	}
	if n := len(taker.transport.Network().Conns()); n != 0 {
		t.Fatal("the other node holds a connection", n)
	}
	// It keeps the hint and keeps trying: the peer may come back there.
	if got := h.Met(); len(got) != 1 || !got[0].PublicKey.Equal(b.Public()) {
		t.Fatal("dropped the hint", got)
	}

	// Hints that fit nothing are dropped at start, the rest are kept.
	c := identity(t)
	mixed := []Contact{
		{PublicKey: c.Public(), Addrs: []string{"/ip4/127.0.0.1/udp/4001/quic-v1"}},                            // not invited
		{PublicKey: b.Public(), Addrs: []string{"/ip4/203.0.113.9/udp/4001/quic-v1"}},                          // beyond this host's reach
		{PublicKey: x.Public(), Addrs: []string{"/ip4/127.0.0.1/udp/4001/quic-v1", "/ip4/127.0.0.1/tcp/4001"}}, // two addresses
		{PublicKey: x.Public()[:8], Addrs: []string{"/ip4/127.0.0.1/tcp/4001"}},                                // no key
	}
	other := meeting(t, identity(t), Config{OutboundOnly: true, Invited: invited(b, x), Remember: kept.keep, Met: mixed})
	if got := other.Met(); len(got) != 0 {
		t.Fatal("kept a hint that fits nothing", got)
	}
	for name, cfg := range map[string]Config{
		"hints and nowhere to store them":    {Enabled: true, Network: "research", Invited: invited(b), OutboundOnly: true, Met: stale},
		"a meeting point that remembers":     {Enabled: true, Network: "research", Meet: true, Listen: []string{quicAddr}, Remember: kept.keep},
		"remembering with the transport off": {Remember: kept.keep},
	} {
		if _, err := Start(t.Context(), a, cfg); !errors.Is(err, ErrConfig) {
			t.Fatal("started with", name, err)
		}
	}
}

func TestWhenToGoBack(t *testing.T) {
	lost := time.Date(2026, 12, 18, 9, 3, 20, 0, time.UTC)
	for _, c := range []struct {
		after time.Duration
		want  bool
	}{
		{0, true},
		{10 * time.Second, true},
		{rejoinSoon - 10*time.Second, true},
		{rejoinSoon, false},
		{3 * time.Minute, false},
		{100 * time.Second, true},  // 09:05:00, and still soon
		{400 * time.Second, true},  // 09:10:00
		{410 * time.Second, false}, // 09:10:10
		{24*time.Hour + 100*time.Second, true},
	} {
		if got := due(lost, lost.Add(c.after)); got != c.want {
			t.Fatalf("%v after the loss: %v", c.after, got)
		}
	}
	// Two hosts that lost each other at different moments try together.
	if !due(lost, lost.Add(400*time.Second)) || !due(lost.Add(-time.Hour), lost.Add(400*time.Second)) {
		t.Fatal("the two do not share a tick")
	}
}
