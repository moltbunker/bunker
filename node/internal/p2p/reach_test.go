//go:build darwin || linux

package p2p

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"os"
	"runtime"
	"testing"

	provider "bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p/loopback"
)

// outward returns an IPv4 address of this computer that other computers
// could dial. The test talks to itself over it, so nothing leaves the machine.
func outward(t *testing.T) string {
	t.Helper()
	// The macOS firewall holds connections to a new program's listener until
	// someone at the Mac allows them. Nobody can during a test run.
	if runtime.GOOS == "darwin" && os.Getenv("BUNKER_TEST_NETWORK_LISTEN") == "" {
		t.Skip("set BUNKER_TEST_NETWORK_LISTEN=1 on a Mac whose firewall lets this test listen")
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && n.IP.IsGlobalUnicast() {
			return n.IP.To4().String()
		}
	}
	t.Skip("this computer has no IPv4 address besides loopback")
	return ""
}

func reaching(t *testing.T, id *provider.Identity, reach loopback.Reach, other *provider.Identity, listen ...string) *Host {
	t.Helper()
	h, err := Start(t.Context(), id, Config{Enabled: true, Network: "research", Reach: reach, Listen: listen,
		Invited: []ed25519.PublicKey{other.Public()}})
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

func TestReachBeyondThisComputer(t *testing.T) {
	ip := outward(t)
	quic, tcp := "/ip4/"+ip+"/udp/0/quic-v1", "/ip4/"+ip+"/tcp/0"
	a, b := identity(t), identity(t)
	first := reaching(t, a, loopback.Network, b, quic, tcp)
	second := reaching(t, b, loopback.Network, a, quic)
	contact := first.Contact()
	if len(contact.Addrs) != 2 {
		t.Fatal("listeners", contact.Addrs)
	}
	for _, addr := range contact.Addrs {
		if route, err := second.Probe(t.Context(), Contact{PublicKey: contact.PublicKey, Addrs: []string{addr}}); err != nil {
			t.Fatal(addr, route, err)
		}
		if err := second.Disconnect(contact.PublicKey); err != nil {
			t.Fatal(err)
		}
	}
	// A listener is bound to the address it publishes and to no other.
	for _, addr := range contact.Addrs {
		if c, err := net.Dial("tcp4", "127.0.0.1:"+port(t, addr)); err == nil {
			c.Close()
			t.Fatal("the named listener also answered on loopback", addr)
		}
	}

	// The default reach refuses the same route without dialing.
	home := reaching(t, identity(t), loopback.Local, a, quicAddr)
	before := home.Stats().Rejected
	if _, err := home.Probe(t.Context(), contact); !errors.Is(err, ErrDenied) || home.Stats().Rejected != before+1 {
		t.Fatal("local reach dialed beyond this computer", err)
	}
	for _, listen := range []string{quic, tcp} {
		if _, err := Start(t.Context(), identity(t), Config{Enabled: true, Network: "research", Listen: []string{listen},
			Invited: []ed25519.PublicKey{a.Public()}}); !errors.Is(err, ErrConfig) {
			t.Fatal("local reach listened beyond this computer", err)
		}
	}

	// A computer that was not invited gets no session, whatever it pins.
	stranger := reaching(t, identity(t), loopback.Network, a, quic)
	rejected := first.Stats().Rejected
	if _, err := stranger.Probe(t.Context(), contact); err == nil {
		t.Fatal("a stranger was answered")
	}
	if first.Stats().Rejected == rejected || first.Stats().Received != 2 {
		t.Fatal("the stranger was not turned away at the gate", first.Stats())
	}
}

func port(t *testing.T, addr string) string {
	t.Helper()
	parsed, err := parseReach(loopback.Network, []string{addr}, false)
	if err != nil {
		t.Fatal(err)
	}
	return parsed[0][1].Value()
}

// Beyond this computer a host proves its identity and nothing else yet.
func TestReachCarriesNoService(t *testing.T) {
	a, b := identity(t), identity(t)
	base := Config{Enabled: true, Network: "research", Reach: loopback.Network, Listen: []string{quicAddr},
		Invited: []ed25519.PublicKey{b.Public()}}
	for name, change := range map[string]func(*Config){
		"relay":    func(c *Config) { c.ProbeRelay = true },
		"watch":    func(c *Config) { c.Watch = func(context.Context, ed25519.PublicKey, []byte) error { return nil } },
		"mailbox":  func(c *Config) { c.MailboxOnly = true },
		"disabled": func(c *Config) { c.Enabled = false; c.Listen = nil; c.Invited = nil },
		"unknown":  func(c *Config) { c.Reach = 7 },
	} {
		cfg := base
		change(&cfg)
		if h, err := Start(t.Context(), a, cfg); !errors.Is(err, ErrConfig) {
			if h != nil {
				h.Close()
			}
			t.Fatal(name, err)
		}
	}
	// Outbound-only and loopback listeners still work under the wider reach.
	cfg := base
	cfg.Listen, cfg.OutboundOnly = nil, true
	h, err := Start(t.Context(), a, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
}
