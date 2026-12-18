package loopback

import (
	"crypto/ed25519"
	"crypto/sha256"
	"testing"

	"bunker.local/node/internal/records"
)

func TestListenerCommitment(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	tcp, quic := "/ip4/127.0.0.1/tcp/4100", "/ip4/127.0.0.1/udp/4100/quic-v1"
	wire, err := records.Canonical([]any{"research", []byte(pub), []string{tcp, quic}})
	if err != nil {
		t.Fatal(err)
	}
	addrs := []string{quic, tcp}
	digest, err := Commitment("research", pub, addrs)
	if err != nil || digest != sha256.Sum256(wire) || addrs[0] != quic {
		t.Fatal("commitment changed", err)
	}
	for _, a := range []string{tcp, quic} {
		if subset, err := Commitment("research", pub, []string{a}); err != nil || subset == digest {
			t.Fatal("listener set was not bound", err)
		}
	}
	zero := "/ip4/127.0.0.1/tcp/0"
	if _, err := Parse([]string{zero}, true); err != nil {
		t.Fatal("ephemeral listener", err)
	}
	for _, bad := range [][]string{nil, {zero}, {tcp, tcp}, {tcp, quic, tcp}, {tcp + "/p2p-circuit"}, {"/ip4/127.0.0.2/tcp/4200"}, {"/ip4/127.0.0.1/udp/4200"}, {"/dns4/localhost/tcp/4200"}, {"/ip4/127.0.0.1/tcp/04200"}} {
		if d, err := Commitment("research", pub, bad); err == nil || d != [32]byte{} {
			t.Fatal("accepted invalid listener")
		}
	}
	if _, err := Commitment("research", make([]byte, 32), addrs); err == nil {
		t.Fatal("invalid peer")
	}
	if _, err := Commitment("wrong/network", pub, addrs); err == nil {
		t.Fatal("invalid network")
	}
}

func TestReach(t *testing.T) {
	away := []string{"/ip4/192.168.2.10/tcp/4100", "/ip4/203.0.113.7/udp/4100/quic-v1"}
	if _, err := Network.Parse(away, false); err != nil {
		t.Fatal("named address of another computer", err)
	}
	if _, err := Network.Parse([]string{"/ip4/127.0.0.1/tcp/4100"}, false); err != nil {
		t.Fatal("this computer under the wider reach", err)
	}
	if _, err := Network.Parse([]string{"/ip4/192.168.2.10/tcp/0"}, true); err != nil {
		t.Fatal("ephemeral listener on a named address", err)
	}
	// The default keeps every one of them out.
	for _, a := range away {
		if _, err := Parse([]string{a}, false); err == nil {
			t.Fatal("local reach accepted", a)
		}
		if _, err := Local.Parse([]string{a}, true); err == nil {
			t.Fatal("local reach listened on", a)
		}
	}
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Commitment("research", pub, away); err == nil {
		t.Fatal("commitment accepted an address beyond this computer")
	}
	for _, bad := range []string{
		"/ip4/0.0.0.0/tcp/4100", "/ip4/0.0.0.0/udp/4100/quic-v1", "/ip4/255.255.255.255/tcp/4100",
		"/ip4/224.0.0.1/udp/4100/quic-v1", "/ip4/169.254.10.1/tcp/4100", "/ip4/127.0.0.2/tcp/4100",
		"/ip4/192.168.2.10/tcp/0", "/ip4/192.168.2.10/udp/4100", "/ip4/192.168.2.10/tcp/4100/p2p-circuit",
		"/ip4/192.168.2.10/tcp/4100/ws", "/ip6/::1/tcp/4100", "/ip6/2001:db8::1/udp/4100/quic-v1",
		"/dns4/example.com/tcp/4100", "/ip4/192.168.002.10/tcp/4100", "192.168.2.10:4100",
	} {
		if _, err := Network.Parse([]string{bad}, false); err == nil {
			t.Fatal("wider reach accepted", bad)
		}
	}
	for _, bad := range []string{"/ip4/0.0.0.0/tcp/0", "/ip4/0.0.0.0/udp/4100/quic-v1"} {
		if _, err := Network.Parse([]string{bad}, true); err == nil {
			t.Fatal("wider reach listened on a wildcard", bad)
		}
	}
	if _, err := Reach(7).Parse(away, false); err == nil {
		t.Fatal("unknown reach accepted an address beyond this computer")
	}
}
