//go:build integration

package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/profile"
)

const loopQUIC = "/ip4/127.0.0.1/udp/0/quic-v1"
const loopTCP = "/ip4/127.0.0.1/tcp/0"

func provision(t *testing.T, dir string) string {
	t.Helper()
	p, err := profile.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	id, err := peer.LoadOrCreate(p.Dir())
	if err != nil {
		t.Fatal(err)
	}
	defer id.Close()
	return hex.EncodeToString(id.Public())
}

type peerEvent struct {
	Msg       string
	PublicKey string `json:"public_key"`
	Addresses []string
	Transport string
}

func startPeer(t *testing.T, dir, pin string, listen, probe []string) (*child, peerEvent, string) {
	t.Helper()
	args := []string{"--profile", dir, "--network", "test-1", "--invite", pin, "--show-contact"}
	for _, addr := range listen {
		args = append(args, "--listen", addr)
	}
	for _, addr := range probe {
		args = append(args, "--probe-at", addr)
	}
	c := &child{cmd: childCommand(t, filepath.Dir(dir), 45*time.Second, args...)}
	out, err := c.cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	c.cmd.Stderr = &c.stderr
	if err := c.cmd.Start(); err != nil {
		t.Fatal("could not start peer")
	}
	t.Cleanup(func() {
		if c.cmd.ProcessState == nil {
			_ = c.cmd.Process.Kill()
			_ = c.cmd.Wait()
		}
	})
	read := bufio.NewReaderSize(out, 2048)
	var contact peerEvent
	var transport string
	for range 3 {
		line, err := read.ReadSlice('\n')
		var event peerEvent
		if err != nil || bytes.Contains(line, []byte(dir)) || json.Unmarshal(line, &event) != nil {
			t.Fatal("missing or unredacted peer event")
		}
		switch event.Msg {
		case "peer_verified":
			transport = event.Transport
		case "contact":
			contact = event
		case "ready":
			if len(contact.Addresses) != len(listen) || len(contact.PublicKey) != ed25519.PublicKeySize*2 {
				t.Fatal("incomplete peer contact")
			}
			return c, contact, transport
		default:
			t.Fatal("unexpected startup event")
		}
	}
	t.Fatal("missing ready")
	return nil, peerEvent{}, ""
}

// Two separate daemons hold independent profiles and peer keys. Exercise the
// actual command line, wire negotiation and SIGTERM shutdown over loopback.
func TestDaemonTransport(t *testing.T) {
	parent := testDirectory(t)
	a, b := filepath.Join(parent, "node-a"), filepath.Join(parent, "node-b")
	aPin, bPin := provision(t, a), provision(t, b)
	if aPin == bPin {
		t.Fatal("shared peer key")
	}
	for _, test := range []struct {
		listen []string
		want   string
	}{{[]string{loopQUIC, loopTCP}, "quic-v1"}, {[]string{loopTCP}, "tcp"}} {
		server, contact, _ := startPeer(t, a, bPin, test.listen, nil)
		if contact.PublicKey != aPin {
			t.Fatal("listener changed identity")
		}
		client, remote, transport := startPeer(t, b, aPin, []string{loopQUIC, loopTCP}, contact.Addresses)
		if transport != test.want || remote.PublicKey != bPin {
			t.Errorf("transport %q, want %q", transport, test.want)
		}
		client.stop(t, syscall.SIGTERM)
		server.stop(t, syscall.SIGTERM)
	}
}
