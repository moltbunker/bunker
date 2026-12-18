package storage

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKeptMet(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if met, err := KeptMet(dir); err != nil || met != nil {
		t.Fatal("a profile that met nobody", met, err)
	}
	peer := func() ed25519.PublicKey {
		public, _, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		return public
	}
	a, b := peer(), peer()
	want := []Met{{a, "/ip4/203.0.113.7/udp/4001/quic-v1"}, {b, "/ip4/192.168.1.20/tcp/4001"}}
	if err := KeepMet(dir, want); err != nil {
		t.Fatal(err)
	}
	got, err := KeptMet(dir)
	if err != nil || len(got) != 2 || !got[0].Public.Equal(a) || got[1].Address != want[1].Address {
		t.Fatal("round trip", got, err)
	}
	// The newer set replaces the older one whole.
	if err := KeepMet(dir, want[1:]); err != nil {
		t.Fatal(err)
	}
	if got, err := KeptMet(dir); err != nil || len(got) != 1 || !got[0].Public.Equal(b) {
		t.Fatal("replaced set", got, err)
	}

	many := make([]Met, maxMet+1)
	for i := range many {
		many[i] = Met{peer(), want[0].Address}
	}
	for name, bad := range map[string][]Met{
		"nobody":               nil,
		"too many":             many,
		"one peer twice":       {want[0], want[0]},
		"a short key":          {{a[:31], want[0].Address}},
		"an address in two":    {{a, "/ip4/203.0.113.7 /udp/4001"}},
		"an address on a line": {{a, "/ip4/203.0.113.7\n" + hex.EncodeToString(b) + " /ip4/1.2.3.4/tcp/1"}},
		"no address":           {{a, ""}},
		"a long address":       {{a, "/" + strings.Repeat("a", 128)}},
	} {
		if err := KeepMet(dir, bad); !errors.Is(err, ErrState) {
			t.Fatal("kept", name, err)
		}
	}
	if got, err := KeptMet(dir); err != nil || len(got) != 1 {
		t.Fatal("a refused set replaced the kept one", got, err)
	}

	// A file that was edited into something else is refused whole.
	path := filepath.Join(dir, metFile)
	pin := hex.EncodeToString(a)
	for name, body := range map[string]string{
		"no final newline":  pin + " /ip4/1.2.3.4/tcp/1",
		"an empty line":     pin + " /ip4/1.2.3.4/tcp/1\n\n",
		"a key in capitals": strings.ToUpper(pin) + " /ip4/1.2.3.4/tcp/1\n",
		"no address":        pin + "\n",
		"one peer twice":    pin + " /ip4/1.2.3.4/tcp/1\n" + pin + " /ip4/1.2.3.4/tcp/2\n",
		"a third word":      pin + " /ip4/1.2.3.4/tcp/1 extra\n",
	} {
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if got, err := KeptMet(dir); !errors.Is(err, ErrState) || got != nil {
			t.Fatal("read a file with", name, got, err)
		}
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := KeptMet(dir); !errors.Is(err, ErrUnsafe) {
		t.Fatal("read a file others may replace", err)
	}
}
