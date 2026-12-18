//go:build darwin || linux

package wasmapp

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"os"
	"testing"
	"time"

	"bunker.local/node/internal/artifacts"
	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p/loopback"
	"bunker.local/node/internal/records"
)

func TestWasmDeploymentRecords(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	var providers [3]*peer.Identity
	for i := range providers {
		dir := t.TempDir()
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
		id, err := peer.LoadOrCreate(dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = id.Close() })
		providers[i] = id
	}

	// Synthetic, multi-chunk content. No worker is started by record checks.
	data := make([]byte, artifacts.ChunkSize+1)
	copy(data, componentHeader)
	now := time.Now()
	r := Release{
		Domain: "bunker/wasm-release", Version: 1, Network: "wasm", Owner: [32]byte(pub), Agent: [32]byte{1}, Generation: 1,
		Component: sha256.Sum256(data), Size: uint32(len(data)), Receipt: [32]byte{2},
		Chunks: [][32]byte{sha256.Sum256(data[:artifacts.ChunkSize]), sha256.Sum256(data[artifacts.ChunkSize:])},
		Routes: []string{"upper", "reverse"}, Probe: []byte{}, Expected: sha256.Sum256(nil),
		Endpoints: [3]string{"/ip4/127.0.0.1/tcp/1024", "/ip4/127.0.0.1/udp/54321/quic-v1", "/ip4/127.0.0.1/tcp/65535"},
		Issued:    now.Unix() - 10, Expires: now.Unix() + 600,
	}
	for i, id := range providers {
		r.Providers[i] = [32]byte(id.Public())
	}
	raw, err := r.Payload(now)
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256(raw)
	signed, err := records.Seal(key, raw)
	if err != nil {
		t.Fatal(err)
	}
	checked, err := VerifyRelease(signed, r.Owner, pin, now)
	if err != nil || checked.CheckContent(data) != nil {
		t.Fatal("release verification", err)
	}
	checked.Chunks[1][0] ^= 1
	if checked.CheckContent(data) == nil {
		t.Fatal("accepted altered chunk commitment")
	}
	if _, err := VerifyRelease(signed, r.Owner, r.Component, now); err == nil {
		t.Fatal("accepted component as release")
	}
	if _, err := VerifyRelease(signed, r.Providers[0], pin, now); err == nil {
		t.Fatal("accepted wrong signer")
	}

	var proofs [3][]byte
	for i, id := range providers {
		proofs[i], err = id.SignWasmReady(pin, r.Component, r.Size, now.Unix(), r.Expires)
		if err != nil {
			t.Fatal(err)
		}
	}
	packet, activation, err := r.Prepare(signed, proofs, now)
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := records.DecodeUnsigned[launchEvidence](packet)
	if err != nil || !bytes.Equal(evidence.Release, signed) {
		t.Fatal("invalid activation packet", err)
	}
	for i, proof := range proofs {
		if !bytes.Equal(evidence.Ready[i], proof) {
			t.Fatal("changed proof")
		}
	}
	body, err := r.Activation(now)
	if err != nil || sha256.Sum256(body) != activation {
		t.Fatal("invalid activation digest", err)
	}
	approval, err := records.Seal(key, body)
	if err != nil || r.VerifyActivation(approval, activation, now) != nil {
		t.Fatal("activation verification", err)
	}
	if r.VerifyActivation(signed, activation, now) == nil || r.VerifyActivation(approval, pin, now) == nil ||
		r.VerifyActivation(approval, activation, time.Unix(r.Expires, 0)) == nil {
		t.Fatal("replayed, expired or substituted activation")
	}

	t.Run("signed spares", func(t *testing.T) {
		if raw[0] != 0xb2 {
			t.Fatal("v1 must still have 18 fields")
		}
		spare := func(slot uint64, endpoint string) Spare {
			t.Helper()
			k, _, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			return Spare{Slot: slot, Key: [32]byte(k), Endpoint: endpoint}
		}
		a := spare(1, "/ip4/127.0.0.1/tcp/4104")
		b := spare(3, "/ip4/127.0.0.1/udp/4105/quic-v1")
		v2 := r
		v2.Version, v2.Spares = 2, []Spare{a, b}
		encoded, err := v2.Payload(now)
		if err != nil || encoded[0] != 0xb3 {
			t.Fatal("expected 19-field v2 placement", err)
		}
		sealed, err := records.Seal(key, encoded)
		if err != nil {
			t.Fatal(err)
		}
		verified, err := VerifyRelease(sealed, r.Owner, sha256.Sum256(encoded), now)
		if err != nil {
			t.Fatal(err)
		}
		if s, ok := verified.SpareFor(3); !ok || s != b {
			t.Fatal("signed spare changed")
		}
		if _, ok := verified.SpareFor(2); ok || verified.VerifyActivation(approval, activation, now) == nil {
			t.Fatal("accepted unassigned spare or v1 activation")
		}
		for _, change := range []func(*Release){
			func(x *Release) { x.Version = 1 },
			func(x *Release) { x.Version = 3 },
			func(x *Release) { x.Spares = nil },
			func(x *Release) { x.Spares[0].Slot = 0 },
			func(x *Release) { x.Spares[1].Slot = 4 },
			func(x *Release) { x.Spares[1].Slot = 1 },
			func(x *Release) { x.Spares = []Spare{b, a} },
			func(x *Release) { x.Spares[1].Key = a.Key },
			func(x *Release) { x.Spares[0].Key = x.Owner },
			func(x *Release) { x.Spares[1].Key = x.Providers[0] },
			func(x *Release) { x.Spares[1].Endpoint = a.Endpoint },
			func(x *Release) { x.Spares[1].Endpoint = x.Endpoints[0] },
			func(x *Release) { x.Spares[1].Endpoint = "/ip4/0.0.0.0/tcp/4105" },
		} {
			mutant := v2
			mutant.Spares = []Spare{a, b}
			change(&mutant)
			if _, err := mutant.Payload(now); err == nil {
				t.Fatal("accepted invalid spare assignment")
			}
		}
	})

	deny := func(p [3][]byte, at time.Time) {
		t.Helper()
		if packet, pin, err := r.Prepare(signed, p, at); err == nil || packet != nil || pin != [32]byte{} {
			t.Fatal("accepted bad proof")
		}
	}
	deny(proofs, now.Add(121*time.Second))
	bad := proofs
	bad[1] = bad[0]
	deny(bad, now)
	bad[1], err = providers[1].SignWasmReady(pin, r.Receipt, r.Size, now.Unix(), r.Expires)
	if err != nil {
		t.Fatal(err)
	}
	deny(bad, now)
	bad[1] = nil
	deny(bad, now)

	for _, change := range []func(*Release){
		func(x *Release) { x.Routes = []string{"reverse", "reverse"} },
		func(x *Release) { x.Providers[2] = x.Providers[1] },
		func(x *Release) { x.Endpoints[1] = "/ip4/127.0.0.1/tcp/01234" },
		func(x *Release) { x.Endpoints[0] = "/ip4/127.0.0.1/tcp/80" },
		func(x *Release) { x.Endpoints[0] = "/ip4/0.0.0.0/tcp/3344" },
		func(x *Release) { x.Endpoints[0] = "/ip4/127.0.0.2/tcp/3344" },
		func(x *Release) { x.Endpoints[0] = "/ip4/224.0.0.1/udp/3344/quic-v1" },
		func(x *Release) { x.Endpoints[0] = "/ip4/169.254.10.1/tcp/3344" },
		func(x *Release) { x.Endpoints[0] = "/ip4/255.255.255.255/tcp/3344" },
		func(x *Release) { x.Endpoints[0] = "/ip4/010.0.0.7/tcp/3344" },
		func(x *Release) { x.Endpoints[0] = "/ip4/10.0.7/tcp/3344" },
		func(x *Release) { x.Endpoints[0] = "/ip6/2001:db8::7/tcp/3344" },
		func(x *Release) { x.Endpoints[0] = "/dns4/example.com/tcp/3344" },
		func(x *Release) { x.Endpoints[0] = "/ip4/203.0.113.7/tcp/3344/p2p-circuit" },
		func(x *Release) { x.Endpoints[0] = "/ip4/203.0.113.7/udp/3344" },
		func(x *Release) { x.Endpoints[0] = "/ip4/203.0.113.7/tcp/80" },
		func(x *Release) { x.Endpoints[1] = "/ip4/203.0.113.7/tcp/3344"; x.Endpoints[2] = x.Endpoints[1] },
		func(x *Release) { x.Probe = nil },
		func(x *Release) { x.Expires = x.Issued + MaxRunSeconds + 1 },
		func(x *Release) { x.Generation = 2 },
	} {
		copy := r
		change(&copy)
		if _, err := copy.Payload(now); err == nil {
			t.Fatal("invalid release scope")
		}
	}
	// Three providers on three computers, each at one named address.
	far := r
	far.Endpoints = [3]string{"/ip4/203.0.113.7/udp/4001/quic-v1", "/ip4/192.168.1.20/tcp/65535", "/ip4/10.0.0.7/udp/1024/quic-v1"}
	if _, err := far.Payload(now); err != nil {
		t.Fatal("refused providers on other computers", err)
	}
	// The release and the transport take the same addresses.
	for _, addr := range []string{"/ip4/127.0.0.1/tcp/1024", "/ip4/203.0.113.7/udp/4001/quic-v1", "/ip4/0.0.0.0/tcp/3344",
		"/ip4/127.0.0.2/tcp/3344", "/ip4/224.0.0.1/tcp/3344", "/ip4/169.254.10.1/tcp/3344", "/ip4/255.255.255.255/tcp/3344",
		"/ip4/240.0.0.1/tcp/3344", "/ip4/010.0.0.7/tcp/3344", "/dns4/example.com/tcp/3344", "/ip4/203.0.113.7/udp/3344"} {
		_, err := loopback.Network.Parse([]string{addr}, false)
		if validEndpoint(addr) != (err == nil) {
			t.Fatal("the release and the transport disagree about", addr)
		}
	}
}

// One owner signature covers a run of days. The release and its activation
// hold until the last second, the providers' proofs are leases of an hour,
// and nothing is accepted at the end or after it.
func TestSevenDayRun(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	data := append([]byte(componentHeader), 1)
	now := time.Now()
	r := Release{
		Domain: "bunker/wasm-release", Version: 1, Network: "wasm", Owner: [32]byte(pub), Agent: [32]byte{1}, Generation: 1,
		Component: sha256.Sum256(data), Size: uint32(len(data)), Receipt: [32]byte{2}, Chunks: [][32]byte{sha256.Sum256(data)},
		Routes: []string{"upper"}, Probe: []byte{}, Expected: sha256.Sum256(nil),
		Endpoints: [3]string{"/ip4/127.0.0.1/tcp/1024", "/ip4/127.0.0.1/tcp/1025", "/ip4/127.0.0.1/tcp/1026"},
		Issued:    now.Unix(), Expires: now.Unix() + 7*24*3600,
	}
	var providers [3]*peer.Identity
	for i := range providers {
		dir := t.TempDir()
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if providers[i], err = peer.LoadOrCreate(dir); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = providers[i].Close() })
		r.Providers[i] = [32]byte(providers[i].Public())
	}
	end := time.Unix(r.Expires, 0)
	raw, err := r.Payload(now)
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256(raw)
	signed, err := records.Seal(key, raw)
	if err != nil {
		t.Fatal(err)
	}
	longest := r
	longest.Expires = r.Issued + MaxRunSeconds
	if _, err := longest.Payload(now); err != nil {
		t.Fatal("the longest run:", err)
	}
	var proofs [3][]byte
	for i, id := range providers {
		if proofs[i], err = id.SignWasmReady(pin, r.Component, r.Size, now.Unix(), r.Expires); err != nil {
			t.Fatal(err)
		}
		if until, err := peer.WasmLease(proofs[i], r.Providers[i], pin, r.Component, r.Size, r.Issued, r.Expires, now); err != nil || until != now.Unix()+peer.WasmLeaseSeconds {
			t.Fatal("a provider's lease:", until-now.Unix(), err)
		}
	}
	_, activation, err := r.Prepare(signed, proofs, now)
	if err != nil {
		t.Fatal(err)
	}
	body, err := r.Activation(now)
	if err != nil {
		t.Fatal(err)
	}
	approval, err := records.Seal(key, body)
	if err != nil {
		t.Fatal(err)
	}
	for _, at := range []time.Time{now, now.Add(6 * 24 * time.Hour), end.Add(-time.Second)} {
		if _, err := VerifyRelease(signed, r.Owner, pin, at); err != nil {
			t.Fatal("the release", at.Sub(now), err)
		}
		if err := r.VerifyActivation(approval, activation, at); err != nil {
			t.Fatal("the activation", at.Sub(now), err)
		}
	}
	for _, at := range []time.Time{end, end.Add(time.Hour)} {
		if _, err := VerifyRelease(signed, r.Owner, pin, at); err == nil {
			t.Fatal("the release held at", at.Sub(now))
		}
		if r.VerifyActivation(approval, activation, at) == nil {
			t.Fatal("the activation held at", at.Sub(now))
		}
	}
}
