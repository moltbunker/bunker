//go:build (darwin && arm64 && cgo) || linux

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"sync/atomic"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/wasmapp"
)

// leaseClone is a provider that answers every question, and signs the
// lease its test tells it to.
type leaseClone struct {
	id      *peer.Identity
	r       *wasmapp.Release
	refuse  atomic.Bool
	wishes  atomic.Int64 // the run end it signs for, when not the real one
	claimed atomic.Int64
}

func (c *leaseClone) MatchesWasm(network string, id *peer.Identity) bool {
	return network == "wasm" && id == c.id
}

func (c *leaseClone) WasmReady(_ context.Context, _ []byte, release [32]byte) ([]byte, error) {
	c.claimed.Add(1)
	if c.refuse.Load() {
		return nil, p2p.ErrDenied
	}
	end := c.r.Expires
	if wish := c.wishes.Load(); wish != 0 {
		end = wish
	}
	return c.id.SignWasmReady(release, c.r.Component, c.r.Size, time.Now().Unix(), end)
}

func (c *leaseClone) WasmQuery(context.Context, []byte, p2p.WasmRequest) ([]byte, error) {
	return []byte("answer"), nil
}

// A clone counts as up only while it holds a lease it signed itself. The
// node takes one before the clone serves, renews it in its second half,
// keeps a clone on a lease it still holds, and fails one that let its
// lease end or that signs past the end of the run, whatever it answers.
func TestCloneLease(t *testing.T) {
	identity := func() *peer.Identity {
		id, err := peer.LoadOrCreate(testDirectory(t))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = id.Close() })
		return id
	}
	a, b := identity(), identity()
	now := time.Now().Unix()
	const hour = peer.WasmLeaseSeconds
	r := wasmapp.Release{Component: [32]byte{1}, Size: 9, Issued: now - 10, Expires: now + 7*24*hour,
		Routes: []string{"ask"}, Probe: []byte{}, Expected: sha256.Sum256([]byte("answer"))}
	clone := &leaseClone{id: a, r: &r}
	start := func(id *peer.Identity, cfg p2p.Config) *p2p.Host {
		cfg.Enabled, cfg.Network = true, "wasm"
		h, err := p2p.Start(t.Context(), id, cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = h.Close() })
		return h
	}
	server := start(a, p2p.Config{Listen: []string{"/ip4/127.0.0.1/tcp/0"}, Invited: []ed25519.PublicKey{b.Public()}, Wasm: clone})
	s := &fleetSupervisor{fleetSpec: &fleetSpec{pin: [32]byte{2}, activation: [32]byte{3}}, observer: start(b, p2p.Config{OutboundOnly: true, Invited: []ed25519.PublicKey{a.Public()}})}
	member := wasmapp.Spare{Slot: 1, Key: [32]byte(a.Public()), Endpoint: server.Contact().Addrs[0]}
	proof := []byte{4}
	near := func(got, want int64) bool { return got >= want-2 && got <= want+5 }

	for _, c := range []struct {
		what               string
		activated, refuses bool
		runEnd, wish       int64 // seconds from now, 0 for the seven days and the true end
		held               int64 // seconds from now, 0 for none
		ok                 bool
		lease              int64 // seconds from now, 0 for none
		asked              int64
	}{
		{"before activation the lease is the proof", false, false, 0, 0, 0, true, hour, 1},
		{"before activation a clone that gives none is not ready", false, true, 0, 0, 0, false, 0, 1},
		{"a clone serves only on a lease", true, false, 0, 0, 0, true, hour, 1},
		{"a clone that never gives one does not serve", true, true, 0, 0, 0, false, 0, 1},
		{"a lease in its first half is left alone", true, false, 0, 0, hour - 600, true, hour - 600, 0},
		{"a lease in its second half is renewed", true, false, 0, 0, 600, true, hour, 1},
		{"a renewal that fails keeps the lease that is held", true, true, 0, 0, 600, true, 600, 1},
		{"a lease that ended fails the clone, though it answers", true, true, 0, 0, -1, false, 0, 1},
		{"a lease that ended is taken again", true, false, 0, 0, -1, true, hour, 1},
		{"in the last hour the lease ends with the run", true, false, 600, 0, 0, true, 600, 1},
		{"the last lease is not renewed", true, false, 600, 0, 600, true, 600, 0},
		{"a lease signed past the end of the run is refused", true, false, 1800, 7200, 0, false, 0, 1},
		{"after the end nothing holds, though the clone goes on", true, false, -1, 7200, 0, false, 0, 1},
	} {
		r.Expires = now + 7*24*hour
		if c.runEnd != 0 {
			r.Expires = now + c.runEnd
		}
		s.r = r
		clone.refuse.Store(c.refuses)
		clone.wishes.Store(0)
		if c.wish != 0 {
			clone.wishes.Store(now + c.wish)
		}
		clone.claimed.Store(0)
		lease := int64(0)
		if c.held != 0 {
			lease = now + c.held
		}
		approval := proof
		if !c.activated {
			approval = nil
		}
		ok := s.check(t.Context(), member, approval, &lease)
		if ok != c.ok || c.lease == 0 && lease != 0 || c.lease != 0 && !near(lease, now+c.lease) || clone.claimed.Load() != c.asked {
			t.Fatalf("%s: up %v, lease %d s from now, asked %d times", c.what, ok, lease-now, clone.claimed.Load())
		}
	}
}
