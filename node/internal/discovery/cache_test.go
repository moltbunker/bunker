//go:build darwin || linux

package discovery

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"sync"
	"testing"
	"time"

	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/records"
)

func synthetic(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	p, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return p, k
}

func sign(t *testing.T, k ed25519.PrivateKey, i Invitation) []byte {
	t.Helper()
	payload, err := i.Payload()
	if err != nil {
		t.Fatal(err)
	}
	return seal(t, k, payload)
}
func seal(t *testing.T, k ed25519.PrivateKey, body []byte) []byte {
	t.Helper()
	raw, err := records.Seal(k, body)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func fixture(t *testing.T) (*Book, ed25519.PrivateKey, Invitation, *time.Time) {
	t.Helper()
	pub, key := synthetic(t)
	a, _ := synthetic(t)
	p, _ := synthetic(t)
	now := time.Unix(1_900_000_000, 0)
	b, err := New("mesh", pub, a, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	i := Invitation{Network: "mesh", Issuer: [32]byte(pub), Audience: [32]byte(a), Target: [32]byte(p),
		Generation: 1, NotBeforeMS: now.UnixMilli(), ExpiresMS: now.Add(time.Minute).UnixMilli(), Direct: []string{"/ip4/127.0.0.1/tcp/4100"}}
	return b, key, i, &now
}

func TestInvitationClosedSchemaAndScope(t *testing.T) {
	b, k, i, _ := fixture(t)
	other, attacker := synthetic(t)
	valid := sign(t, k, i)
	bad := bytes.Clone(valid)
	bad[len(bad)-1] ^= 1
	for _, raw := range [][]byte{nil, make([]byte, maxBytes+1), bad, append(bytes.Clone(valid), 0), valid[:len(valid)-1], sign(t, attacker, i)} {
		if !errors.Is(b.Remember(raw), ErrInvitation) {
			t.Fatal("accepted invalid envelope")
		}
	}
	for name, mutate := range map[string]func(*invitationRecord){
		"version":      func(r *invitationRecord) { r.Major = 2 },
		"domain":       func(r *invitationRecord) { r.Domain = "bunker/capability-grant" },
		"network":      func(r *invitationRecord) { r.Body.Network = "other" },
		"issuer":       func(r *invitationRecord) { r.Body.Issuer = [32]byte(other) },
		"audience":     func(r *invitationRecord) { r.Body.Audience = [32]byte(other) },
		"self":         func(r *invitationRecord) { r.Body.Target = i.Audience },
		"malformed":    func(r *invitationRecord) { r.Body.Target = [32]byte{} },
		"empty":        func(r *invitationRecord) { r.Body.Direct = []string{} },
		"nil":          func(r *invitationRecord) { r.Body.Direct = nil },
		"lifetime":     func(r *invitationRecord) { r.Body.ExpiresMS = i.NotBeforeMS + maxLifetime.Milliseconds() + 1 },
		"zero":         func(r *invitationRecord) { r.Body.Generation = 0 },
		"dns":          func(r *invitationRecord) { r.Body.Direct = []string{"/dns4/localhost/tcp/4100"} },
		"wildcard":     func(r *invitationRecord) { r.Body.Direct = []string{"/ip4/0.0.0.0/tcp/4100"} },
		"nested relay": func(r *invitationRecord) { r.Body.Direct = []string{"/ip4/127.0.0.1/tcp/4100/p2p-circuit"} },
		"stale relay": func(r *invitationRecord) {
			r.Body.Via = &Relay{Public: [32]byte(other), Addrs: i.Direct, Ticket: p2p.Ticket{ID: [32]byte{1}, ExpiresMS: i.ExpiresMS - 1}}
		},
	} {
		r := invitationRecord{invitationDomain, 1, i}
		mutate(&r)
		body, err := records.Canonical(r)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.Remember(seal(t, k, body)); !errors.Is(err, ErrInvitation) {
			t.Fatalf("accepted %s: %v", name, err)
		}
	}
	if _, err := b.Pins(); !errors.Is(err, ErrUnreachable) {
		t.Fatal("untrusted cache populated")
	}
}

func TestCacheRetainsGenerationsThroughExpiryAndRestore(t *testing.T) {
	b, k, i, now := fixture(t)
	first := sign(t, k, i)
	if err := b.Remember(first); err != nil {
		t.Fatal(err)
	}
	first[0] ^= 1
	prior := b.Snapshot()
	if err := b.Remember(prior.Invitations[0]); err != nil {
		t.Fatal("identical retry", err)
	}
	i.Direct = []string{"/ip4/127.0.0.1/tcp/4101"}
	if err := b.Remember(sign(t, k, i)); !errors.Is(err, ErrStale) {
		t.Fatal("conflicting successor", err)
	}
	i.Generation++
	i.ExpiresMS = now.Add(10 * time.Second).UnixMilli()
	current := sign(t, k, i)
	if err := b.Remember(current); err != nil {
		t.Fatal(err)
	}
	if err := b.Restore(prior); !errors.Is(err, ErrStale) {
		t.Fatal("older restore", err)
	}
	pins, err := b.Pins()
	if err != nil || len(pins) != 1 || !bytes.Equal(pins[0], i.Target[:]) {
		t.Fatal("invalid transport pins", err)
	}
	pins[0][0] ^= 1
	b.Snapshot().Invitations[0][0] ^= 1
	if !bytes.Equal(b.Snapshot().Invitations[0], current) {
		t.Fatal("cache mutability")
	}

	*now = now.Add(10 * time.Second)
	if _, err := b.Pins(); !errors.Is(err, ErrUnreachable) {
		t.Fatal("live pin at exclusive expiry", err)
	}
	if err := b.Remember(current); !errors.Is(err, ErrStale) {
		t.Fatal("expired retry", err)
	}
	saved := b.Snapshot()
	c, err := New(i.Network, i.Issuer[:], i.Audience[:], b.now)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Restore(saved); err != nil {
		t.Fatal(err)
	}
	if err := c.Remember(prior.Invitations[0]); !errors.Is(err, ErrStale) {
		t.Fatal("replayed after restart", err)
	}
	*now = now.Add(-time.Millisecond)
	if _, err := c.Pins(); !errors.Is(err, ErrStale) {
		t.Fatal("clock rewind", err)
	}
	if err := c.Restore(saved); !errors.Is(err, ErrStale) {
		t.Fatal("restored future clock", err)
	}
	*now = now.Add(time.Second)
	i.Generation++
	i.NotBeforeMS = now.UnixMilli() + 1
	i.ExpiresMS = now.Add(30 * time.Second).UnixMilli()
	if err := c.Remember(sign(t, k, i)); !errors.Is(err, ErrStale) {
		t.Fatal("premature", err)
	}
	*now = now.Add(time.Millisecond)
	if err := c.Remember(sign(t, k, i)); err != nil {
		t.Fatal(err)
	}
}

func TestCacheBoundedAtomicAndConcurrent(t *testing.T) {
	b, k, i, _ := fixture(t)
	first := sign(t, k, i)
	if err := b.Restore(Cache{Invitations: [][]byte{first, {0}}}); err == nil || len(b.Snapshot().Invitations) != 0 {
		t.Fatal("partial restore")
	}
	if err := b.Restore(Cache{Invitations: [][]byte{first, first}}); err == nil {
		t.Fatal("duplicate target")
	}
	var group sync.WaitGroup
	for range 20 {
		group.Go(func() {
			if err := b.Remember(first); err != nil {
				t.Error(err)
			}
			_ = b.Snapshot()
			if _, err := b.Pins(); err != nil {
				t.Error(err)
			}
		})
	}
	group.Wait()
	for j := 1; j <= maxTargets; j++ {
		pub, _ := synthetic(t)
		i.Target = [32]byte(pub)
		err := b.Remember(sign(t, k, i))
		if j < maxTargets && err != nil || j == maxTargets && !errors.Is(err, ErrFull) {
			t.Fatalf("capacity at %d: %v", j, err)
		}
	}
	if len(b.Snapshot().Invitations) != maxTargets {
		t.Fatal("unbounded cache")
	}
}
