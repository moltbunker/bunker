//go:build darwin || linux

package leases

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"
	"testing"

	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/routing"
)

func TestStandbySourceContacts(t *testing.T) {
	var contacts [4]p2p.Contact
	var members [4]routing.Member
	const network = "research"
	for i := range contacts {
		key, _, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		c := p2p.Contact{PublicKey: key, Addrs: []string{
			fmt.Sprintf("/ip4/127.0.0.1/tcp/%d", 4100+i),
			fmt.Sprintf("/ip4/127.0.0.1/udp/%d/quic-v1", 4200+i),
		}}
		digest, err := p2p.ReadinessEndpoint(network, c)
		if err != nil {
			t.Fatal(err)
		}
		contacts[i] = c
		members[i] = routing.Member{Endpoint: digest, Slot: Slot{Provider: [32]byte(key)}}
	}
	a, b, c, d := contacts[0], contacts[1], contacts[2], contacts[3]
	for _, list := range [][]p2p.Contact{
		{b}, {c}, {b, c}, {c, b},
	} {
		got, err := standbySources(network, members[:], list)
		if err != nil || len(got) != len(list) {
			t.Fatal("valid source set", err)
		}
		for i, peer := range got {
			if peer.member.Slot.Provider != [32]byte(list[i].PublicKey) || !bytes.Equal(peer.contact.PublicKey, list[i].PublicKey) ||
				!slices.Equal(peer.contact.Addrs, list[i].Addrs) {
				t.Fatal("changed preferred source order")
			}
		}
	}

	// One invalid additional contact must prevent any dial, including
	// attempts against the valid first entry.
	reject := func(network string, schedule []routing.Member, list ...p2p.Contact) {
		t.Helper()
		if got, err := standbySources(network, schedule, list); err != ErrDenied || got != nil {
			t.Fatal("accepted mismatched or unbounded standby source")
		}
	}
	reject(network, members[:3], b, c)
	reject("other", members[:], b, c)
	reject(network, members[:])
	reject(network, members[:], b, c, b)
	for _, bad := range []p2p.Contact{
		{}, a, b, d,
		{PublicKey: c.PublicKey[:31], Addrs: c.Addrs},
		{PublicKey: c.PublicKey, Addrs: nil},
		{PublicKey: c.PublicKey, Addrs: c.Addrs[:1]},
		{PublicKey: c.PublicKey, Addrs: b.Addrs},
		{PublicKey: b.PublicKey, Addrs: c.Addrs},
		{PublicKey: c.PublicKey, Addrs: []string{c.Addrs[0], c.Addrs[0]}},
		{PublicKey: c.PublicKey, Addrs: []string{c.Addrs[0], c.Addrs[1], b.Addrs[0]}},
	} {
		reject(network, members[:], b, bad)
	}
	// A listener set is unordered, but the snapshot must be detached.
	slices.Reverse(c.Addrs)
	peers, err := standbySources(network, members[:], []p2p.Contact{c})
	if err != nil || len(peers) != 1 {
		t.Fatal("complete listener set reordered", err)
	}
	c.Addrs[0] = b.Addrs[0]
	c.PublicKey[0] ^= 1
	digest, err := p2p.ReadinessEndpoint(network, peers[0].contact)
	if err != nil || digest != members[2].Endpoint || peers[0].member != members[2] {
		t.Fatal("caller mutated the selected route", err)
	}
}

func TestStandbyRejectsLegacySchedule(t *testing.T) {
	ctx := t.Context()
	s, transfer, grant, member, _ := resumeFixture(t, false)
	id := s.manager.config.Identity
	if !s.MatchesSource("research", id) || s.MatchesSource("research", nil) || s.MatchesSource("other", id) {
		t.Fatal("artifact listener identity mismatch")
	}
	other := grant.Members()[2]
	requester := other.Slot.Provider[:]
	deny := func() {
		t.Helper()
		if s.AllowsRecipient(requester, "") || s.AllowsRecipient(requester, "/ip4/127.0.0.1/tcp/4100") {
			t.Fatal("unscheduled recipient accepted")
		}
		if raw, err := s.Chunk(ctx, requester, member.Slot.Release, 0); raw != nil || !errors.Is(err, ErrDenied) {
			t.Fatal("unscheduled recipient reached the store", err)
		}
	}
	deny()
	if err := transfer.checkStandby(ctx, grant, other, member, true); !errors.Is(err, release.ErrInvalid) {
		t.Fatal("no durable activation", err)
	}
	if err := s.manager.config.Store.PinActivation(ctx, grant.Release(), grant.Digest()); err != nil {
		t.Fatal(err)
	}
	if err := transfer.checkStandby(ctx, grant, other, member, true); !errors.Is(err, ErrDenied) {
		t.Fatal("legacy activation allowed prefetch", err)
	}
	// Exercise denial on an otherwise active legacy service. The fixture
	// has no executable or artifact, and cannot produce a successful query.
	transfer.checked.Store(true)
	s.current.Store(&activePaper{transfer: transfer, grant: grant, member: member})
	deny()
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	if raw, err := s.Chunk(stopped, requester, member.Slot.Release, 0); raw != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("ignored send cancellation", err)
	}
	if err := transfer.PrefetchStandby(stopped, nil, grant, nil); !errors.Is(err, context.Canceled) {
		t.Fatal("ignored receive cancellation", err)
	}
	if err := transfer.PrefetchStandby(ctx, nil, grant, nil); !errors.Is(err, ErrDenied) {
		t.Fatal("accepted an active or unbound transfer", err)
	}
}
